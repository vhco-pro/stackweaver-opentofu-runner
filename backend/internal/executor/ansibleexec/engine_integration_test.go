// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The production executor with the real Ansible of the job image, against managed hosts it reaches over
// SSH (#1626). Every test asserts on what the play's tasks returned from the host, so arguments alone
// pass nothing. The hosts are two containers of testdata/ssh-target. Run with:
//
//	make test-ansible-engine
//
// which starts them, runs this in the job image on their network and removes everything again.

//go:build engine

package ansibleexec

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"golang.org/x/crypto/ssh"
)

const (
	// suTarget lets conn become another account only through su, with that account's password.
	suTarget = "target-su"
	// sudoTarget lets conn use sudo with its own password.
	sudoTarget = "target-sudo"
	// engineKeys is the directory both targets read their authorized keys from.
	engineKeys = "/keys"

	connPassword, appPassword, opsPassword = "conn-pass", "app-pass", "ops-pass"
	keyPassphrase                          = "correct horse battery"
)

// engineJob is one job on the targets.
type engineJob struct {
	cp *fakeControlPlane
}

// newEngineJob is a job whose machine credential connects as conn, with a new key that both targets
// accept, and holds what credential adds. files go into the repository beside the playbook.
func newEngineJob(t *testing.T, credential map[string]any, hosts map[string]map[string]any, playbook string, files map[string]string) *engineJob {
	t.Helper()
	private := newEd25519(t)
	public, err := ssh.NewPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(engineKeys, "authorized_keys"), ssh.MarshalAuthorizedKey(public), 0o644); err != nil { //nolint:gosec // G306: a public key the targets' server reads
		t.Fatalf("writing the targets' authorized key: %v", err)
	}
	all := map[string]any{"type": "ssh", "username": "conn", "ssh_key": sshKey(t, private, "")}
	if credential["ssh_key_passphrase"] != nil {
		all["ssh_key"] = sshKey(t, private, keyPassphrase)
	}
	for name, value := range credential {
		all[name] = value
	}
	inventory, err := json.Marshal(map[string]any{"all": map[string]any{"hosts": hosts}})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := map[string]string{"site.yml": playbook}
	for name, content := range files {
		snapshot[name] = content
	}
	return &engineJob{cp: &fakeControlPlane{
		artifacts: map[string]any{
			"playbook_path":     "site.yml",
			"playbook_source":   map[string]any{"mode": "cached", "commit": "0123456789", "captured_at": time.Now().UTC()},
			"inventory_content": string(inventory),
			"credential":        all,
		},
		snapshot: testSnapshot(t, snapshot),
	}}
}

// become sets whether the job's template switches become on.
func (j *engineJob) become(on bool) *engineJob {
	j.cp.artifacts["job_config"] = map[string]any{"become_enabled": on}
	return j
}

// taskResult is what one task returned from one host.
type taskResult struct {
	Stdout      string `json:"stdout"`
	Msg         any    `json:"msg"`
	Failed      bool   `json:"failed"`
	Unreachable bool   `json:"unreachable"`
}

// engineRun is a finished job: its result, its whole output and its tasks' results.
type engineRun struct {
	result Result
	output string
	events []Event
	tasks  map[string]taskResult // by "<host> <task>"
}

func (j *engineJob) run(t *testing.T) engineRun {
	t.Helper()
	run := engineRun{tasks: map[string]taskResult{}}
	// ssh keeps a control socket under the job's home, whose path must stay under 108 bytes: a test's
	// own temporary directory is too long for it.
	root, err := os.MkdirTemp("", "e")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(root) }()
	run.result = runJob(t, j.cp, Options{WorkRoot: root}).result
	run.output, run.events = strings.Join(j.cp.outputs, "\n"), j.cp.recorded()
	for _, line := range j.cp.outputs {
		var event struct {
			Task struct {
				Name string `json:"name"`
			} `json:"task"`
			Hosts map[string]taskResult `json:"hosts"`
		}
		if json.Unmarshal([]byte(line), &event) != nil {
			continue
		}
		for host, result := range event.Hosts {
			run.tasks[host+" "+event.Task.Name] = result
		}
	}
	return run
}

// returned checks what a task returned from a host, by "<host> <task>".
func (r engineRun) returned(t *testing.T, want map[string]string) {
	t.Helper()
	for task, value := range want {
		got, ran := r.tasks[task]
		if !ran || got.Failed || got.Unreachable || got.Stdout != value {
			t.Errorf("%s returned %+v (ran: %v), want %q", task, got, ran, value)
		}
	}
	if t.Failed() {
		t.Logf("result %+v, output:\n%s", r.result, r.output)
	}
}

func on(target string, vars ...any) map[string]any {
	host := map[string]any{"ansible_host": target}
	for i := 0; i+1 < len(vars); i += 2 {
		host[vars[i].(string)] = vars[i+1]
	}
	return host
}

// whoami is a play whose one task tells who ran it.
const whoami = `- hosts: all
  gather_facts: false
  tasks:
    - name: who
      ansible.builtin.command: whoami
`

func TestEngine_PassphraseProtectedKey(t *testing.T) {
	hosts := map[string]map[string]any{"h": on(suTarget)}
	run := newEngineJob(t, map[string]any{"ssh_key_passphrase": keyPassphrase}, hosts, whoami, nil).run(t)
	if run.result.Status != "completed" {
		t.Errorf("result = %+v, want completed", run.result)
	}
	run.returned(t, map[string]string{"h who": "conn"})

	without := newEngineJob(t, map[string]any{"ssh_key_passphrase": keyPassphrase}, hosts, whoami, nil)
	delete(without.cp.artifacts["credential"].(map[string]any), "ssh_key_passphrase")
	if refused := without.run(t); refused.result.Status != "failed" || len(refused.tasks) != 0 || !strings.Contains(refused.result.ErrorMessage, "protected by a passphrase") {
		t.Errorf("without the passphrase: %+v with tasks %v, want failed before the play", refused.result, refused.tasks)
	}
}

func TestEngine_BecomeUserPrecedence(t *testing.T) {
	const playbook = `- hosts: all
  gather_facts: false
  tasks:
    - name: task become
      become: true
      ansible.builtin.command: whoami
    - name: no become
      ansible.builtin.command: whoami
- hosts: plain
  gather_facts: false
  become: true
  become_user: ops
  tasks:
    - name: play user
      ansible.builtin.command: whoami
    - name: task user
      become_user: root
      ansible.builtin.command: whoami
`
	hosts := map[string]map[string]any{"plain": on(sudoTarget), "own": on(sudoTarget, "ansible_become_user", "ops")}
	newEngineJob(t, map[string]any{"become_user": "app", "become_password": connPassword}, hosts, playbook, nil).
		run(t).returned(t, map[string]string{
		"plain task become": "app",
		"own task become":   "ops",
		"plain no become":   "conn",
		"own no become":     "conn",
		"plain play user":   "ops",
		"plain task user":   "root",
	})

	// The template's become switch makes no play's own user lose either.
	newEngineJob(t, map[string]any{"become_user": "app", "become_password": connPassword}, hosts, playbook, nil).become(true).
		run(t).returned(t, map[string]string{
		"plain no become": "app",
		"plain play user": "ops",
		"plain task user": "root",
	})

	newEngineJob(t, map[string]any{"become_password": connPassword}, map[string]map[string]any{"plain": on(sudoTarget)},
		strings.Replace(whoami, "  tasks:", "  become: true\n  tasks:", 1), nil).
		run(t).returned(t, map[string]string{"plain who": "root"})
}

func TestEngine_BecomeMethod(t *testing.T) {
	const playbook = `- hosts: all
  gather_facts: false
  tasks:
    - name: who
      become: true
      ansible.builtin.command: whoami
`
	hosts := map[string]map[string]any{"h": on(suTarget)}
	credential := map[string]any{"become_user": "app", "become_method": "su", "become_password": appPassword}
	newEngineJob(t, credential, hosts, playbook, nil).run(t).returned(t, map[string]string{"h who": "app"})

	delete(credential, "become_method")
	run := newEngineJob(t, credential, hosts, playbook, nil).run(t)
	if got := run.tasks["h who"]; run.result.Status != "failed" || !got.Failed || !strings.Contains(strings.ToLower(run.output), "sudo") {
		t.Errorf("without the method the task returned %+v and the job %+v, want it failed in sudo:\n%s", got, run.result, run.output)
	}
}

// A method the play or the task names wins over the credential's. On this target sudo takes conn's
// password and su takes app's, so a task that used the other method would fail.
func TestEngine_BecomeMethodPrecedence(t *testing.T) {
	const playbook = `- hosts: all
  gather_facts: false
  tasks:
    - name: credential method
      become: true
      ansible.builtin.command: whoami
    - name: task method
      become: true
      become_method: sudo
      vars:
        ansible_become_password: conn-pass
      ansible.builtin.command: whoami
- hosts: all
  gather_facts: false
  become: true
  become_method: sudo
  vars:
    ansible_become_password: conn-pass
  tasks:
    - name: play method
      ansible.builtin.command: whoami
`
	newEngineJob(t, map[string]any{"become_user": "app", "become_method": "su", "become_password": appPassword},
		map[string]map[string]any{"h": on(sudoTarget)}, playbook, nil).
		run(t).returned(t, map[string]string{"h credential method": "app", "h task method": "app", "h play method": "app"})
}

// The credential's become password goes to whatever account the play becomes, also one the credential
// does not name, unless the task names a password itself. su asks for the password of that account, so
// the two accounts, with a password each, tell which one was offered.
func TestEngine_BecomePasswordOfAnotherAccount(t *testing.T) {
	const playbook = `- hosts: all
  gather_facts: false
  tasks:
    - name: credential account
      become: true
      ignore_errors: true
      ansible.builtin.command: whoami
    - name: other account
      become: true
      become_user: ops
      ignore_errors: true
      ansible.builtin.command: whoami
    - name: other account with its password
      become: true
      become_user: ops
      vars:
        ansible_become_password: ops-pass
      ansible.builtin.command: whoami
`
	hosts := map[string]map[string]any{"h": on(suTarget)}
	for _, tc := range []struct{ password, opens, refused string }{
		{appPassword, "credential account", "other account"},
		{opsPassword, "other account", "credential account"},
	} {
		run := newEngineJob(t, map[string]any{"become_user": "app", "become_method": "su", "become_password": tc.password}, hosts, playbook, nil).run(t)
		account := map[string]string{"credential account": "app", "other account": "ops"}[tc.opens]
		run.returned(t, map[string]string{"h " + tc.opens: account, "h other account with its password": "ops"})
		if got, ran := run.tasks["h "+tc.refused]; !ran || !got.Failed {
			t.Errorf("with the password of %s, the task %q returned %+v (ran: %v), want it refused by su", account, tc.refused, got, ran)
		}
	}
}

func TestEngine_BecomePasswordPrecedence(t *testing.T) {
	// The play dumps every variable of the host, where an extra var or a host variable would show.
	const switches = `- hosts: all
  gather_facts: true
  tasks:
    - name: who
      become: true
      ansible.builtin.command: whoami
    - name: variables
      ansible.builtin.debug:
        msg: "{{ vars | string }} {{ hostvars[inventory_hostname] | string }}"
`
	run := newEngineJob(t, map[string]any{"become_password": connPassword}, map[string]map[string]any{"h": on(sudoTarget)}, switches, nil).become(false).run(t)
	run.returned(t, map[string]string{"h who": "root"})
	dump := fmt.Sprint(run.tasks["h variables"].Msg)
	if !strings.Contains(dump, "ansible_host") {
		t.Fatalf("the variables were not dumped: %s", dump)
	}
	// The mask would show the password as ***, so neither may be there.
	if strings.Contains(run.output, connPassword) || strings.Contains(dump, "***") || strings.Contains(dump, "ansible_become") {
		t.Errorf("the become password or a become variable is among the play's variables: %s", dump)
	}

	run = newEngineJob(t, map[string]any{"become_password": "not-the-password"}, map[string]map[string]any{"h": on(sudoTarget)}, switches, nil).become(false).run(t)
	if got := run.tasks["h who"]; !got.Failed || strings.Contains(run.output+run.result.ErrorMessage+fmt.Sprintf("%+v", run.events), "not-the-password") {
		t.Errorf("with a wrong password the task returned %+v, want it failed without showing the password:\n%s", got, run.output)
	}

	// The credential's password is right for one host and wrong for the other, which has its own.
	hosts := map[string]map[string]any{
		"credentials": on(sudoTarget),
		"own":         on(suTarget, "ansible_become_method", "su", "ansible_become_user", "app", "ansible_become_password", appPassword),
	}
	newEngineJob(t, map[string]any{"become_password": connPassword}, hosts, whoami, nil).become(true).
		run(t).returned(t, map[string]string{"credentials who": "root", "own who": "app"})
}

func TestEngine_Port(t *testing.T) {
	const playbook = `- hosts: all
  gather_facts: false
  tasks:
    - name: port
      ansible.builtin.shell: echo "$SSH_CONNECTION" | cut -d' ' -f4
`
	// Render inventory from two hosts through the real renderer: a has no port (takes the
	// credential's 2222) and b has explicit port 22 (reaches port 22 despite the credential's 2222).
	inv := &models.AnsibleInventory{ID: uuid.New(), Name: "ports", Type: models.InventoryTypeStatic}
	port22 := 22
	rendered, err := ansible.RenderInventoryJSON(inv, []models.AnsibleInventoryHost{
		{ID: uuid.New(), InventoryID: inv.ID, Name: "a", Hostname: suTarget, Enabled: true},
		{ID: uuid.New(), InventoryID: inv.ID, Name: "b", Hostname: suTarget, Port: &port22, Enabled: true},
	}, nil, nil)
	if err != nil {
		t.Fatalf("rendering inventory: %v", err)
	}
	job := newEngineJob(t, map[string]any{"port": 2222}, nil, playbook, nil)
	job.cp.artifacts["inventory_content"] = rendered
	job.run(t).returned(t, map[string]string{"a port": "2222", "b port": "22"})

	t.Setenv("ANSIBLE_HOST_KEY_CHECKING", "true")
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(knownHosts, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	run := newEngineJob(t, map[string]any{"port": 2222}, map[string]map[string]any{
		"a": on(suTarget, "ansible_ssh_extra_args", "-o UserKnownHostsFile="+knownHosts),
	}, playbook, nil).run(t)
	if got := run.tasks["a port"]; !got.Unreachable || !strings.Contains(strings.ToLower(run.output), "host key") {
		t.Errorf("an unknown host with host key checking on returned %+v, want it refused:\n%s", got, run.output)
	}
}

func TestEngine_AnsibleCfgStillDecides(t *testing.T) {
	const playbook = `- hosts: all
  gather_facts: false
  tasks:
    - name: port
      ansible.builtin.shell: echo "$SSH_CONNECTION" | cut -d' ' -f4
    - name: who
      become: true
      ansible.builtin.command: whoami
`
	cfg := map[string]string{"ansible.cfg": "[defaults]\nremote_port = 2222\n[privilege_escalation]\nbecome_user = app\n"}
	hosts := map[string]map[string]any{"h": on(sudoTarget)}
	newEngineJob(t, map[string]any{"become_password": connPassword}, hosts, playbook, cfg).
		run(t).returned(t, map[string]string{"h port": "2222", "h who": "app"})

	// What the credential does set comes before the repository's file.
	newEngineJob(t, map[string]any{"become_password": connPassword, "become_user": "ops", "port": 22}, hosts, playbook, cfg).
		run(t).returned(t, map[string]string{"h port": "22", "h who": "ops"})

	// The method too: su with app's password, and sudo, with conn's, once the credential names it.
	cfg = map[string]string{"ansible.cfg": "[privilege_escalation]\nbecome_method = su\nbecome_user = app\n"}
	newEngineJob(t, map[string]any{"become_password": appPassword}, hosts, playbook, cfg).
		run(t).returned(t, map[string]string{"h who": "app"})
	newEngineJob(t, map[string]any{"become_password": connPassword, "become_method": "sudo"}, hosts, playbook, cfg).
		run(t).returned(t, map[string]string{"h who": "app"})
}

func TestBecomeMethods_ResolveInTheEngine(t *testing.T) {
	resolves := func(method string) bool {
		out, err := exec.CommandContext(t.Context(), "ansible-doc", "-t", "become", "--json", method).Output() //nolint:gosec // G204: the test's own names
		if err != nil {
			return false
		}
		var plugins map[string]struct {
			Doc map[string]any `json:"doc"`
		}
		return json.Unmarshal(out, &plugins) == nil && len(plugins[method].Doc) > 0
	}
	for _, method := range []string{"sudo", "su", "pbrun", "pfexec", "dzdo", "pmrun", "runas", "enable", "doas", "ksu", "machinectl"} {
		if !resolves(method) {
			t.Errorf("the engine has no become plugin %q", method)
		}
	}
	if resolves("sodu") {
		t.Error("a name without a plugin resolves too: this test proves nothing")
	}
}

// retained is what the API keeps of a run's output, for the job's Events and Output tabs.
func (r engineRun) retained(t *testing.T) string {
	t.Helper()
	var kept strings.Builder
	for _, line := range strings.Split(r.output, "\n") {
		var data map[string]any
		if json.Unmarshal([]byte(line), &data) != nil {
			continue
		}
		event, _, ok := ansible.ParseJSONLEvent(uuid.Nil, data, line, time.Now())
		if !ok {
			continue
		}
		structured, err := json.Marshal(event.EventData)
		if err != nil {
			t.Fatal(err)
		}
		kept.WriteString(event.Stdout)
		kept.Write(structured)
	}
	return kept.String()
}

// The differences of a Run Command job in diff mode reach what the API keeps, and are not there without
// it (#1400, AC-03).
func TestEngine_RunCommandDiffIsRetained(t *testing.T) {
	const args = " dest=/tmp/run-command-diff"
	hosts := map[string]map[string]any{"h": on(suTarget)}
	command := func(content, jobType string, diff bool) string {
		t.Helper()
		play, err := ansible.BuildAdHocPlaybook("copy", "content="+content+args)
		if err != nil {
			t.Fatal(err)
		}
		job := newEngineJob(t, nil, hosts, "", nil)
		delete(job.cp.artifacts, "playbook_source")
		job.cp.artifacts["playbook_path"], job.cp.artifacts["playbook_content"] = "adhoc.yml", string(play)
		job.cp.artifacts["job_config"] = map[string]any{"job_type": jobType, "diff_mode": diff}
		run := job.run(t)
		if run.result.Status != "completed" {
			t.Fatalf("result = %+v, output:\n%s", run.result, run.output)
		}
		return run.retained(t)
	}
	command("text-before", "adhoc", false)
	for _, c := range []struct {
		jobType string
		diff    bool
	}{{"adhoc_check", false}, {"adhoc_check", true}, {"adhoc", true}} {
		kept := command("text-after", c.jobType, c.diff)
		if !strings.Contains(kept, `"changed":true`) {
			t.Errorf("%s with diff mode %t reports no change:\n%s", c.jobType, c.diff, kept)
		}
		for _, content := range []string{"text-before", "text-after"} {
			if got := strings.Contains(kept, content); got != c.diff {
				t.Errorf("%s with diff mode %t keeps %q: %t, want %t:\n%s", c.jobType, c.diff, content, got, c.diff, kept)
			}
		}
	}
}

// A task's no_log and diff: false keep its differences out of a job in diff mode. They are keywords of a
// playbook's task: the play of a Run Command has neither.
func TestEngine_DiffHonoursTheTask(t *testing.T) {
	const playbook = `- hosts: all
  gather_facts: false
  tasks:
    - name: shown
      ansible.builtin.copy: {content: text-shown, dest: /tmp/diff-shown}
    - name: hidden
      no_log: true
      ansible.builtin.copy: {content: text-hidden, dest: /tmp/diff-hidden}
    - name: off
      diff: false
      ansible.builtin.copy: {content: text-off, dest: /tmp/diff-off}
`
	job := newEngineJob(t, nil, map[string]map[string]any{"h": on(suTarget)}, playbook, nil)
	job.cp.artifacts["job_config"] = map[string]any{"job_type": "check", "diff_mode": true}
	run := job.run(t)
	if run.result.Status != "completed" || len(run.tasks) != 3 {
		t.Fatalf("result = %+v with tasks %v, output:\n%s", run.result, run.tasks, run.output)
	}
	kept := run.retained(t)
	for content, want := range map[string]bool{"text-shown": true, "text-hidden": false, "text-off": false} {
		if got := strings.Contains(kept, content); got != want {
			t.Errorf("the kept output holds %q: %t, want %t:\n%s", content, got, want, kept)
		}
	}
}
