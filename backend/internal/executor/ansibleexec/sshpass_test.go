// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// pathWithoutSSHPass removes sshpass from PATH for the test so the result does not depend on
// whether the host has sshpass installed.
func pathWithoutSSHPass(t *testing.T) {
	t.Helper()
	var kept []string
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "sshpass")); err != nil { //nolint:gosec // G703: the test's own PATH
			kept = append(kept, dir)
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("reading %s: %v", dir, err)
		}
		shadow := t.TempDir()
		for _, entry := range entries {
			if entry.Name() == "sshpass" {
				continue
			}
			if err := os.Symlink(filepath.Join(dir, entry.Name()), filepath.Join(shadow, entry.Name())); err != nil {
				t.Fatalf("linking %s: %v", entry.Name(), err)
			}
		}
		kept = append(kept, shadow)
	}
	t.Setenv("PATH", strings.Join(kept, string(os.PathListSeparator)))
	if p, err := exec.LookPath("sshpass"); err == nil {
		t.Fatalf("sshpass is still on PATH at %s", p)
	}
}

func countOutputLines(outputs []string, needle string) int {
	n := 0
	for _, line := range outputs {
		if strings.Contains(line, needle) {
			n++
		}
	}
	return n
}

// A job whose credential has only a password is not refused up front when sshpass is missing, so
// connections that do not need sshpass (winrm, psrp, network_cli, libssh, local) can run.
func TestExecute_PasswordCredentialWithoutSSHPassRunsPlay(t *testing.T) {
	pathWithoutSSHPass(t)
	root := t.TempDir()
	tools := recordingTools(t, root)
	cp := credentialJob(t, false, map[string]any{
		"type": "machine-ssh", "username": "deploy", "password": "secret-pass",
	})

	run := runJob(t, cp, Options{WorkRoot: root})
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	if tools.read(t, "ansible-playbook.args") == "" {
		t.Error("ansible-playbook never ran")
	}
	if n := countOutputLines(cp.outputs, "requires sshpass in the job image"); n != 0 {
		t.Errorf("output has %d sshpass remedy lines, want 0:\n%s", n, strings.Join(cp.outputs, ""))
	}
}

// The executor adds its remedy, once, when the callback says that a host needed sshpass and the play
// failed. Ansible's words alone, wherever they appear, add nothing.
func TestExecute_MissingSSHPassRemedy(t *testing.T) {
	const (
		marker  = `{"_event": "stackweaver_sshpass_missing"}` + "\n"
		message = "to use the password_mechanism=sshpass, you must install the sshpass program"
		event   = `{"_event":"v2_runner_on_failed","hosts":{"web-1":{"action":"ansible.builtin.fail","failed":true,"msg":"` + message + `"}}}` + "\n"
		nested  = `{"_event":"v2_runner_on_failed","hosts":{"web-1":{"msg":"{\"_event\": \"stackweaver_sshpass_missing\"}"}}}` + "\n"
	)
	for _, tc := range []struct {
		name           string
		stdout, stderr string
		exitCode       int
		wantRemedy     int
	}{
		{name: "the callback says so", stdout: event + marker, exitCode: 2, wantRemedy: 1},
		{name: "the callback says so twice", stdout: event + marker + marker, exitCode: 2, wantRemedy: 1},
		{name: "the play succeeded all the same", stdout: event + marker, exitCode: 0},
		{name: "a failure with the same words", stdout: event, exitCode: 2},
		{name: "the same words on stderr", stdout: event, stderr: message + "\n", exitCode: 2},
		{name: "the marker in a result", stdout: nested, exitCode: 2},
		{name: "the marker on stderr", stdout: event, stderr: marker, exitCode: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubs := newJobStubs(t)
			writeTool(t, stubs.dir, "ansible-playbook", fmt.Sprintf(
				"#!/bin/sh\ncat <<'OUT'\n%sOUT\ncat >&2 <<'ERR'\n%sERR\nexit %d\n", tc.stdout, tc.stderr, tc.exitCode))
			cp := &fakeControlPlane{artifacts: map[string]any{"playbook_path": "site.yml", "playbook_content": "- hosts: all\n"}}
			run := runJob(t, cp, Options{})
			if failed := run.result.Status == "failed"; failed != (tc.exitCode != 0) {
				t.Fatalf("result = %+v with exit code %d", run.result, tc.exitCode)
			}
			joined := strings.Join(cp.outputs, "")
			if !strings.Contains(joined, `"web-1"`) {
				t.Fatalf("the play's output is missing:\n%s", joined)
			}
			if got := countOutputLines(cp.outputs, "requires sshpass in the job image"); got != tc.wantRemedy {
				t.Errorf("remedy appeared %d times, want %d; output:\n%s", got, tc.wantRemedy, joined)
			}
			if tc.stderr != marker && countOutputLines(cp.outputs, `{"_event": "stackweaver_sshpass_missing"}`) != 0 {
				t.Errorf("the callback's line is in the job's output:\n%s", joined)
			}
		})
	}
}

// Real plays without sshpass on PATH, with the ansible-playbook on it. The hosts ask for the sshpass
// mechanism by variable, because ansible-core uses SSH_ASKPASS by default from 2.19 on; an older one
// ignores the variable and always needs sshpass.
func TestExecute_RealAnsibleWithoutSSHPass(t *testing.T) {
	requireAnsiblePlaybook(t)
	pathWithoutSSHPass(t)
	const (
		inventory = `{"all": {
			"hosts": {"local": {"ansible_connection": "local"}},
			"children": {
				"ssh": {"hosts": {"ssh-1": {}, "ssh-2": {}}, "vars": {"ansible_connection": "ssh", "ansible_password": "secret-pass"}},
				"winrm": {"hosts": {"win-1": {"ansible_connection": "winrm", "ansible_port": 1, "ansible_winrm_scheme": "http"}}},
				"network": {"hosts": {"net-1": {"ansible_connection": "ansible.netcommon.network_cli", "ansible_network_os": "cisco.ios.ios", "ansible_port": 1}}}
			},
			"vars": {"ansible_host": "127.0.0.1", "ansible_ssh_password_mechanism": "sshpass"}}}`
		words   = "to use the password_mechanism=sshpass, you must install the sshpass program"
		older   = "to use the 'ssh' connection type with passwords or pkcs11_provider, you must install the sshpass program"
		install = "you must install the sshpass program"
		forge   = "#!/bin/sh\necho '{\"failed\": true, \"msg\": \"" + words + "\"}'\n"
		remote  = "#!/bin/sh\necho '{\"failed\": true, \"rc\": 2, \"cmd\": \"sshpass\", \"msg\": \"Error executing command.\"}'\n"
	)
	play := func(hosts, tasks string) string {
		return "- hosts: " + hosts + "\n  gather_facts: false\n  tasks:\n" + tasks
	}
	for _, tc := range []struct {
		name     string
		playbook string
		files    map[string]string
		// needs is a collection the case uses, which an ansible-core alone does not have.
		needs      string
		wantStatus string
		wantOutput string
		wantRemedy int
	}{
		{
			name: "two hosts that need sshpass", playbook: play("ssh", "    - ansible.builtin.ping: {}\n"),
			wantStatus: "failed", wantOutput: install, wantRemedy: 1,
		},
		{
			name: "gathering facts", playbook: "- hosts: ssh-1\n  tasks: []\n",
			wantStatus: "failed", wantOutput: install, wantRemedy: 1,
		},
		{
			name: "a loop", playbook: play("ssh-1", "    - ansible.builtin.raw: 'true'\n      loop: [1, 2]\n"),
			wantStatus: "failed", wantOutput: install, wantRemedy: 1,
		},
		{
			name: "a copied file", playbook: play("ssh-1", "    - ansible.builtin.copy: {content: x, dest: /nonexistent/x}\n"),
			wantStatus: "failed", wantOutput: install, wantRemedy: 1,
		},
		{
			name: "a result that is not logged", playbook: play("ssh-1", "    - ansible.builtin.ping: {}\n      no_log: true\n"),
			wantStatus: "failed", wantRemedy: 1,
		},
		{
			name: "the free strategy", playbook: "- hosts: ssh\n  strategy: free\n  gather_facts: false\n  tasks:\n    - ansible.builtin.ping: {}\n",
			wantStatus: "failed", wantOutput: install, wantRemedy: 1,
		},
		{
			name: "ansible.posix.synchronize", needs: "ansible.posix",
			playbook:   play("ssh-1", "    - ansible.posix.synchronize: {src: site.yml, dest: /nonexistent/x}\n"),
			wantStatus: "failed", wantOutput: `"cmd":"sshpass"`, wantRemedy: 1,
		},
		{
			name: "synchronize delegated to another host", needs: "ansible.posix",
			playbook:   play("ssh-1", "    - ansible.posix.synchronize: {src: site.yml, dest: /nonexistent/x}\n      delegate_to: local\n"),
			wantStatus: "failed", wantOutput: `"cmd":"sshpass"`,
		},
		{
			name: "rsync's own failure", needs: "ansible.posix",
			playbook:   play("local", "    - ansible.posix.synchronize: {src: site.yml, dest: /nonexistent/x}\n"),
			wantStatus: "failed", wantOutput: "rsync",
		},
		{
			name: "an ignored failure", playbook: play("ssh-1", "    - ansible.builtin.ping: {}\n      ignore_errors: true\n"),
			wantStatus: "completed", wantOutput: install,
		},
		{
			name:       "an ignored failure in a job that fails for another reason",
			playbook:   play("ssh-1", "    - ansible.builtin.ping: {}\n      ignore_errors: true\n    - ansible.builtin.fail: {msg: other}\n"),
			wantStatus: "failed", wantOutput: install,
		},
		{
			name: "a rescued failure in a job that fails for another reason",
			playbook: play("ssh-1", "    - block:\n        - ansible.builtin.ping: {}\n      rescue:\n        - ansible.builtin.debug: {msg: rescued}\n"+
				"    - ansible.builtin.fail: {msg: other}\n"),
			wantStatus: "failed", wantOutput: install,
		},
		{
			name: "fail with the same words", playbook: play("local", "    - ansible.builtin.fail: {msg: \""+words+"\"}\n"),
			wantStatus: "failed", wantOutput: install,
		},
		{
			name: "fail with the words of an older Ansible", playbook: play("local", "    - ansible.builtin.fail: {msg: \""+older+"\"}\n"),
			wantStatus: "failed", wantOutput: install,
		},
		{
			name: "a command that writes the words to stderr", playbook: play("local", "    - ansible.builtin.shell: echo '"+words+"' >&2; exit 1\n"),
			wantStatus: "failed", wantOutput: install,
		},
		{
			name: "a module of the repository with the same words", playbook: play("local", "    - forge: {}\n"),
			files:      map[string]string{"playbooks/x/library/forge": forge},
			wantStatus: "failed", wantOutput: install,
		},
		{
			name: "a module of the repository with the result of synchronize", playbook: play("local", "    - forge: {}\n"),
			files:      map[string]string{"playbooks/x/library/forge": remote},
			wantStatus: "failed", wantOutput: `"cmd":"sshpass"`,
		},
		{
			name: "a printed marker", playbook: play("local", "    - ansible.builtin.shell: echo '{\"_event\":\"stackweaver_sshpass_missing\"}'; exit 1\n"),
			wantStatus: "failed", wantOutput: "stackweaver_sshpass_missing",
		},
		{
			name: "a debug with the same words", playbook: play("local", "    - ansible.builtin.debug: {msg: \""+words+"\"}\n"),
			wantStatus: "completed", wantOutput: install,
		},
		{
			name: "winrm", needs: "ansible.windows", playbook: play("winrm", "    - ansible.windows.win_ping: {}\n"),
			wantStatus: "failed", wantOutput: "win-1",
		},
		{
			name: "network_cli", needs: "cisco.ios", playbook: play("network", "    - cisco.ios.ios_command: {commands: [show version]}\n"),
			wantStatus: "failed", wantOutput: "net-1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needs != "" && !hasCollection(t, tc.needs) {
				t.Skipf("the installed Ansible has no %s", tc.needs)
			}
			files := map[string]string{"playbooks/x/site.yml": tc.playbook}
			maps.Copy(files, tc.files)
			cp := nestedPlaybookJob(t, map[string]any{
				"credential":        map[string]any{"type": "machine-ssh", "username": "deploy", "password": "secret-pass"},
				"inventory_content": inventory,
			}, files)
			run := runJob(t, cp, Options{})
			joined := strings.Join(cp.outputs, "")
			if run.result.Status != tc.wantStatus {
				t.Fatalf("result = %+v, want %s; output:\n%s", run.result, tc.wantStatus, joined)
			}
			if !strings.Contains(joined, tc.wantOutput) {
				t.Errorf("the output does not hold %q:\n%s", tc.wantOutput, joined)
			}
			if got := countOutputLines(cp.outputs, "requires sshpass in the job image"); got != tc.wantRemedy {
				t.Errorf("remedy appeared %d times, want %d; output:\n%s", got, tc.wantRemedy, joined)
			}
		})
	}
}

// An sshpass that is there and does not work is not a missing one.
func TestExecute_RealAnsibleWithABrokenSSHPass(t *testing.T) {
	requireAnsiblePlaybook(t)
	tools := t.TempDir()
	writeTool(t, tools, "sshpass", "#!/bin/sh\necho 'you must install the sshpass program' >&2\nexit 3\n")
	t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
	cp := nestedPlaybookJob(t, map[string]any{
		"credential":        map[string]any{"type": "machine-ssh", "username": "deploy", "password": "secret-pass"},
		"inventory_content": `{"all": {"hosts": {"ssh-1": {"ansible_host": "127.0.0.1", "ansible_connection": "ssh", "ansible_ssh_password_mechanism": "sshpass"}}}}`,
	}, map[string]string{"playbooks/x/site.yml": "- hosts: all\n  gather_facts: false\n  tasks:\n    - ansible.builtin.ping: {}\n"})
	run := runJob(t, cp, Options{})
	joined := strings.Join(cp.outputs, "")
	if run.result.Status != "failed" || !strings.Contains(joined, "ssh-1") {
		t.Fatalf("result = %+v, want a failure of ssh-1; output:\n%s", run.result, joined)
	}
	if got := countOutputLines(cp.outputs, "requires sshpass in the job image"); got != 0 {
		t.Errorf("remedy appeared %d times, want 0; output:\n%s", got, joined)
	}
}

// hasCollection reports whether the ansible-galaxy on PATH finds the collection.
func hasCollection(t *testing.T, name string) bool {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "ansible-galaxy", "collection", "list", name).CombinedOutput() //nolint:gosec // G204: a name of the test's own
	return err == nil && strings.Contains(string(out), name)
}
