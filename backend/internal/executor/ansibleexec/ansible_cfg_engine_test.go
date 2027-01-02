// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The production executor with the real Ansible of the job image, over the ansible.cfg of a job
// (#1648). A task of each play prints what Ansible itself reports of its configuration, so the tests
// see what the play saw. The host a play connects to is an SSH server the test starts. Run with:
//
//	make test-ansible-job-image

//go:build engine

package ansibleexec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/services/ansible"
)

// inspection is a play on the job's own machine that prints the configuration it runs with.
const inspection = `- hosts: localhost
  connection: local
  tasks:
    - name: base
      ansible.builtin.command: ansible-config dump --only-changed --format json
    - name: connection
      ansible.builtin.command: ansible-config dump --only-changed --format json --type connection
    - name: shell
      ansible.builtin.command: ansible-config dump --only-changed --format json --type shell
    - name: file
      ansible.builtin.shell: cd "{{ playbook_dir }}/../.." && if [ -f ansible.cfg ]; then sha256sum < ansible.cfg; stat -c %a ansible.cfg; fi
    - name: facts
      ansible.builtin.shell: ls "{{ playbook_dir }}/../../facts" 2>/dev/null || true
`

// connecting prints the ssh plugin's settings and then runs a task on the managed host.
const connecting = `- hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - name: connection
      ansible.builtin.command: ansible-config dump --only-changed --format json --type connection ssh
- hosts: managed
  gather_facts: false
  tasks:
    - name: reach
      ansible.builtin.command: echo reached
`

// playResult is what a task returned.
type playResult struct {
	Stdout      string `json:"stdout"`
	Msg         any    `json:"msg"`
	Unreachable bool   `json:"unreachable"`
}

// cfgRun is a finished job: its result, its tasks' results by name, and all it reported.
type cfgRun struct {
	result Result
	// root is the directory the job's own were made in, which is gone.
	root     string
	tasks    map[string]playResult
	reported string
}

func TestEngine_LaunchSelectorsStartingWithADash(t *testing.T) {
	const playbook = `- hosts: all
  gather_facts: false
  tasks:
    - name: Preflight
      ansible.builtin.debug:
        msg: "{{ inventory_hostname }}"
      tags: ['-preflight']
    - name: Main
      ansible.builtin.debug:
        msg: main
`
	for _, tc := range []struct {
		field, value string
		preflight    bool
		main         bool
	}{
		{field: "limit", value: "-canary", preflight: true, main: true},
		{field: "tags", value: "-preflight", preflight: true},
		{field: "skip_tags", value: "-preflight", main: true},
	} {
		t.Run(tc.field, func(t *testing.T) {
			run := runCfgJob(t, nestedPlaybookJob(t, map[string]any{
				"job_config":        map[string]string{tc.field: tc.value},
				"inventory_content": `{"all":{"hosts":{"-canary":{"ansible_connection":"local"},"other":{"ansible_connection":"local"}}}}`,
			}, map[string]string{"playbooks/x/site.yml": playbook}))
			if run.result.Status != "completed" {
				t.Fatalf("result = %s: %s", run.result.Status, run.result.ErrorMessage)
			}
			if _, ran := run.tasks["Preflight"]; ran != tc.preflight {
				t.Errorf("Preflight ran = %t, want %t", ran, tc.preflight)
			}
			if _, ran := run.tasks["Main"]; ran != tc.main {
				t.Errorf("Main ran = %t, want %t", ran, tc.main)
			}
			if tc.field == "limit" && (run.tasks["Preflight"].Msg != "-canary" || strings.Contains(run.result.Recap, "other")) {
				t.Errorf("the job ran outside -canary: %s", run.reported)
			}
		})
	}
}

func runCfgJob(t *testing.T, cp *fakeControlPlane) cfgRun {
	t.Helper()
	// ssh keeps a control socket under the job's home, whose path must stay under 108 bytes: a test's
	// own temporary directory is too long for it.
	root, err := os.MkdirTemp("", "e")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(root) }()
	run := cfgRun{root: root, result: runJob(t, cp, Options{WorkRoot: root}).result, tasks: map[string]playResult{}}
	for _, line := range cp.outputs {
		var event struct {
			Task struct {
				Name string `json:"name"`
			} `json:"task"`
			Hosts map[string]playResult `json:"hosts"`
		}
		if json.Unmarshal([]byte(line), &event) != nil {
			continue
		}
		for _, result := range event.Hosts {
			run.tasks[event.Task.Name] = result
		}
	}
	run.reported = fmt.Sprint(cp.recorded(), "\n", strings.Join(cp.outputs, "\n"), "\n", cp.completion)
	return run
}

// reportedSetting is one entry of ansible-config dump.
type reportedSetting struct {
	Name   string `json:"name"`
	Origin string `json:"origin"`
	Value  any    `json:"value"`
}

// settings decodes a dump of the base settings, or of a kind of plugins, whose settings it names
// "<plugin> <setting>".
func settings(t *testing.T, dump string) map[string]reportedSetting {
	t.Helper()
	var entries []json.RawMessage
	if err := json.Unmarshal([]byte(dump), &entries); err != nil {
		t.Fatalf("decoding a dump: %v: %q", err, dump)
	}
	all := map[string]reportedSetting{}
	for _, entry := range entries {
		var base reportedSetting
		if json.Unmarshal(entry, &base) == nil && base.Name != "" {
			all[base.Name] = base
			continue
		}
		var plugins map[string]json.RawMessage
		if err := json.Unmarshal(entry, &plugins); err != nil {
			t.Fatal(err)
		}
		for plugin, raw := range plugins {
			var list []reportedSetting
			if json.Unmarshal(raw, &list) != nil {
				continue // the Galaxy servers, which are a map
			}
			for _, s := range list {
				all[plugin+" "+s.Name] = s
			}
		}
	}
	return all
}

// ofFile is the settings that come from an ansible.cfg, which has to be the one selected accepts.
func ofFile(t *testing.T, all map[string]reportedSetting, selected func(path string) bool) map[string]string {
	t.Helper()
	values := map[string]string{}
	for name, s := range all {
		if !strings.HasSuffix(s.Origin, ".cfg") {
			continue
		}
		if !selected(s.Origin) {
			t.Errorf("%s comes from %s, which is not the selected file", name, s.Origin)
		}
		values[name] = fmt.Sprint(s.Value)
	}
	return values
}

func dumpOf(t *testing.T, path string, args ...string) map[string]reportedSetting {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "ansible-config", append([]string{"dump", "--only-changed", "--format", "json"}, args...)...) //nolint:gosec // G204: the test's own arguments
	cmd.Env = append(os.Environ(), "ANSIBLE_CONFIG="+path)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ansible-config: %v", err)
	}
	return settings(t, string(out))
}

func TestEngine_RepositoryCfgWinsOverStored(t *testing.T) {
	const cfg = "[defaults]\ngathering = smart\nfact_caching = jsonfile\nfact_caching_connection = ./facts\nfact_caching_timeout = 86400\n" +
		"remote_tmp = /var/tmp/ansible-${USER}\ninterpreter_python = auto_silent\n"
	run := runCfgJob(t, nestedPlaybookJob(t, map[string]any{
		"ansible_cfg": "[defaults]\ngathering = explicit\nforks = 50\n", "ansible_cfg_level": "organization", "stored_galaxy": storedHub(),
	}, map[string]string{"playbooks/x/site.yml": inspection, "ansible.cfg": cfg}))
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v\n%s", run.result, run.reported)
	}
	base := settings(t, run.tasks["base"].Stdout)
	maps.Copy(base, settings(t, run.tasks["shell"].Stdout))
	for name, want := range map[string]string{
		"DEFAULT_GATHERING": "smart", "CACHE_PLUGIN": "jsonfile", "CACHE_PLUGIN_CONNECTION": "./facts", "CACHE_PLUGIN_TIMEOUT": "86400",
		"INTERPRETER_PYTHON": "auto_silent", "sh remote_tmp": "/var/tmp/ansible-${USER}",
	} {
		got := base[name]
		if fmt.Sprint(got.Value) != want || !strings.HasSuffix(got.Origin, "/repo/ansible.cfg") {
			t.Errorf("%s = %v from %q, want %s from the repository's file", name, got.Value, got.Origin, want)
		}
	}
	if forks, set := base["DEFAULT_FORKS"]; set {
		t.Errorf("the stored file's forks apply: %+v", forks)
	}
	sum := sha256.Sum256([]byte(cfg))
	if got, want := strings.Fields(run.tasks["file"].Stdout), hex.EncodeToString(sum[:]); len(got) != 3 || got[0] != want || got[2] != "644" {
		t.Errorf("the repository's file during the play is %q, want checksum %s and mode 644", got, want)
	}
	if got := run.tasks["facts"].Stdout; !strings.Contains(got, "localhost") {
		t.Errorf("the fact cache under the repository root holds %q, want the host's facts", got)
	}
}

func TestEngine_StoredCfgWithoutARepositoryFile(t *testing.T) {
	const stored = "[defaults]\nforks = 37\ntimeout = 21\n[galaxy]\nserver_list = hub\ncache_dir = /tmp/galaxy-cache\n" +
		"[ssh_connection]\npipelining = True\n[galaxy_server.hub]\nurl = https://hub.example.test/\ntoken = stored-token-value\n"
	const byHand = "[defaults]\nforks = 37\ntimeout = 21\n[galaxy]\ncache_dir = /tmp/galaxy-cache\n[ssh_connection]\npipelining = True\n"
	parts, err := ansible.SplitStoredCfg(stored)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ansible.cfg")
	if err := os.WriteFile(path, []byte(byHand), 0o600); err != nil {
		t.Fatal(err)
	}
	byItself := func(origin string) bool { return origin == path }
	wantBase, wantConnection := ofFile(t, dumpOf(t, path), byItself), ofFile(t, dumpOf(t, path, "--type", "connection"), byItself)
	if wantBase["DEFAULT_FORKS"] != "37" || wantConnection["ssh pipelining"] != "true" {
		t.Fatalf("the stored file's own dumps are %v and %v, so this proves nothing", wantBase, wantConnection)
	}
	artifacts := func(level string) map[string]any {
		return map[string]any{"ansible_cfg": parts.General, "ansible_cfg_level": level, "stored_galaxy": parts.Galaxy}
	}
	adhoc := artifacts("project")
	adhoc["playbook_path"], adhoc["playbook_content"] = "adhoc.yml", inspection
	// Every job has an inventory.
	adhoc["inventory_content"] = `{"all":{"hosts":{"localhost":{"ansible_connection":"local"}}}}`
	for name, cp := range map[string]*fakeControlPlane{
		"a repository without a file": nestedPlaybookJob(t, artifacts("organization"), map[string]string{"playbooks/x/site.yml": inspection}),
		"a command":                   {artifacts: adhoc},
	} {
		t.Run(name, func(t *testing.T) {
			run := runCfgJob(t, cp)
			if run.result.Status != "completed" {
				t.Fatalf("result = %+v\n%s", run.result, run.reported)
			}
			stored := func(origin string) bool {
				return filepath.Base(origin) == "ansible.cfg" && inSecretDir(run.root, origin)
			}
			if got := ofFile(t, settings(t, run.tasks["base"].Stdout), stored); !maps.Equal(got, wantBase) {
				t.Errorf("the play's settings = %v, want the stored file's %v", got, wantBase)
			}
			if got := ofFile(t, settings(t, run.tasks["connection"].Stdout), stored); !maps.Equal(got, wantConnection) {
				t.Errorf("the play's connection settings = %v, want the stored file's %v", got, wantConnection)
			}
			if strings.Contains(run.reported, "stored-token-value") {
				t.Error("the output holds the stored server's token")
			}
		})
	}
}

// Another output callback in a repository's file does not cost the job its task results.
func TestEngine_StructuredOutputSurvivesTheFile(t *testing.T) {
	const cfg = "[defaults]\nstdout_callback = minimal\ncallbacks_enabled = ansible.builtin.oneline\ncallback_plugins = ./callbacks\n"
	run := runCfgJob(t, nestedPlaybookJob(t, nil, map[string]string{"playbooks/x/site.yml": inspection, "ansible.cfg": cfg}))
	if run.result.Status != "completed" || run.tasks["base"].Stdout == "" {
		t.Errorf("result = %+v with tasks %v, want completed with structured results\n%s", run.result, run.tasks, run.reported)
	}
}

func TestEngine_UnreadableCfg(t *testing.T) {
	const cfg = "[defaults]\nforks = 1\nforks = " + cfgMarker + "\n"
	stored := func(level string) map[string]any {
		return map[string]any{"ansible_cfg": cfg, "ansible_cfg_level": level}
	}
	for owner, tc := range map[string]struct {
		artifacts map[string]any
		cfg       string
	}{
		"repository's":   {cfg: cfg},
		"organization's": {artifacts: stored("organization")},
		"project's":      {artifacts: stored("project")},
	} {
		t.Run(owner, func(t *testing.T) {
			bin, started := t.TempDir(), filepath.Join(t.TempDir(), "started")
			for _, name := range []string{"ansible-galaxy", "ansible-playbook"} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\necho "+name+" >> "+started+"\n"), 0o700); err != nil { //nolint:gosec // G306: the wrapper must be executable
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			files := map[string]string{"requirements.yml": "collections:\n  - name: acme.tools\n"}
			if tc.cfg != "" {
				files["ansible.cfg"] = tc.cfg
			}
			run := runCfgJob(t, nestedPlaybookJob(t, tc.artifacts, files))
			if want := "Ansible cannot read the " + owner + " ansible.cfg. Check it with `ansible-config dump`."; run.result.Status != "failed" || run.result.ErrorMessage != want {
				t.Errorf("result = %+v, want failed with %q", run.result, want)
			}
			if ran, err := os.ReadFile(started); err == nil { //nolint:gosec // G304: the test's own file
				t.Errorf("the job started %q", ran)
			}
			if strings.Contains(run.reported+run.result.ErrorMessage, cfgMarker) {
				t.Errorf("the job reports a value of the file: %s", run.reported)
			}
		})
	}
}

func TestEngine_StoredCredentialGoesToItsOwnServer(t *testing.T) {
	const token, deploymentToken = "stored-token-0123456789", "deployment-token-0123456789"
	section := "[galaxy_server.internal]\nurl = B\nauth_url = AUTH/token\nclient_id = x\nvalidate_certs = false\n"
	for _, tc := range []struct {
		name string
		// cfg is the repository's file, "" for none; B and AUTH stand for the other servers.
		cfg                     string
		deployment, tls, unused bool
	}{
		{name: "no repository file"},
		{name: "a repository file", cfg: "[defaults]\nforks = 5\n"},
		{name: "a repository section of the same name", cfg: section},
		{name: "a deployment server of the same name", deployment: true},
		{name: "a repository list that names it", cfg: "[galaxy]\nserver_list = internal, own\n[galaxy_server.own]\nurl = B\n" + section},
		{name: "a repository list without it", cfg: "[galaxy]\nserver_list = own\n[galaxy_server.own]\nurl = B\n", unused: true},
		{name: "an untrusted certificate", cfg: section, tls: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			own := newGalaxyServer(t, token, tc.tls)
			others := map[string]*galaxyServer{}
			for _, name := range []string{"B", "AUTH", "the deployment's"} {
				others[name] = newGalaxyServer(t, token, false)
			}
			arts := map[string]any{
				"ansible_cfg": "", "ansible_cfg_level": "organization",
				"stored_galaxy": map[string]any{"server_list": []string{"internal"}, "servers": []map[string]any{{"name": "internal", "url": own.URL + "/", "token": token}}},
			}
			if tc.deployment {
				arts["mirror"] = map[string]any{"galaxy_servers": []map[string]any{{"name": "Internal", "url": others["the deployment's"].URL + "/", "token": deploymentToken}}}
			}
			files := map[string]string{"requirements.yml": "collections:\n  - name: acme.tools\n"}
			if tc.cfg != "" {
				files["ansible.cfg"] = strings.NewReplacer("= B\n", "= "+others["B"].URL+"/\n", "AUTH", others["AUTH"].URL).Replace(tc.cfg)
			}
			run := runCfgJob(t, nestedPlaybookJob(t, arts, files))
			if run.result.Status != "failed" {
				t.Errorf("result = %+v, want failed: no server has the collection", run.result)
			}
			for name, server := range others {
				if _, tokens, _ := server.results(); tokens != 0 {
					t.Errorf("%s server received the stored token %d times", name, tokens)
				}
			}
			requests, tokens, errors := own.results()
			switch {
			case tc.unused && requests != 0:
				t.Errorf("a server the repository's list leaves out received %d requests", requests)
			case tc.tls && (requests != 0 || !strings.Contains(errors, "unknown certificate authority")):
				t.Errorf("a server without a trusted certificate received %d requests, log %q, want it refused", requests, errors)
			case !tc.unused && !tc.tls && tokens == 0:
				t.Errorf("the stored server never received its token\n%s", run.reported)
			}
		})
	}
}

// sshServer is the managed host: an SSH server on a local port that runs as the test's user.
type sshServer struct {
	port       int
	user       string
	privateKey string
	// clientKey is the private key's file, hostKey the public key of the server.
	clientKey, hostKey string
	certificate        string // the key's, for a job that has one
}

// knownHosts is a file that holds the server's key.
func (s sshServer) knownHosts(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, fmt.Appendf(nil, "[127.0.0.1]:%d %s", s.port, s.hostKey), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// newSSHServer listens on 127.0.0.1, and on the same port of the other addresses.
func newSSHServer(t *testing.T, others ...string) sshServer {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"host", "client", "ca"} {
		if out, err := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, name)).CombinedOutput(); err != nil { //nolint:gosec // G204: the test's own names
			t.Fatalf("ssh-keygen: %v: %s", err, out)
		}
	}
	var listen net.ListenConfig
	spare, err := listen.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := spare.Addr().(*net.TCPAddr).Port
	_ = spare.Close()
	cfg := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s/host\nAuthorizedKeysFile %s/client.pub\nTrustedUserCAKeys %s/ca.pub\nStrictModes no\nUsePAM no\nPidFile none\n"+
		"PasswordAuthentication no\nKbdInteractiveAuthentication no\nSubsystem sftp internal-sftp\n", port, dir, dir, dir)
	for _, address := range others {
		cfg += "ListenAddress " + address + "\n"
	}
	path := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.WithoutCancel(t.Context()))
	var log bytes.Buffer
	server := exec.CommandContext(ctx, "/usr/sbin/sshd", "-D", "-e", "-f", path) //nolint:gosec // G204: the test's own file
	server.Stderr = &log
	server.WaitDelay = 5 * time.Second
	if err := server.Start(); err != nil {
		t.Fatalf("starting the SSH server: %v", err)
	}
	t.Cleanup(func() {
		stop()
		_ = server.Wait()
		if t.Failed() {
			t.Logf("the SSH server's log:\n%s", log.String())
		}
	})
	dialer := net.Dialer{Timeout: time.Second}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		conn, err := dialer.DialContext(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the SSH server does not listen: %v", err)
		}
	}
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "client")) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := os.ReadFile(filepath.Join(dir, "host.pub")) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatal(err)
	}
	return sshServer{port: port, user: current.Username, privateKey: string(key), clientKey: filepath.Join(dir, "client"), hostKey: string(hostKey)}
}

// job is a job whose play connects to the host at address and
// port, from a repository with the given ansible.cfg.
func (s sshServer) job(t *testing.T, address string, port int, cfg string, callback bool) cfgRun {
	t.Helper()
	files := map[string]string{"playbooks/x/site.yml": connecting}
	if cfg != "" {
		files["ansible.cfg"] = cfg
	}
	return runCfgJob(t, nestedPlaybookJob(t, map[string]any{
		"inventory_content": fmt.Sprintf(`{"all": {"hosts": {"managed": {"ansible_host": %q, "ansible_port": %d}}}}`, address, port),
		"credential":        map[string]any{"type": "ssh", "username": s.user, "ssh_key": s.privateKey, "ssh_certificate": s.certificate},
		"job_config":        map[string]any{"provisioning_callback": callback},
	}, files))
}

// signed is the server for a new key that it accepts only together with its certificate, which it returns.
func (s sshServer) signed(t *testing.T) (sshServer, string) {
	t.Helper()
	dir := filepath.Dir(s.clientKey)
	path := filepath.Join(dir, "signed")
	for _, args := range [][]string{
		{"-q", "-t", "ed25519", "-N", "", "-f", path},
		{"-q", "-s", filepath.Join(dir, "ca"), "-I", "deploy", "-n", s.user, path + ".pub"},
	} {
		if out, err := exec.CommandContext(t.Context(), "ssh-keygen", args...).CombinedOutput(); err != nil { //nolint:gosec // G204: the test's own names
			t.Fatalf("ssh-keygen: %v: %s", err, out)
		}
	}
	key, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := os.ReadFile(path + "-cert.pub") //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatal(err)
	}
	s.privateKey, s.clientKey = string(key), path
	return s, strings.TrimSpace(string(certificate))
}

// A host that trusts a certificate authority lets the play in with the credential's certificate, and not with
// its key alone.
func TestEngine_CertificateConnects(t *testing.T) {
	t.Setenv("ANSIBLE_HOST_KEY_CHECKING", "")
	server, certificate := newSSHServer(t).signed(t)
	server.job(t, "127.0.0.1", server.port, "", false).refused(t, "permission denied")
	server.certificate = certificate
	server.job(t, "127.0.0.1", server.port, "", false).connected(t)
}

func (r cfgRun) connected(t *testing.T) {
	t.Helper()
	if r.result.Status != "completed" || r.tasks["reach"].Stdout != "reached" {
		t.Errorf("result = %+v, the task returned %+v, want the play to connect\n%s", r.result, r.tasks["reach"], r.reported)
	}
}

// refused checks that the play could not connect, for the given reason.
func (r cfgRun) refused(t *testing.T, reason string) {
	t.Helper()
	got := r.tasks["reach"]
	if r.result.Status != "failed" || !got.Unreachable || !strings.Contains(strings.ToLower(fmt.Sprint(got.Msg)), reason) {
		t.Errorf("result = %+v, the task returned %+v, want the host unreachable for %q\n%s", r.result, got, reason, r.reported)
	}
}

const hostKeyRefusal = "host key verification failed"

func TestEngine_ForcedHostKeyChecking(t *testing.T) {
	const accept = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
	server := newSSHServer(t)
	for _, setting := range []string{"ssh_args = " + accept, "ssh_common_args = " + accept, "ssh_extra_args = " + accept, "host_key_checking = False"} {
		t.Run(setting, func(t *testing.T) {
			cfg := "[ssh_connection]\n" + setting + "\n"
			// Without the switch the file's setting lets the play connect, so the refusal is the switch's.
			t.Setenv("ANSIBLE_HOST_KEY_CHECKING", "")
			server.job(t, "127.0.0.1", server.port, cfg, false).connected(t)
			t.Setenv("ANSIBLE_HOST_KEY_CHECKING", "true")
			server.job(t, "127.0.0.1", server.port, cfg, false).refused(t, hostKeyRefusal)
		})
	}
}

func TestEngine_FileSSHSettingsApply(t *testing.T) {
	// An address and port of documentation, which nothing answers.
	const elsewhere, elsewherePort = "203.0.113.7", 9
	t.Setenv("ANSIBLE_HOST_KEY_CHECKING", "")
	server := newSSHServer(t)
	redirect := fmt.Sprintf("-o HostName=127.0.0.1 -o Port=%d -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null", server.port)

	t.Run("ssh_args", func(t *testing.T) {
		server.job(t, elsewhere, elsewherePort, "[ssh_connection]\nssh_args = "+redirect+"\n", false).connected(t)
		server.job(t, elsewhere, elsewherePort, "", false).refused(t, elsewhere)
	})
	for _, section := range []string{"defaults", "ssh_connection"} {
		t.Run("host_key_checking in "+section, func(t *testing.T) {
			server.job(t, "127.0.0.1", server.port, "["+section+"]\nhost_key_checking = True\n", false).refused(t, hostKeyRefusal)
			server.job(t, "127.0.0.1", server.port, "", false).connected(t)
		})
	}
	for _, option := range []string{"ssh_args", "ssh_common_args", "ssh_extra_args"} {
		t.Run("a callback's job with "+option, func(t *testing.T) {
			cfg := "[ssh_connection]\n" + option + " = " + redirect + "\n"
			// Ansible puts the inventory's port before every argument but ssh_args, and ssh takes the first.
			port := server.port
			if option == "ssh_args" {
				port = elsewherePort
			}
			server.job(t, elsewhere, port, cfg, false).connected(t)
			run := server.job(t, elsewhere, port, cfg, true)
			run.refused(t, elsewhere)
			if got := settings(t, run.tasks["connection"].Stdout)["ssh "+option]; !strings.HasPrefix(got.Origin, "env:") || strings.Contains(fmt.Sprint(got.Value), "HostName") {
				t.Errorf("%s reached the play as %+v", option, got)
			}
		})
	}
}
