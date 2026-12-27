// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Who a job logs in as with the real Ansible of the job image (#1609). The hosts are an SSH server
// that lets every user in and answers with the user's name. Run with:
//
//	make test-ansible-job-image

//go:build engine

package ansibleexec

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

//go:embed testdata/login_recorder.py
var loginRecorder string

// loginAddresses is how many addresses the login recorder listens on. Ansible shares a connection
// between hosts with the same address and user, so each host of a test has its own.
const loginAddresses = 12

// newLoginRecorder starts the server and returns the port it has on 127.0.0.1 and the addresses after it.
func newLoginRecorder(t *testing.T) int {
	t.Helper()
	script := filepath.Join(t.TempDir(), "login_recorder.py")
	if err := os.WriteFile(script, []byte(loginRecorder), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-B", script}
	for i := range loginAddresses {
		args = append(args, loginAddress(i))
	}
	server := exec.CommandContext(t.Context(), "python3", args...) //nolint:gosec // G204: the test's own script
	server.Stderr = os.Stderr
	out, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("starting the login recorder: %v", err)
	}
	t.Cleanup(func() {
		_ = server.Process.Kill()
		_ = server.Wait()
	})
	var port int
	if _, err := fmt.Fscan(bufio.NewReader(out), &port); err != nil {
		t.Fatalf("reading the login recorder's port: %v", err)
	}
	return port
}

func loginAddress(i int) string { return fmt.Sprintf("127.0.0.%d", i+1) }

// loginHost is one managed host: how Ansible reaches it, and the login user the test expects.
type loginHost struct {
	name, connection string
	vars             map[string]any
	want             string
}

// loginJob runs a job against hosts and returns what each of its tasks returned, by "<host> <task>".
// Without a playbook every host is asked once, by a task named login. files are the repository's, and
// the member group_vars the variables of the group all.
func loginJob(t *testing.T, hosts []loginHost, members map[string]any, files map[string]string) map[string]string {
	t.Helper()
	port := newLoginRecorder(t)
	inventory := map[string]any{}
	for i, host := range hosts {
		vars := map[string]any{"ansible_connection": host.connection, "ansible_host": loginAddress(i), "ansible_port": port}
		switch host.connection {
		case networkCLI + " paramiko", networkCLI + " libssh":
			connection, library, _ := strings.Cut(host.connection, " ")
			vars["ansible_connection"], vars["ansible_network_cli_ssh_type"] = connection, library
			vars["ansible_network_os"] = "cisco.ios.ios"
		case netconfPlugin:
			vars["ansible_network_os"] = "default"
		}
		for name, value := range host.vars {
			vars[name] = value
		}
		inventory[host.name] = vars
	}
	all := map[string]any{"hosts": inventory}
	if vars, set := members["group_vars"]; set {
		all["vars"] = vars
		delete(members, "group_vars")
	}
	encoded, err := json.Marshal(map[string]any{"all": all})
	if err != nil {
		t.Fatal(err)
	}
	if members == nil {
		members = map[string]any{}
	}
	members["inventory_content"] = string(encoded)
	if _, set := members["credential"]; !set {
		members["credential"] = map[string]any{"type": "ssh", "ssh_key": sshKey(t, newEd25519(t), "")}
	}
	repository := map[string]string{
		"playbooks/x/site.yml": askLogin,
		"playbooks/x/who.yml":  whoTask,
	}
	for name, content := range files {
		repository[name] = content
	}
	cp := nestedPlaybookJob(t, members, repository)
	// ssh keeps a control socket under the job's home, whose path must stay under 108 bytes.
	root, err := os.MkdirTemp("", "u")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(root) }()
	run := runJob(t, cp, Options{WorkRoot: root})
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, output:\n%s", run.result, strings.Join(cp.outputs, "\n"))
	}
	returned := map[string]string{}
	for _, line := range cp.outputs {
		var event struct {
			Event string `json:"_event"`
			Task  struct {
				Name string `json:"name"`
			} `json:"task"`
			Hosts map[string]struct {
				Msg any `json:"msg"`
			} `json:"hosts"`
		}
		if json.Unmarshal([]byte(line), &event) != nil || event.Event != "v2_runner_on_ok" {
			continue
		}
		for host, result := range event.Hosts {
			if msg, ok := result.Msg.(string); ok {
				returned[host+" "+event.Task.Name] = strings.TrimSpace(msg)
			}
		}
	}
	return returned
}

const (
	networkCLI    = "ansible.netcommon.network_cli"
	netconfPlugin = "ansible.netcommon.netconf"
)

// whoTask asks the host who logged in, whatever connects to it, and shows the answer as the task
// login. The answer is the recorder's.
const whoTask = `- ansible.builtin.raw: whoami
  register: over_ssh
  when: "'netcommon.net' not in ansible_connection"
- ansible.netcommon.cli_command: {command: show login}
  register: over_cli
  when: "'network_cli' in ansible_connection"
- ansible.netcommon.netconf_get: {}
  register: over_netconf
  when: "'netconf' in ansible_connection"
- name: "{{ task_name | default('login') }}"
  ansible.builtin.debug:
    msg: "{{ over_ssh.stdout | default(over_cli.stdout) | default(over_netconf.stdout | default('') | regex_search('[^<>]+(?=</login>)')) }}"
`

const askLogin = `- hosts: all
  gather_facts: false
  tasks:
    - ansible.builtin.include_tasks: who.yml
`

// loggedIn checks the user of each host's login task.
func loggedIn(t *testing.T, returned map[string]string, hosts []loginHost) {
	t.Helper()
	for _, host := range hosts {
		if got, _, _ := strings.Cut(returned[host.name+" login"], " "); got != host.want {
			t.Errorf("%s logged in as %q, want %q", host.name, got, host.want)
		}
	}
}

// sshLogins are the connections that log in over SSH, each to a host of its own without a user.
func sshLogins(want string) []loginHost {
	return []loginHost{
		{name: "ssh", connection: "ssh", want: want},
		{name: "cli_paramiko", connection: networkCLI + " paramiko", want: want},
		{name: "cli_libssh", connection: networkCLI + " libssh", want: want},
		{name: "netconf", connection: netconfPlugin, want: want},
		{name: "libssh", connection: "ansible.netcommon.libssh", want: want},
	}
}

func TestEngine_DefaultRemoteUser(t *testing.T) {
	requireAnsiblePlaybook(t)
	unsetEnv(t, "ANSIBLE_REMOTE_USER")
	self, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("root when nobody names a user", func(t *testing.T) {
		hosts := sshLogins("root")
		loggedIn(t, loginJob(t, hosts, nil, nil), hosts)
	})

	t.Run("the credential's user", func(t *testing.T) {
		hosts := sshLogins("creduser")[:2]
		credential := map[string]any{"type": "ssh", "username": "creduser", "ssh_key": sshKey(t, newEd25519(t), "")}
		loggedIn(t, loginJob(t, hosts, map[string]any{"credential": credential}, nil), hosts)
	})

	t.Run("a host's variables", func(t *testing.T) {
		hosts := sshLogins("hostuser")
		for i := range hosts {
			hosts[i].vars = map[string]any{"ansible_user": "hostuser"}
		}
		hosts = append(hosts,
			loginHost{"ssh_own", "ssh", map[string]any{"ansible_ssh_user": "own"}, "own"},
			loginHost{"paramiko_own", networkCLI + " paramiko", map[string]any{"ansible_ssh_user": "own"}, "own"},
			loginHost{"libssh_own", networkCLI + " libssh", map[string]any{"ansible_libssh_user": "own"}, "own"},
			loginHost{"netconf_own", netconfPlugin, map[string]any{"ansible_ssh_user": "own"}, "own"},
			// An empty variable leaves the choice to ssh.
			loginHost{"ssh_empty", "ssh", map[string]any{"ansible_user": ""}, self.Username},
		)
		loggedIn(t, loginJob(t, hosts, nil, nil), hosts)
	})

	t.Run("remote_user on a play, a role and a task", func(t *testing.T) {
		returned := loginJob(t, sshLogins(""), nil, map[string]string{
			"playbooks/x/roles/who/tasks/main.yml": "- ansible.builtin.include_tasks: \"{{ playbook_dir }}/who.yml\"\n  vars: {task_name: role}\n",
			"playbooks/x/site.yml": `- hosts: all
  gather_facts: false
  remote_user: playuser
  roles:
    - {role: who, remote_user: roleuser}
  tasks:
    - ansible.builtin.include_tasks: who.yml
      vars: {task_name: play}
    - ansible.builtin.include_tasks:
        file: who.yml
        apply: {remote_user: taskuser}
      vars: {task_name: task}
`,
		})
		for _, host := range sshLogins("") {
			for level, want := range map[string]string{"play": "playuser", "task": "taskuser", "who : role": "roleuser"} {
				if got, _, _ := strings.Cut(returned[host.name+" "+level], " "); got != want {
					t.Errorf("%s with remote_user on the %s logged in as %q, want %q", host.name, strings.TrimPrefix(level, "who : "), got, want)
				}
			}
		}
	})

	t.Run("ansible.cfg", func(t *testing.T) {
		hosts := sshLogins("cfguser")
		loggedIn(t, loginJob(t, hosts, nil, map[string]string{"ansible.cfg": "[defaults]\nremote_user = cfguser\n"}), hosts)
	})

	t.Run("an empty setting in ansible.cfg", func(t *testing.T) {
		// An empty variable of a host still leaves the choice to ssh.
		hosts := sshLogins("root")[:2]
		hosts = append(hosts, loginHost{"ssh_empty", "ssh", map[string]any{"ansible_user": ""}, self.Username})
		loggedIn(t, loginJob(t, hosts, nil, map[string]string{"ansible.cfg": "[defaults]\nremote_user =\n"}), hosts)
	})

	t.Run("a variable of the job's environment", func(t *testing.T) {
		hosts := sshLogins("envuser")[:2]
		loggedIn(t, loginJob(t, hosts, map[string]any{"environment_vars": map[string]string{"ANSIBLE_REMOTE_USER": "envuser"}}, nil), hosts)
	})

	// ssh takes the first user on its command line: its own configuration file, a user in the address
	// and the arguments that come after Ansible's lose to root, as in AWX.
	t.Run("a user in ssh's own settings", func(t *testing.T) {
		config := filepath.Join(t.TempDir(), "ssh_config")
		if err := os.WriteFile(config, []byte("User configuser\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		hosts := []loginHost{
			{name: "ssh_args", connection: "ssh", vars: map[string]any{"ansible_ssh_args": "-o User=argsuser"}, want: "argsuser"},
			{name: "common_args", connection: "ssh", vars: map[string]any{"ansible_ssh_common_args": "-o User=argsuser"}, want: "root"},
			{name: "address", connection: "ssh", vars: map[string]any{"ansible_host": "addressuser@" + loginAddress(2)}, want: "root"},
			{name: "config", connection: "ssh", vars: map[string]any{"ansible_ssh_args": "-F " + config}, want: "root"},
			{name: "config_empty", connection: "ssh", vars: map[string]any{"ansible_ssh_args": "-F " + config, "ansible_user": ""}, want: "configuser"},
		}
		loggedIn(t, loginJob(t, hosts, nil, nil), hosts)
	})

	// -u reaches every connection that has a user, a container's too, as in AWX. The local one has none.
	t.Run("docker and local", func(t *testing.T) {
		bin := t.TempDir()
		writeScript(t, bin, "docker", "#!/bin/sh\ncase \"$1\" in version) echo 99.0;; *) echo \"$@\";; esac\n")
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		returned := loginJob(t, []loginHost{
			{name: "docker", connection: "community.docker.docker"},
			{name: "docker_empty", connection: "community.docker.docker", vars: map[string]any{"ansible_user": ""}},
			{name: "local", connection: "local"},
		}, nil, map[string]string{"playbooks/x/site.yml": "- hosts: all\n  gather_facts: false\n  tasks:\n" +
			"    - {ansible.builtin.raw: id -un, register: ran}\n    - {name: ran, ansible.builtin.debug: {msg: \"{{ ran.stdout }}\"}}\n"})
		if got := returned["docker ran"]; !strings.HasPrefix(got, "exec -u root -i ") {
			t.Errorf("docker ran with %q, want the user root", got)
		}
		// Docker reads an empty -u as the container's own user.
		if got := returned["docker_empty ran"]; !strings.HasPrefix(got, "exec -u  -i ") {
			t.Errorf("docker ran with %q for an empty ansible_user, want an empty user", got)
		}
		if got := returned["local ran"]; got != self.Username {
			t.Errorf("the local task ran as %q, want %q", got, self.Username)
		}
	})
}
