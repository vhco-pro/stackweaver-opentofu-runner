// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Jobs that reach a network device, run by the production executor with the Ansible of the job image.
// runner-images/ansible/tests/controller_tools.sh (make test-ansible-job-image-tools) runs this test
// binary in the image, one case for each container, as a placed job would run, and checks what the
// device saw. The device is its fixture, under runner-images/ansible/tests/netdev.
//
// Without a device in the environment the tests skip, which is what they do in the other suites.

//go:build integration

package ansibleexec

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// testDevice is the fixture as controller_tools.sh describes it in the environment.
type testDevice struct {
	host, user, password, answer string
	// The host keys, each as "<type> <base64>".
	cliKey, netconfKey string
}

func requireDevice(t *testing.T) testDevice {
	t.Helper()
	if os.Getenv("DEVICE_HOST") == "" {
		t.Skip("needs the test device of make test-ansible-job-image-tools")
	}
	env := func(name string) string {
		v := os.Getenv(name)
		if v == "" {
			t.Fatalf("%s is not set", name)
		}
		return v
	}
	return testDevice{
		host: env("DEVICE_HOST"), user: env("DEVICE_USER"), password: env("DEVICE_PASSWORD"), answer: env("DEVICE_ANSWER"),
		cliKey: env("DEVICE_CLI_KEY"), netconfKey: env("DEVICE_NETCONF_KEY"),
	}
}

// deviceJob is a job that asks the device for its answer over one backend. It carries the machine
// credential the way the API sends one: the user and password beside an inventory that names the
// password for each host. knownKey, when set, is the known_hosts line the play writes first, and extra
// are more variables of the host.
func deviceJob(t *testing.T, d testDevice, backend, knownKey string, extra map[string]any) *fakeControlPlane {
	t.Helper()
	hostVars := map[string]any{"ansible_host": d.host, "ansible_password": d.password}
	task := "ansible.netcommon.cli_command: {command: show answer}"
	if backend == "netconf" {
		hostVars["ansible_connection"] = "ansible.netcommon.netconf"
		hostVars["ansible_network_os"] = "default"
		task = "ansible.netcommon.netconf_get: {}"
	} else {
		hostVars["ansible_connection"] = "ansible.netcommon.network_cli"
		hostVars["ansible_network_os"] = "cisco.ios.ios"
		hostVars["ansible_network_cli_ssh_type"] = backend
	}
	maps.Copy(hostVars, extra)
	inventory, err := json.Marshal(map[string]any{
		"devices": map[string]any{"hosts": map[string]any{"switch1": hostVars}},
	})
	if err != nil {
		t.Fatalf("marshaling the inventory: %v", err)
	}
	playbook := ""
	if knownKey != "" {
		name, _, _ := strings.Cut(knownKey, " ")
		playbook = fmt.Sprintf(`- hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - ansible.builtin.file: {path: ~/.ssh, state: directory, mode: "0700"}
    - ansible.builtin.known_hosts: {name: %q, key: %q}
`, name, knownKey)
	}
	playbook += fmt.Sprintf(`- hosts: devices
  gather_facts: false
  tasks:
    - %s
      register: result
    - ansible.builtin.debug: {msg: "the device said {{ result.stdout }}"}
`, task)
	return &fakeControlPlane{artifacts: map[string]any{
		"playbook_path":     "adhoc.yml",
		"playbook_content":  playbook,
		"inventory_content": string(inventory),
		"credential":        runnercontract.Credential{Username: d.user, Password: d.password},
	}}
}

// shortRoot is a work directory with a path as short as the launcher's own. The persistent connection
// has its socket below it, and the path of a socket has a limit that t.TempDir() goes over.
func shortRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "job-") //nolint:usetesting // see above
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// output is everything a job reported: the lines it streamed and why it failed.
func (cp *fakeControlPlane) output(res Result) string {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return strings.Join(cp.outputs, "\n") + "\n" + res.ErrorMessage
}

// fromRepository moves the job's playbook into a repository that also has files.
func fromRepository(t *testing.T, cp *fakeControlPlane, files map[string]string) *fakeControlPlane {
	t.Helper()
	files = maps.Clone(files)
	files["adhoc.yml"] = cp.artifacts["playbook_content"].(string)
	cp.snapshot = testSnapshot(t, files)
	delete(cp.artifacts, "playbook_content")
	cp.artifacts["playbook_source"] = map[string]any{"mode": "cached", "commit": "0123456789", "captured_at": time.Now().UTC()}
	return cp
}

// ownNetcommon are the files of a repository that installs the collections of DEVICE_COLLECTIONS,
// among them the ansible.netcommon packed in archive.
func ownNetcommon(t *testing.T, archive string) map[string]string {
	t.Helper()
	dir := os.Getenv("DEVICE_COLLECTIONS")
	if dir == "" {
		t.Fatal("DEVICE_COLLECTIONS is not set")
	}
	return map[string]string{"requirements.yml": fmt.Sprintf(`collections:
  - {name: %[1]s/utils.tar.gz, type: file}
  - {name: %[1]s/%[2]s.tar.gz, type: file}
`, dir, archive)}
}

// trustingCfg is an ansible.cfg that turns every host key check of the network connections off.
const trustingCfg = `[defaults]
host_key_checking = False
[persistent_connection]
host_key_checking = False
[paramiko_connection]
host_key_checking = False
host_key_auto_add = True
[libssh_connection]
host_key_checking = False
host_key_auto_add = True
`

// A job reaches a network device with its machine credential and the settings every job gets. The
// script checks that the device accepted that credential.
func TestExecute_NetworkDevice(t *testing.T) {
	d := requireDevice(t)
	cp := deviceJob(t, d, "libssh", "", nil)
	run := runJob(t, cp, Options{WorkRoot: shortRoot(t)})
	if out := cp.output(run.result); run.result.Status != "completed" || !strings.Contains(out, d.answer) {
		t.Fatalf("the job is %s, want completed with the device's answer; output:\n%s", run.result.Status, out)
	}
}

// The operator's host key switch decides for every network backend: with it on, a device is reached
// only with the key the job knows, and with it off, which is the default, without any. With it
// on, the repository's ansible.cfg changes nothing, and a device with a variable that turns checking
// off is not connected to: the job names the variable. The script checks that a refused device saw no
// authentication request.
func TestExecute_NetworkHostKeys(t *testing.T) {
	d := requireDevice(t)
	for _, backend := range []string{"libssh", "paramiko", "netconf"} {
		address, key, other := d.host, d.cliKey, d.netconfKey
		// ownVar is the variable that only this connection reads.
		ownVar := map[string]string{"libssh": "ansible_libssh_host_key_checking", "netconf": "ansible_netconf_host_key_checking"}[backend]
		if backend == "netconf" {
			address, key, other = "["+d.host+"]:830", d.netconfKey, d.cliKey
		}
		type hostKeyCase struct {
			name, checking, knownKey string
			refused                  bool
			// off is the host's variable that turns checking off.
			off string
			// cfg is the repository's ansible.cfg.
			cfg string
		}
		cases := []hostKeyCase{
			{name: "right-key", checking: "true", knownKey: address + " " + key},
			{name: "another-key", checking: "true", knownKey: address + " " + other, refused: true},
			{name: "unknown-key", checking: "true", refused: true},
			{name: "file-off", checking: "true", refused: true, cfg: trustingCfg},
			{name: "variable-off", checking: "true", refused: true, off: "ansible_host_key_checking"},
			{name: "switch-off"},
			{name: "switch-off-variable-off", off: "ansible_host_key_checking"},
		}
		if ownVar != "" {
			cases = append(cases, hostKeyCase{name: "own-variable-off", checking: "true", refused: true, off: ownVar})
		}
		for _, tt := range cases {
			t.Run(backend+"/"+tt.name, func(t *testing.T) {
				t.Setenv("ANSIBLE_HOST_KEY_CHECKING", tt.checking)
				var vars map[string]any
				if tt.off != "" {
					vars = map[string]any{tt.off: false}
				}
				cp := deviceJob(t, d, backend, tt.knownKey, vars)
				if tt.cfg != "" {
					cp = fromRepository(t, cp, map[string]string{"ansible.cfg": tt.cfg})
				}
				run := runJob(t, cp, Options{WorkRoot: shortRoot(t)})
				out := cp.output(run.result)
				if !tt.refused {
					if run.result.Status != "completed" || !strings.Contains(out, d.answer) {
						t.Fatalf("the job is %s, want completed with the device's answer; output:\n%s", run.result.Status, out)
					}
					return
				}
				if run.result.Status != "failed" || strings.Contains(out, d.answer) {
					t.Fatalf("the job is %s, want it to fail without the device's answer; output:\n%s", run.result.Status, out)
				}
				if tt.off != "" {
					for _, part := range []string{"requires host key checking", tt.off + " turns it off"} {
						if !strings.Contains(out, part) {
							t.Errorf("the output does not say %q; output:\n%s", part, out)
						}
					}
					return
				}
				if !networkHostKeyRefused(out) {
					t.Fatalf("the job failed for another reason than the host key; output:\n%s", out)
				}
			})
		}
	}
}

// With the operator's switch on, a job whose repository installs an ansible.netcommon without the
// correction of the platform image does not connect over paramiko, which would not check the key, and
// says why and what to do. The collection's libssh and netconf connections check it: libssh against
// the files it reads itself, so the job says where those are when they are not the job's own, and one
// that names another file is left to it. With the switch off the repository's collection connects. The script checks what the device saw.
func TestExecute_NetworkRepositoryCollection(t *testing.T) {
	d := requireDevice(t)
	known, netconfKnown := d.host+" "+d.cliKey, "["+d.host+"]:830 "+d.netconfKey
	uncorrected := []string{"requires host key checking", "/galaxy/collections/ansible_collections/ansible/netcommon", "Remove ansible.netcommon from the repository's requirements"}
	for _, tt := range []struct {
		name, checking, knownKey string
		// archive is the collection, upstream's when it is empty.
		archive string
		// refused is a job that fails on the key. says is what the output has to hold.
		refused bool
		says    []string
	}{
		{name: "libssh/right-key", checking: "true", knownKey: known, refused: true, says: []string{"not in the job's ~/.ssh/known_hosts", "/galaxy/collections/ansible_collections/ansible/netcommon"}},
		{name: "libssh/other-file", checking: "true", knownKey: known, archive: "netcommon-trusted"},
		{name: "libssh/home-file", checking: "true", knownKey: known, refused: true, says: []string{"by default looks for known host keys in", "not in the job's ~/.ssh/known_hosts"}},
		{name: "libssh/unknown-key", checking: "true", refused: true},
		{name: "libssh/switch-off"},
		{name: "paramiko/right-key", checking: "true", knownKey: known, says: uncorrected},
		{name: "paramiko/unknown-key", checking: "true", says: uncorrected},
		{name: "paramiko/switch-off"},
		{name: "netconf/right-key", checking: "true", knownKey: netconfKnown},
		{name: "netconf/unknown-key", checking: "true", refused: true},
		{name: "netconf/switch-off"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ANSIBLE_HOST_KEY_CHECKING", tt.checking)
			backend, name, _ := strings.Cut(tt.name, "/")
			if name == "home-file" {
				trustAnotherDevice(t)
			}
			job := deviceJob(t, d, backend, tt.knownKey, nil)
			archive := "netcommon"
			if tt.archive != "" {
				archive = tt.archive
				// This collection reads the known hosts from ~/trusted.
				job.artifacts["playbook_content"] = strings.Replace(job.artifacts["playbook_content"].(string), "- hosts: devices",
					"    - ansible.builtin.command: {cmd: mv .ssh/known_hosts trusted, chdir: \"{{ lookup('env', 'HOME') }}\"}\n- hosts: devices", 1)
			}
			cp := fromRepository(t, job, ownNetcommon(t, archive))
			run := runJob(t, cp, Options{WorkRoot: shortRoot(t)})
			out := cp.output(run.result)
			if events := fmt.Sprintf("%+v", cp.recorded()); !strings.Contains(events, "ansible.netcommon:8.6.90") {
				t.Fatalf("the job did not install the repository's collection; events:\n%s\noutput:\n%s", events, out)
			}
			for _, part := range tt.says {
				if !strings.Contains(out, part) {
					t.Errorf("the output does not say %q; output:\n%s", part, out)
				}
			}
			if !tt.refused && tt.says == nil {
				if run.result.Status != "completed" || !strings.Contains(out, d.answer) {
					t.Fatalf("the job is %s, want completed with the device's answer; output:\n%s", run.result.Status, out)
				}
				return
			}
			if run.result.Status != "failed" || strings.Contains(out, d.answer) {
				t.Fatalf("the job is %s, want it to fail without the device's answer; output:\n%s", run.result.Status, out)
			}
			if tt.refused && !networkHostKeyRefused(out) {
				t.Fatalf("the job failed for another reason than the host key; output:\n%s", out)
			}
		})
	}
}

// trustAnotherDevice writes a known hosts file with another device alone into the home directory of the
// password database, which is not the job's home where a launcher runs jobs in its own process.
func trustAnotherDevice(t *testing.T) {
	t.Helper()
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(account.HomeDir, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	line := "another-device ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n"
	if err := os.WriteFile(filepath.Join(dir, "known_hosts"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A second task on a host uses the session the first one opened. With the operator's switch on, a
// variable of that task that turns checking off is refused as it is before a session is opened, and the
// task's command does not reach the device. The script counts the sessions and commands the device saw.
func TestExecute_NetworkOpenSession(t *testing.T) {
	d := requireDevice(t)
	for _, backend := range []string{"libssh", "paramiko", "netconf"} {
		known, task := d.host+" "+d.cliKey, "ansible.netcommon.cli_command: {command: show answer}"
		if backend == "netconf" {
			known, task = "["+d.host+"]:830 "+d.netconfKey, "ansible.netcommon.netconf_get: {}"
		}
		for _, off := range []bool{false, true} {
			name, vars := "second-task", "{}"
			if off {
				name, vars = "second-task-off", "{ansible_host_key_checking: false}"
			}
			t.Run(backend+"/"+name, func(t *testing.T) {
				t.Setenv("ANSIBLE_HOST_KEY_CHECKING", "true")
				cp := deviceJob(t, d, backend, known, nil)
				cp.artifacts["playbook_content"] = cp.artifacts["playbook_content"].(string) + fmt.Sprintf(`    - %s
      vars: %s
    - ansible.builtin.debug: {msg: "the second task ended"}
`, task, vars)
				run := runJob(t, cp, Options{WorkRoot: shortRoot(t)})
				out := cp.output(run.result)
				if !strings.Contains(out, "the device said") || !strings.Contains(out, d.answer) {
					t.Fatalf("the first task did not get the device's answer; output:\n%s", out)
				}
				want := "completed"
				if off {
					want = "failed"
				}
				if run.result.Status != want || strings.Contains(out, "the second task ended") == off {
					t.Fatalf("the job is %s, want it %s by its second task; output:\n%s", run.result.Status, want, out)
				}
				if !off {
					return
				}
				for _, part := range []string{"requires host key checking", "ansible_host_key_checking turns it off"} {
					if !strings.Contains(out, part) {
						t.Errorf("the output does not say %q; output:\n%s", part, out)
					}
				}
			})
		}
	}
}

// networkHostKeyRefused reports whether output holds what one of the backends says about a host key it
// refused.
func networkHostKeyRefused(output string) bool {
	for _, message := range []string{
		"The authenticity of host", // libssh and paramiko, a key they do not know
		"host key mismatch for",    // paramiko, a key that changed
		"Unknown host key",         // ncclient, either
		"Host file not found",      // libssh, no known hosts file at all
	} {
		if strings.Contains(output, message) {
			return true
		}
	}
	return false
}
