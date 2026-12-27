// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The login user is the credential's, or root when it names nobody (#1609). Root gives way to a user
// of ansible.cfg and of the job's environment, which -u would beat.
func TestExecute_LoginUser(t *testing.T) {
	dump := func(user string) string {
		return `[{"name": "DEFAULT_REMOTE_USER", "origin": "/r/ansible.cfg", "value": ` + user + `}, {"GALAXY_SERVERS": {}}]`
	}
	unnamed := map[string]any{"type": "ssh", "ssh_key": sshKey(t, newEd25519(t), "")}
	named := map[string]any{"type": "ssh", "username": "deploy"}
	for _, tc := range []struct {
		name       string
		credential map[string]any
		cfg        string
		env        map[string]string
		adhoc      bool
		want       string
	}{
		{name: "a credential without a user", credential: unnamed, want: "root"},
		{name: "no credential", want: "root"},
		{name: "ad hoc", adhoc: true, want: "root"},
		{name: "a credential with a user", credential: named, want: "deploy"},
		{name: "a credential with a user beside others", credential: named, cfg: dump(`"cfguser"`), env: map[string]string{"ANSIBLE_REMOTE_USER": "envuser"}, want: "deploy"},
		{name: "a user in ansible.cfg", credential: unnamed, cfg: dump(`"cfguser"`), want: ""},
		{name: "an empty user in ansible.cfg", credential: unnamed, cfg: dump(`""`), want: "root"},
		{name: "a user in the job's environment", credential: unnamed, env: map[string]string{"ANSIBLE_REMOTE_USER": "envuser"}, want: ""},
		{name: "an empty user in the job's environment", credential: unnamed, env: map[string]string{"ANSIBLE_REMOTE_USER": ""}, want: "root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unsetEnv(t, "ANSIBLE_REMOTE_USER")
			root := t.TempDir()
			tools := recordingTools(t, root)
			if tc.cfg != "" {
				if err := os.WriteFile(filepath.Join(tools.dir, "probe.base"), []byte(tc.cfg), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cp := credentialJob(t, false, tc.credential)
			if tc.credential == nil {
				delete(cp.artifacts, "credential")
			}
			if tc.env != nil {
				cp.artifacts["environment_vars"] = tc.env
			}
			if tc.adhoc {
				cp = &fakeControlPlane{artifacts: map[string]any{
					"playbook_path": "adhoc.yml", "playbook_content": "- hosts: all\n", "job_config": map[string]any{"job_type": "adhoc"},
				}}
			}
			if run := runJob(t, cp, Options{WorkRoot: root}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			if got := flagValue(strings.Split(tools.read(t, "ansible-playbook.args"), "\n"), "-u"); got != tc.want {
				t.Errorf("-u = %q, want %q", got, tc.want)
			}
			// -u is enough, and gives way to the inventory: the variable is the job's own or absent.
			if got, _ := envValue(strings.Split(tools.read(t, "ansible-playbook.env"), "\n"), "ANSIBLE_REMOTE_USER"); got != tc.env["ANSIBLE_REMOTE_USER"] {
				t.Errorf("ANSIBLE_REMOTE_USER = %q, want the job's own %q", got, tc.env["ANSIBLE_REMOTE_USER"])
			}
		})
	}
}
