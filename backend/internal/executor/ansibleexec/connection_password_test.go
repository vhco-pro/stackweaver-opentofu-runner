// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"slices"
	"strings"
	"testing"
)

// The password goes to ansible-playbook over its standard input, so no argument, variable or file
// holds it, and there is nothing to remove however the job ends.
func TestExecute_PasswordReachesOnlyTheStandardInput(t *testing.T) {
	const password = " of the credential' " //nolint:gosec // G101: made up for the test
	for _, tc := range []struct {
		name       string
		credential map[string]any
		want       string
	}{
		{"a password", map[string]any{"type": "machine-ssh", "password": password}, password + "\n"},
		{"a password and a key", map[string]any{"type": "machine-ssh", "password": password, "ssh_key": sshKey(t, newEd25519(t), "")}, password + "\n"},
		{"no password", map[string]any{"type": "machine-ssh", "username": "deploy"}, ""},
		{"an empty password", map[string]any{"type": "machine-ssh", "password": ""}, ""},
		{"a password of line ends, which Ansible reads as empty", map[string]any{"type": "machine-ssh", "password": "\r\n"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			tools := recordingTools(t, root)
			writeTool(t, tools.dir, "sshpass", "#!/bin/sh\n")
			if run := runJob(t, credentialJob(t, false, tc.credential), Options{WorkRoot: root}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			if got := tools.raw(t, "ansible-playbook.stdin"); got != tc.want {
				t.Errorf("standard input = %q, want %q", got, tc.want)
			}
			if got := tools.raw(t, "ansible-galaxy.stdin"); got != "" {
				t.Errorf("ansible-galaxy read %q", got)
			}
			args := strings.Split(tools.read(t, "ansible-playbook.args"), "\n")
			if got := flagValue(args, "--connection-password-file"); (got == "-") != (tc.want != "") || got == "" && slices.Contains(args, "--connection-password-file") {
				t.Errorf("--connection-password-file = %q in %q", got, args)
			}
			for _, tool := range []string{"ansible-playbook", "ansible-galaxy"} {
				for _, record := range []string{".args", ".env", ".files"} {
					if strings.Contains(tools.read(t, tool+record), strings.TrimSpace(password)) {
						t.Errorf("%s holds the password", tool+record)
					}
				}
			}
		})
	}
}
