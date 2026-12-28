// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// An ansible.cfg that asks for password prompts gets none: nobody answers them, and the login password
// arrives whole.
func TestPlayEnv_NoPrompts(t *testing.T) {
	binary, err := exec.LookPath("ansible-playbook")
	if err != nil {
		t.Skip("ansible-playbook is not installed")
	}
	env, _, msg := playEnv(t.Context(), &runnercontract.AnsibleArtifacts{}, testStage(t, t.TempDir()), "", cfgSettings{})
	if msg != "" {
		t.Fatal(msg)
	}
	dir := t.TempDir()
	for name, content := range map[string]string{
		"ansible.cfg": "[defaults]\nask_pass = true\nask_vault_pass = true\n[privilege_escalation]\nbecome_ask_pass = true\n",
		"become":      "the-become-password",
		"hosts.json":  `{"all": {"hosts": {"h": null}}}`,
		"site.yml": "- hosts: h\n  connection: local\n  gather_facts: false\n  tasks:\n" +
			"    - ansible.builtin.debug:\n        msg: 'read {{ ansible_password }}'\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-i", "hosts.json", "--connection-password-file", "-", "--become-password-file", "become", "site.yml") //nolint:gosec // G204: the test's own arguments
	cmd.Dir, cmd.Env, cmd.Stdin = dir, slices.Concat(env, []string{"ANSIBLE_CONFIG=" + filepath.Join(dir, "ansible.cfg"), "ANSIBLE_STDOUT_CALLBACK=default"}), strings.NewReader("the-login-password")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "read the-login-password") || strings.Contains(strings.ToLower(string(out)), "password:") {
		t.Fatalf("ansible-playbook: %v\n%s\nwant the whole login password and no prompt", err, out)
	}
}
