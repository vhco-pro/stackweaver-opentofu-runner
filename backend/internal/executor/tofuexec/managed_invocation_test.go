// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"strings"
	"testing"
)

// AC-10: a workspace variable that would override the executor's Git credential or SSH
// configuration is refused, naming the variable; ordinary Git settings stay allowed.
func TestWorkspaceEnvironmentRefusesGitOverrides(t *testing.T) {
	for _, name := range []string{
		"GIT_ASKPASS", "SSH_ASKPASS", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_CONFIG", "GIT_CONFIG_GLOBAL",
		"GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
		"GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_CONFIG_KEY_12", "GIT_TERMINAL_PROMPT",
	} {
		err := validateWorkspaceEngineEnvironment(map[string]string{name: "x"})
		if err == nil {
			t.Errorf("%s was accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "Git credentials") {
			t.Errorf("%s refused with %q, want the name and a pointer to Git credentials", name, err)
		}
	}
	for _, name := range []string{"GIT_AUTHOR_NAME", "GIT_COMMITTER_EMAIL", "TF_VAR_git_ssh"} {
		if err := validateWorkspaceEngineEnvironment(map[string]string{name: "x"}); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
}
