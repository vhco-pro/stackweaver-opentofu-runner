// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"fmt"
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

func TestIgnoredBackends(t *testing.T) {
	for _, typ := range []string{"s3", "azurerm", "http", "local", "remote", "cloud"} {
		for _, ext := range []string{".tf", ".tf.json"} {
			t.Run(typ+ext, func(t *testing.T) {
				native := fmt.Sprintf(`backend %q { path = "other" }`, typ)
				encoded := fmt.Sprintf(`"backend":{%q:{"path":"other"}}`, typ)
				if typ == "cloud" {
					native = "cloud {}"
					encoded = `"cloud":{}`
				}
				config := fmt.Sprintf("terraform {\n required_version = \">= 1.0\"\n %s\n}", native)
				if ext == ".tf.json" {
					config = fmt.Sprintf(`{"terraform":{"required_version":">= 1.0",%s}}`, encoded)
				}
				var ignored []string
				var updated []byte
				var err error
				if ext == ".tf.json" {
					updated, err = rewriteJSONBackends([]byte(config), &ignored)
				} else {
					updated, err = rewriteNativeBackends([]byte(config), "main.tf", &ignored)
				}
				if err != nil || strings.Contains(string(updated), "backend") || strings.Contains(string(updated), "cloud") || !strings.Contains(string(updated), "required_version") {
					t.Fatalf("rewritten configuration %s: %v", updated, err)
				}
				h := newTofuHarness(t, "run-backends")
				h.api.artifacts.ConfigTarball = configFileTarball(t, "main"+ext, config)
				if res := h.execute(t, "plan"); res.Status != "completed" {
					t.Fatal(res.Err)
				}
				log := runLog(h)
				want := 1
				if typ == "remote" || typ == "cloud" {
					want = 0
				}
				line := fmt.Sprintf(`Ignoring backend %q: state for this run is stored in the workspace.`, typ)
				if strings.Count(log, line) != want || strings.Count(log, "Ignoring backend") != want {
					t.Fatal(log)
				}
			})
		}
	}
}
