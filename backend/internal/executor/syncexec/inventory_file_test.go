// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A VCS inventory file sync parses a file of its own clone: one a link takes elsewhere, one that is
// no regular file, git's own files and a script are refused before the engine starts. A plain file
// a checkout left executable, and a link inside the clone, are ordinary inventories.
func TestInventoryFile(t *testing.T) {
	for _, tc := range []struct {
		name, path, refused string
		prepare             func(t *testing.T, repo string)
	}{
		{name: "plain", path: "hosts.ini"},
		{name: "executable without a shebang", path: "hosts.ini", prepare: func(t *testing.T, repo string) { chmodX(t, filepath.Join(repo, "hosts.ini")) }},
		{name: "link inside", path: "prod/hosts", prepare: func(t *testing.T, repo string) { link(t, "../hosts.ini", filepath.Join(repo, "prod", "hosts")) }},
		{name: "link outside", path: "prod/hosts", refused: "leaves the repository", prepare: func(t *testing.T, repo string) {
			link(t, "../../outside/secret", filepath.Join(repo, "prod", "hosts"))
		}},
		{name: "linked directory", path: "out/secret", refused: "leaves the repository", prepare: func(t *testing.T, repo string) { link(t, "../outside", filepath.Join(repo, "out")) }},
		{name: "vars linked outside", path: "hosts.ini", refused: "group_vars/all.yml", prepare: func(t *testing.T, repo string) {
			link(t, "../../outside/secret", filepath.Join(repo, "group_vars", "all.yml"))
		}},
		{name: "dangling link outside", path: "hosts.ini", refused: "leaves the repository", prepare: func(t *testing.T, repo string) { link(t, "../none", filepath.Join(repo, "later")) }},
		{name: "dangling link inside", path: "hosts.ini", prepare: func(t *testing.T, repo string) { link(t, "none", filepath.Join(repo, "later")) }},
		{name: "dangling link through a link", path: "hosts.ini", refused: "later", prepare: func(t *testing.T, repo string) {
			link(t, "..", filepath.Join(repo, "prod", "up"))
			link(t, "prod/up/../none", filepath.Join(repo, "later"))
		}},
		{name: "link into git", path: "conf", refused: "leaves the repository", prepare: func(t *testing.T, repo string) { link(t, ".git/config", filepath.Join(repo, "conf")) }},
		{name: "script", path: "hosts.ini", refused: "script", prepare: func(t *testing.T, repo string) {
			writeFile(t, repo, "hosts.ini", "#!/bin/sh\necho {}\n")
			chmodX(t, filepath.Join(repo, "hosts.ini"))
		}},
		{name: "directory", path: "prod", refused: "regular file"},
		{name: "git's own files", path: ".git/config", refused: ".git"},
		{name: "path outside", path: "../outside/secret", refused: "leaves"},
		{name: "missing", path: "none", refused: "not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			repo := filepath.Join(parent, "repo")
			writeFile(t, parent, "outside/secret", "secret")
			writeFile(t, repo, ".git/config", "[core]")
			writeFile(t, repo, "hosts.ini", "web1\n")
			writeFile(t, repo, "prod/keep", "")
			if tc.prepare != nil {
				tc.prepare(t, repo)
			}
			_, err := inventoryFile(repo, tc.path)
			if tc.refused == "" && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if tc.refused != "" && (err == nil || !strings.Contains(err.Error(), tc.refused)) {
				t.Fatalf("err = %v, want one naming %q", err, tc.refused)
			}
		})
	}
}

// No sync runs an inventory script, whatever the launcher or a credential sets.
func TestInventoryCommandEnvLeavesScriptsOut(t *testing.T) {
	env := InventoryCommandEnv([]string{"ANSIBLE_INVENTORY_ENABLED=script"}, []string{"ANSIBLE_INVENTORY_ENABLED=script"})
	i := slices.IndexFunc(env, func(kv string) bool {
		return strings.HasPrefix(kv, "ANSIBLE_INVENTORY_ENABLED=") && !strings.Contains(kv, "script")
	})
	if i < 0 || slices.ContainsFunc(env[i+1:], func(kv string) bool { return strings.HasPrefix(kv, "ANSIBLE_INVENTORY_ENABLED=") }) {
		t.Errorf("env = %q, want a last ANSIBLE_INVENTORY_ENABLED without script", env)
	}
}

func chmodX(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o755); err != nil { //nolint:gosec // G302: the mode under test
		t.Fatal(err)
	}
}

func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}
