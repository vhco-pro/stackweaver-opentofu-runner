// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeFile creates parent dirs and writes a file under root.
func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// jobTree describes the unpacked snapshot in dir: each path is "dir", "link" or "file " and its content.
func jobTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(dir, func(name string, entry os.DirEntry, err error) error {
		if err != nil || name == dir {
			return err
		}
		rel, err := filepath.Rel(dir, name)
		if err != nil {
			return err
		}
		switch {
		case entry.IsDir():
			tree[rel] = "dir"
		case entry.Type()&os.ModeSymlink != 0:
			tree[rel] = "link"
		default:
			content, err := os.ReadFile(name) //nolint:gosec // G304: the test's own directory
			if err != nil {
				return err
			}
			tree[rel] = "file " + string(content)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// jobFiles returns the content of the files of the unpacked snapshot in dir, by name.
func jobFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	for name, entry := range jobTree(t, dir) {
		if content, ok := strings.CutPrefix(entry, "file "); ok {
			files[name] = content
		}
	}
	return files
}

// A snapshot is the repository a job runs from: every file and directory of the checkout, whatever the
// playbook names, and the links that stay inside it.
func TestBuildPlaybookSnapshot_HoldsTheWholeRepository(t *testing.T) {
	parent := t.TempDir()
	repo := filepath.Join(parent, "repo")
	files := map[string]string{
		"playbooks/x/site.yml":     "- hosts: all\n  roles: [web]\n",
		"roles/web/tasks/main.yml": "- debug: msg=web\n",
		"roles/db/tasks/main.yml":  "- debug: msg=db\n",
		"docs/images/logo.bin":     "\x00\x01\xff",
		".lint/rules.yml":          "strict: true\n",
		"ansible.cfg":              "[defaults]\n",
	}
	for name, content := range files {
		writeFile(t, repo, name, content)
	}
	if err := os.MkdirAll(filepath.Join(repo, "submodule"), 0o750); err != nil {
		t.Fatal(err)
	}
	writeFile(t, repo, ".git/config", "[core]\n")
	writeFile(t, parent, "outside/secret.yml", "secret")
	symlink(t, repo, "playbooks/x/shared", "../../roles/db")
	symlink(t, repo, "playbooks/x/outside", "../../../outside")
	symlink(t, repo, "playbooks/x/dangling", "missing")

	dir, _ := restored(t, repo)
	want := map[string]string{
		"docs": "dir", "docs/images": "dir", ".lint": "dir", "playbooks": "dir", "playbooks/x": "dir",
		"roles": "dir", "roles/web": "dir", "roles/web/tasks": "dir", "roles/db": "dir", "roles/db/tasks": "dir",
		"submodule": "dir", "playbooks/x/shared": "link",
	}
	for name, content := range files {
		want[name] = "file " + content
	}
	got := jobTree(t, dir)
	if !maps.Equal(got, want) {
		t.Errorf("the job's tree = %q\nwant %q", got, want)
	}
	linked, err := os.ReadFile(filepath.Join(dir, "playbooks/x/shared/tasks/main.yml")) //nolint:gosec // G304: the test's own directory
	if err != nil || string(linked) != files["roles/db/tasks/main.yml"] {
		t.Errorf("through the link the job reads %q, %v", linked, err)
	}
}

// The repository's author controls the paths it names, and the capture runs on the platform's
// host: nothing outside the repository, and nothing of its Git metadata, may enter a snapshot,
// whichever part of the repository names it.
func TestBuildPlaybookSnapshot_HoldsOnlyRepositoryContent(t *testing.T) {
	const marker = "must-not-be-captured"
	tests := []struct {
		name  string
		files map[string]string
	}{
		{"configured paths", map[string]string{
			"ansible.cfg": "[defaults]\nroles_path = ../outside:up/outside:meta:meta/hooks:sub/.git\nlibrary = meta/config\n",
			"site.yml":    "- hosts: all\n  roles: [web]\n",
		}},
		{"roles", map[string]string{
			"site.yml": "- hosts: all\n  roles: [../up/outside, ../meta/hooks, ../meta, ../.git]\n",
		}},
		{"imported playbooks", map[string]string{
			"site.yml": "- import_playbook: ../outside/secret.yml\n- import_playbook: up/outside/secret.yml\n- import_playbook: meta/config\n",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parent := t.TempDir()
			repo := filepath.Join(parent, "repo")
			writeFile(t, parent, "outside/secret.yml", "# "+marker+"\n")
			writeFile(t, repo, ".git/config", marker)
			writeFile(t, repo, ".git/hooks/hook", marker)
			writeFile(t, repo, "sub/.git/config", marker)
			writeFile(t, repo, "roles/web/tasks/main.yml", "[]\n")
			for name, content := range tt.files {
				writeFile(t, repo, name, content)
			}
			for link, target := range map[string]string{"up": "..", "meta": ".git"} {
				if err := os.Symlink(target, filepath.Join(repo, link)); err != nil {
					t.Fatal(err)
				}
			}
			dir, _ := restored(t, repo)
			files := jobFiles(t, dir)
			if _, ok := files["site.yml"]; !ok {
				t.Errorf("the job's tree = %v, want the playbook in it", files)
			}
			for name, content := range files {
				if strings.Contains(content, marker) {
					t.Errorf("the job has %s with content from outside the repository's own files", name)
				}
			}
		})
	}
}

// A snapshot holds the repository's own files: a role or playbook named by a path that leaves the
// clone, or reached through a link that does, is not followed.
func TestBuildPlaybookSnapshot_StaysInsideTheClone(t *testing.T) {
	const secret = "outside-the-clone"
	for name, playbook := range map[string]string{
		"role path":       "- hosts: all\n  roles: [\"../../outside\"]\n",
		"include_role":    "- hosts: all\n  tasks:\n    - include_role: {name: \"../../outside\"}\n",
		"meta dependency": "- hosts: all\n  roles: [web]\n",
		"linked parent":   "- hosts: all\n  roles: [\"linked/outside\"]\n",
		"import_playbook": "- import_playbook: ../outside/play.yml\n",
	} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			repo := filepath.Join(parent, "repo")
			writeFile(t, parent, "outside/secret", secret)
			writeFile(t, parent, "outside/play.yml", "- hosts: all\n")
			writeFile(t, repo, "site.yml", playbook)
			writeFile(t, repo, "roles/web/meta/main.yml", "dependencies:\n  - role: ../../outside\n")
			if err := os.Symlink(parent, filepath.Join(repo, "roles", "linked")); err != nil {
				t.Fatal(err)
			}
			dir, _ := restored(t, repo)
			files := jobFiles(t, dir)
			if files["site.yml"] != playbook {
				t.Errorf("the job's playbook = %q, want %q", files["site.yml"], playbook)
			}
			for name, content := range files {
				if strings.Contains(content, secret) {
					t.Errorf("the job has %s, which is outside the repository", name)
				}
			}
			if _, err := os.Lstat(filepath.Join(dir, "roles", "linked")); err == nil {
				t.Error("the job has the link that leaves the repository")
			}
		})
	}
}
