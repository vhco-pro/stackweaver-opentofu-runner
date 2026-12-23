// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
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

func TestResolveSnapshotPaths_LeanRolesCase(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "site.yml", "- hosts: all\n  roles:\n    - web\n")
	writeFile(t, repo, "roles/web/tasks/main.yml", "- debug: msg=web\n")
	writeFile(t, repo, "roles/web/meta/main.yml", "dependencies:\n  - common\n")
	writeFile(t, repo, "roles/common/tasks/main.yml", "- debug: msg=common\n")
	writeFile(t, repo, "roles/db/tasks/main.yml", "- debug: msg=db\n") // unused role
	writeFile(t, repo, "group_vars/all.yml", "k: v\n")
	writeFile(t, repo, "files/x.txt", "x\n")
	writeFile(t, repo, "docs/README.md", "unrelated\n")

	paths, whole := resolvePlaybookSnapshotPaths(repo, "site.yml")
	if whole {
		t.Fatalf("expected lean capture, got whole-repo fallback")
	}
	got := map[string]bool{}
	for _, p := range paths {
		got[p] = true
	}
	for _, want := range []string{"site.yml", "roles/web", "roles/common", "group_vars", "files"} {
		if !got[want] {
			t.Errorf("expected %q in snapshot paths, got %v", want, paths)
		}
	}
	// Unused role and unrelated docs must NOT be captured.
	if got["roles/db"] {
		t.Errorf("unused role roles/db should not be captured: %v", paths)
	}
	if got["docs"] {
		t.Errorf("unrelated docs/ should not be captured: %v", paths)
	}
}

func TestResolveSnapshotPaths_WholeRepoFallback(t *testing.T) {
	cases := map[string]string{
		"loose include_tasks": "- hosts: all\n  tasks:\n    - include_tasks: extra.yml\n",
		"vars_files":          "- hosts: all\n  vars_files:\n    - secrets.yml\n  roles:\n    - web\n",
		"dynamic role name":   "- hosts: all\n  roles:\n    - \"{{ role_var }}\"\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			repo := t.TempDir()
			writeFile(t, repo, "site.yml", body)
			writeFile(t, repo, "roles/web/tasks/main.yml", "- debug: msg=web\n")
			_, whole := resolvePlaybookSnapshotPaths(repo, "site.yml")
			if !whole {
				t.Errorf("expected whole-repo fallback for %q", name)
			}
		})
	}
}

func TestBuildPlaybookSnapshot_RoundTrip(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "site.yml", "- hosts: all\n  roles:\n    - web\n")
	writeFile(t, repo, "roles/web/tasks/main.yml", "- debug: msg=web\n")
	writeFile(t, repo, "group_vars/all.yml", "k: v\n")
	writeFile(t, repo, "docs/README.md", "unrelated\n")
	writeFile(t, repo, ".git/config", "[core]\n") // must be excluded

	data, whole, err := BuildPlaybookSnapshot(t.Context(), repo, "site.yml")
	if err != nil {
		t.Fatalf("BuildPlaybookSnapshot: %v", err)
	}
	if whole {
		t.Fatalf("expected lean snapshot")
	}

	out := t.TempDir()
	if err := executor.ExtractTarGz(bytes.NewReader(data), out); err != nil {
		t.Fatalf("ExtractTarGz: %v", err)
	}
	mustExist := []string{"site.yml", "roles/web/tasks/main.yml", "group_vars/all.yml"}
	for _, rel := range mustExist {
		if _, err := os.Stat(filepath.Join(out, filepath.FromSlash(rel))); err != nil {
			t.Errorf("expected %q in extracted snapshot: %v", rel, err)
		}
	}
	mustNotExist := []string{"docs/README.md", ".git/config"}
	for _, rel := range mustNotExist {
		if _, err := os.Stat(filepath.Join(out, filepath.FromSlash(rel))); err == nil {
			t.Errorf("did not expect %q in extracted snapshot", rel)
		}
	}
}

// Galaxy requirements are looked up in three places, under either extension
// (cachedesc.RequirementsFiles). A lean snapshot must carry them all, or a cached run skips an
// install a fresh run performs.
func TestResolveSnapshotPaths_CarriesEveryGalaxyRequirementsLocation(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "site.yml", "- hosts: all\n  roles:\n    - web\n")
	writeFile(t, repo, "roles/web/tasks/main.yml", "- debug: msg=web\n")
	writeFile(t, repo, "roles/db/tasks/main.yml", "- debug: msg=db\n") // unused role
	writeFile(t, repo, "requirements.yml", "collections: []\n")
	writeFile(t, repo, "collections/requirements.yml", "collections: []\n")
	writeFile(t, repo, "roles/requirements.yml", "roles: []\n")
	writeFile(t, repo, "requirements.yaml", "collections: []\n")
	writeFile(t, repo, "roles/requirements.yaml", "roles: []\n")
	writeFile(t, repo, "playbooks/deploy.yml", "- hosts: all\n  roles:\n    - web\n")
	writeFile(t, repo, "playbooks/roles/requirements.yml", "roles: []\n")

	paths, whole := resolvePlaybookSnapshotPaths(repo, "site.yml")
	if whole {
		t.Fatalf("expected lean capture, got whole-repo fallback")
	}
	got := map[string]bool{}
	for _, p := range paths {
		got[p] = true
	}
	for _, want := range []string{"requirements.yml", "requirements.yaml", "collections", "roles/requirements.yml", "roles/requirements.yaml"} {
		if !got[want] {
			t.Errorf("expected %q in snapshot paths, got %v", want, paths)
		}
	}
	// Carrying the requirements file must not pull in the whole roles directory.
	if got["roles"] || got["roles/db"] {
		t.Errorf("roles/requirements.yml must not widen the snapshot to unused roles: %v", paths)
	}

	nested, whole := resolvePlaybookSnapshotPaths(repo, "playbooks/deploy.yml")
	if whole {
		t.Fatalf("expected lean capture for the nested playbook, got whole-repo fallback")
	}
	found := false
	for _, p := range nested {
		if p == "playbooks/roles/requirements.yml" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected playbooks/roles/requirements.yml next to the playbook, got %v", nested)
	}
}

// Ansible accepts its own actions by their short name and by ansible.builtin and ansible.legacy
// names alike, so the scan must treat the three the same.
func TestResolveSnapshotPaths_FullyQualifiedActions(t *testing.T) {
	for _, prefix := range []string{"", "ansible.builtin.", "ansible.legacy."} {
		for _, action := range []string{"include_tasks", "import_tasks", "include", "include_vars"} {
			t.Run(prefix+action, func(t *testing.T) {
				repo := t.TempDir()
				writeFile(t, repo, "playbooks/site.yml", "- hosts: all\n  tasks:\n    - block:\n        - "+prefix+action+": ../shared/tasks.yml\n")
				writeFile(t, repo, "shared/tasks.yml", "- debug: msg=shared\n")
				if _, whole := resolvePlaybookSnapshotPaths(repo, "playbooks/site.yml"); !whole {
					t.Error("want the whole repository captured for a loose include")
				}
			})
		}
		for _, action := range []string{"include_role", "import_role"} {
			for _, key := range []string{"name", "role"} {
				t.Run(prefix+action+" "+key, func(t *testing.T) {
					repo := t.TempDir()
					writeFile(t, repo, "site.yml", "- hosts: all\n  tasks:\n    - "+prefix+action+":\n        "+key+": web\n")
					writeFile(t, repo, "roles/web/tasks/main.yml", "- debug: msg=web\n")
					paths, whole := resolvePlaybookSnapshotPaths(repo, "site.yml")
					if whole || !slices.Contains(paths, "roles/web") {
						t.Errorf("paths = %v, whole = %v, want a lean capture with roles/web", paths, whole)
					}
				})
			}
		}
		t.Run(prefix+"import_playbook", func(t *testing.T) {
			repo := t.TempDir()
			writeFile(t, repo, "site.yml", "- "+prefix+"import_playbook: other/play.yml\n")
			writeFile(t, repo, "other/play.yml", "- hosts: all\n")
			paths, whole := resolvePlaybookSnapshotPaths(repo, "site.yml")
			if whole || !slices.Contains(paths, "other/play.yml") {
				t.Errorf("paths = %v, whole = %v, want a lean capture with other/play.yml", paths, whole)
			}
		})
	}
}

// The play reads the repository's ansible.cfg, so a lean snapshot carries the repository content
// that file points at: a role found through roles_path is otherwise missing from the job.
func TestResolveSnapshotPaths_CarriesWhatAnsibleCfgPointsAt(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "ansible.cfg", "[defaults]\ngathering = smart\nroles_path = ./shared/roles:/opt/roles:~/roles\nfilter_plugins: plugins/filter ; site filters\n# library = docs\n")
	writeFile(t, repo, "playbooks/x/site.yml", "- hosts: all\n  roles:\n    - web\n")
	writeFile(t, repo, "shared/roles/web/tasks/main.yml", "- debug: msg=web\n")
	writeFile(t, repo, "plugins/filter/f.py", "\n")
	writeFile(t, repo, "docs/README.md", "unrelated\n")

	paths, whole := resolvePlaybookSnapshotPaths(repo, "playbooks/x/site.yml")
	if whole {
		t.Fatal("want a lean capture")
	}
	for _, want := range []string{"ansible.cfg", "shared/roles", "plugins/filter"} {
		if !slices.Contains(paths, want) {
			t.Errorf("paths = %v, want %q in it", paths, want)
		}
	}
	if slices.Contains(paths, "docs") {
		t.Errorf("paths = %v, want nothing for a commented-out setting", paths)
	}
}

// archived returns the regular files of a playbook's snapshot by name.
func archived(t *testing.T, repo, playbook string) (files map[string]string, whole bool) {
	t.Helper()
	data, whole, err := BuildPlaybookSnapshot(t.Context(), repo, playbook)
	if err != nil {
		t.Fatalf("BuildPlaybookSnapshot: %v", err)
	}
	return extracted(t, data), whole
}

// extracted returns the files a snapshot holds, by name.
func extracted(t *testing.T, data []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			files[h.Name] = string(b)
		}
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
		// whole is whether the case exercises the whole-repository capture.
		whole bool
	}{
		{"configured paths", map[string]string{
			"ansible.cfg": "[defaults]\nroles_path = ../outside:up/outside:meta:meta/hooks:sub/.git\nlibrary = meta/config\n",
			"site.yml":    "- hosts: all\n  roles: [web]\n",
		}, false},
		{"roles", map[string]string{
			"site.yml": "- hosts: all\n  roles: [../up/outside, ../meta/hooks, ../meta, ../.git]\n",
		}, false},
		{"imported playbooks", map[string]string{
			"site.yml": "- import_playbook: ../outside/secret.yml\n- import_playbook: up/outside/secret.yml\n- import_playbook: meta/config\n",
		}, true},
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
			files, whole := archived(t, repo, "site.yml")
			if whole != tt.whole {
				t.Errorf("whole repository = %v, want %v", whole, tt.whole)
			}
			if _, ok := files["site.yml"]; !ok {
				t.Errorf("snapshot = %v, want the playbook in it", files)
			}
			for name, content := range files {
				if strings.Contains(content, marker) {
					t.Errorf("the snapshot holds %s with content from outside the repository's own files", name)
				}
			}
		})
	}
}

// Ansible finds a role under any configured roles_path, the repository root included, and beside
// the playbook. A snapshot holds it wherever it is.
func TestBuildPlaybookSnapshot_HoldsRolesOutsideRolesDirectories(t *testing.T) {
	tests := []struct{ name, cfg, playbook, role string }{
		{"roles_path is the root", "[defaults]\nroles_path = .\n", "site.yml", "web"},
		{"roles_path lists the root", "[defaults]\nroles_path = shared:./ ; both\n", "plays/site.yml", "web"},
		{"roles_path through the working directory", "[defaults]\nroles_path = {{CWD}}/shared\n", "plays/site.yml", "shared/web"},
		{"beside the playbook", "", "plays/site.yml", "plays/web"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := t.TempDir()
			if tt.cfg != "" {
				writeFile(t, repo, "ansible.cfg", tt.cfg)
			}
			writeFile(t, repo, tt.playbook, "- hosts: all\n  roles: [web]\n")
			writeFile(t, repo, tt.role+"/tasks/main.yml", "[]\n")
			files, _ := archived(t, repo, tt.playbook)
			if _, ok := files[tt.role+"/tasks/main.yml"]; !ok {
				t.Errorf("snapshot = %v, want the role %s in it", files, tt.role)
			}
		})
	}
}

// An imported playbook finds its roles and files beside itself, not beside the playbook that
// imports it, so both places are captured. A role of the same name in each is a different role.
func TestBuildPlaybookSnapshot_HoldsWhatAnImportedPlaybookFindsBesideIt(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "site.yml", "- ansible.builtin.import_playbook: deploy/web.yml\n- hosts: all\n  roles:\n    - web\n")
	writeFile(t, repo, "roles/web/tasks/main.yml", "- debug: msg=root\n")
	writeFile(t, repo, "deploy/web.yml", "- hosts: all\n  roles:\n    - web\n")
	writeFile(t, repo, "deploy/roles/web/tasks/main.yml", "- debug: msg=deploy\n")
	writeFile(t, repo, "deploy/roles/web/meta/main.yml", "dependencies:\n  - common\n")
	writeFile(t, repo, "deploy/roles/common/tasks/main.yml", "- debug: msg=common\n")
	writeFile(t, repo, "deploy/group_vars/all.yml", "k: v\n")
	writeFile(t, repo, "docs/README.md", "unrelated\n")

	files, whole := archived(t, repo, "site.yml")
	if whole {
		t.Fatal("want a lean capture")
	}
	for _, want := range []string{
		"roles/web/tasks/main.yml", "deploy/web.yml", "deploy/roles/web/tasks/main.yml",
		"deploy/roles/common/tasks/main.yml", "deploy/group_vars/all.yml",
	} {
		if _, ok := files[want]; !ok {
			t.Errorf("the snapshot lacks %s", want)
		}
	}
	if _, ok := files["docs/README.md"]; ok {
		t.Error("the snapshot holds unrelated content")
	}
}

// Only the ansible.cfg the play reads decides what is captured: the root's, when there is one.
func TestResolveSnapshotPaths_IgnoresAnAnsibleCfgThePlayDoesNotRead(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "playbooks/x/site.yml", "- hosts: all\n")
	writeFile(t, repo, "playbooks/x/ansible.cfg", "[defaults]\nroles_path = {{CWD}}\n")
	if _, whole := resolvePlaybookSnapshotPaths(repo, "playbooks/x/site.yml"); !whole {
		t.Error("without a root file, the playbook's own names the repository root: want the whole repository")
	}
	writeFile(t, repo, "ansible.cfg", "[defaults]\ngathering = smart\n")
	if paths, whole := resolvePlaybookSnapshotPaths(repo, "playbooks/x/site.yml"); whole {
		t.Error("the unused ansible.cfg forced a capture of the whole repository")
	} else if !slices.Contains(paths, "ansible.cfg") {
		t.Errorf("paths = %v, want the root ansible.cfg", paths)
	}
}

// A role is looked for beside the playbook that asks for it. A folder of the same name beside another
// playbook is not that role, and one too large for a snapshot would stop the job.
func TestResolveSnapshotPaths_LooksForARoleOnlyBesideThePlaybookThatAsksForIt(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "site.yml", "- import_playbook: deploy/preflight.yml\n- hosts: all\n  roles: [web]\n")
	writeFile(t, repo, "roles/web/meta/main.yml", "dependencies: [common]\n")
	writeFile(t, repo, "roles/common/tasks/main.yml", "[]\n")
	writeFile(t, repo, "deploy/preflight.yml", "- hosts: all\n  roles: [check]\n")
	for _, role := range []string{"check", "web", "common"} {
		writeFile(t, repo, "deploy/roles/"+role+"/tasks/main.yml", "[]\n")
	}
	paths, whole := resolvePlaybookSnapshotPaths(repo, "site.yml")
	if whole {
		t.Fatal("want a lean capture")
	}
	for role, want := range map[string]bool{
		"roles/web": true, "roles/common": true, "deploy/roles/check": true,
		"deploy/roles/web": false, "deploy/roles/common": false,
	} {
		if got := slices.Contains(paths, role); got != want {
			t.Errorf("%s captured = %v, want %v (paths %v)", role, got, want, paths)
		}
	}
}

// The play reads an ansible.cfg that is a symbolic link, so what it names is captured. A relative path
// in it is relative to the link.
func TestResolveSnapshotPaths_ReadsALinkedAnsibleCfg(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "playbooks/x/site.yml", "- hosts: all\n")
	writeFile(t, repo, "shared/ansible.cfg", "[defaults]\nroles_path = {{CWD}}\n")
	if err := os.Symlink("../../shared/ansible.cfg", filepath.Join(repo, "playbooks/x/ansible.cfg")); err != nil {
		t.Fatal(err)
	}
	if _, whole := resolvePlaybookSnapshotPaths(repo, "playbooks/x/site.yml"); !whole {
		t.Error("the linked ansible.cfg names the repository root, which was not captured whole")
	}
}

// A job that installs Galaxy content searches the roles directory of the playbook it runs for every
// play, so an imported playbook in another directory finds a role there too.
func TestResolveSnapshotPaths_FindsAnImportedPlaybooksRoleBesideTheOneThatRuns(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "plays/site.yml", "- import_playbook: deploy/web.yml\n")
	writeFile(t, repo, "plays/requirements.yml", "roles:\n  - name: acme.base\n")
	writeFile(t, repo, "plays/deploy/web.yml", "- hosts: all\n  roles: [web]\n")
	writeFile(t, repo, "plays/roles/web/meta/main.yml", "dependencies: [common]\n")
	writeFile(t, repo, "plays/roles/common/tasks/main.yml", "[]\n")
	writeFile(t, repo, "plays/roles/unused/tasks/main.yml", "[]\n")
	paths, whole := resolvePlaybookSnapshotPaths(repo, "plays/site.yml")
	if whole {
		t.Fatal("want a lean capture")
	}
	for role, want := range map[string]bool{"plays/roles/web": true, "plays/roles/common": true, "plays/roles/unused": false} {
		if got := slices.Contains(paths, role); got != want {
			t.Errorf("%s captured = %v, want %v (paths %v)", role, got, want, paths)
		}
	}
}

// The repository's author decides how many playbooks import each other and how large they are. Past a
// bound the walk stops, and the whole repository is captured.
func TestResolveSnapshotPaths_BoundsTheImportedPlaybooks(t *testing.T) {
	chain := func(t *testing.T, repo string, n int) {
		for i := range n {
			writeFile(t, repo, fmt.Sprintf("p%d.yml", i), fmt.Sprintf("- import_playbook: p%d.yml\n", i+1))
		}
		writeFile(t, repo, fmt.Sprintf("p%d.yml", n), "- hosts: all\n")
	}
	large := "- hosts: all\n#" + strings.Repeat("x", 6<<20) + "\n"
	for _, tt := range []struct {
		name  string
		seed  func(t *testing.T, repo string)
		whole bool
	}{
		{"as many as the bound", func(t *testing.T, repo string) { chain(t, repo, maxPlaybooks-1) }, false},
		{"one more", func(t *testing.T, repo string) { chain(t, repo, maxPlaybooks) }, true},
		{"files that together are too large", func(t *testing.T, repo string) {
			writeFile(t, repo, "p0.yml", "- import_playbook: a.yml\n- import_playbook: b.yml\n- import_playbook: c.yml\n")
			for _, name := range []string{"a.yml", "b.yml", "c.yml"} {
				writeFile(t, repo, name, large)
			}
		}, true},
		{"the same file imported again", func(t *testing.T, repo string) {
			writeFile(t, repo, "p0.yml", strings.Repeat("- import_playbook: a.yml\n", 10))
			writeFile(t, repo, "a.yml", large)
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			repo := t.TempDir()
			tt.seed(t, repo)
			if _, whole := resolvePlaybookSnapshotPaths(repo, "p0.yml"); whole != tt.whole {
				t.Errorf("whole repository = %t, want %t", whole, tt.whole)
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
			data, _, err := BuildPlaybookSnapshot(t.Context(), repo, "site.yml")
			if err != nil {
				return // refused is as good
			}
			gz, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			tr := tar.NewReader(gz)
			for {
				hdr, err := tr.Next()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(tr)
				if err != nil {
					t.Fatal(err)
				}
				if !filepath.IsLocal(hdr.Name) || strings.Contains(string(body), secret) {
					t.Errorf("the snapshot holds %s", hdr.Name)
				}
			}
		})
	}
}

// Without a requirements file a job installs nothing, and then no play searches the roles directory
// of the playbook the job runs but that playbook's own.
func TestResolveSnapshotPaths_LeavesOutTheOtherCopyOfARoleWithoutRequirements(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "plays/site.yml", "- import_playbook: deploy/web.yml\n")
	writeFile(t, repo, "plays/deploy/web.yml", "- hosts: all\n  roles: [web]\n")
	writeFile(t, repo, "plays/deploy/roles/web/tasks/main.yml", "[]\n")
	writeFile(t, repo, "plays/roles/web/tasks/main.yml", "[]\n")
	for _, tt := range []struct {
		requirements string
		want         bool
	}{{"", false}, {"plays/roles/requirements.yml", true}} {
		if tt.requirements != "" {
			writeFile(t, repo, tt.requirements, "roles:\n  - name: acme.base\n")
		}
		paths, whole := resolvePlaybookSnapshotPaths(repo, "plays/site.yml")
		if whole || !slices.Contains(paths, "plays/deploy/roles/web") {
			t.Errorf("requirements %q: paths = %v (whole %v), want the imported playbook's role", tt.requirements, paths, whole)
		}
		if got := slices.Contains(paths, "plays/roles/web"); got != tt.want {
			t.Errorf("requirements %q: plays/roles/web captured = %v, want %v", tt.requirements, got, tt.want)
		}
	}
}

// A requirements file that is a link inside the repository is captured and installed, so it counts.
func TestResolveSnapshotPaths_ALinkedRequirementsFileCounts(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "plays/site.yml", "- import_playbook: deploy/web.yml\n")
	writeFile(t, repo, "plays/deploy/web.yml", "- hosts: all\n  roles: [web]\n")
	writeFile(t, repo, "plays/roles/web/tasks/main.yml", "[]\n")
	writeFile(t, repo, "shared/galaxy.yml", "roles:\n  - name: acme.base\n")
	if err := os.Symlink("../shared/galaxy.yml", filepath.Join(repo, "plays", "requirements.yml")); err != nil {
		t.Fatal(err)
	}
	paths, whole := resolvePlaybookSnapshotPaths(repo, "plays/site.yml")
	if whole || !slices.Contains(paths, "plays/roles/web") {
		t.Errorf("paths = %v (whole %v), want plays/roles/web", paths, whole)
	}
}
