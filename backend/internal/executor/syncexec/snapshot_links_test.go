// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
	"github.com/michielvha/stackweaver/core/models"
)

// symlink makes a link in the repository, with the directories it is in.
func symlink(t *testing.T, repo, link, target string) {
	t.Helper()
	name := filepath.Join(repo, link)
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
}

// restored builds a repository's playbook snapshot and unpacks it as the job does.
func restored(t *testing.T, repo string) (dir string, data []byte) {
	t.Helper()
	data, _, err := BuildPlaybookSnapshot(t.Context(), repo)
	if err != nil {
		t.Fatalf("BuildPlaybookSnapshot: %v", err)
	}
	dir = t.TempDir()
	if err := executor.ExtractPlaybookSnapshot(bytes.NewReader(data), dir); err != nil {
		t.Fatalf("ExtractPlaybookSnapshot: %v", err)
	}
	return dir, data
}

// Repositories share variables, roles and plugins between playbook directories through symbolic
// links. A job finds the same content through them as in the repository.
func TestPlaybookSnapshot_KeepsLinksInsideTheRepository(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		links map[string]string
		// want is the content the job reads at each path.
		want map[string]string
	}{
		{
			"variables",
			map[string]string{"group_vars/all.yml": "a: 1\n"},
			map[string]string{"playbooks/group_vars": "../group_vars"},
			map[string]string{"playbooks/group_vars/all.yml": "a: 1\n"},
		},
		{
			"variables outside the captured places",
			map[string]string{"inventory/group_vars/all.yml": "a: 1\n"},
			map[string]string{"playbooks/group_vars": "../inventory/group_vars"},
			map[string]string{"playbooks/group_vars/all.yml": "a: 1\n"},
		},
		{
			"a roles directory",
			map[string]string{"shared/roles/web/tasks/main.yml": "[]\n"},
			map[string]string{"playbooks/roles": "../shared/roles"},
			map[string]string{"playbooks/roles/web/tasks/main.yml": "[]\n"},
		},
		{
			"the dependencies of a linked role",
			map[string]string{"shared/web/meta/main.yml": "dependencies: [base]\n", "shared/base/meta/main.yml": "dependencies: [core]\n", "shared/core/tasks/main.yml": "[]\n"},
			map[string]string{"roles/web": "../shared/web"},
			map[string]string{"shared/base/meta/main.yml": "dependencies: [core]\n", "shared/core/tasks/main.yml": "[]\n"},
		},
		{
			"a file in a role",
			map[string]string{"roles/web/tasks/main.yml": "[]\n", "certs/ca.pem": "ca"},
			map[string]string{"roles/web/files/ca.pem": "../../../certs/ca.pem"},
			map[string]string{"roles/web/files/ca.pem": "ca"},
		},
		{
			"a link to a link",
			map[string]string{"real/all.yml": "a: 1\n"},
			map[string]string{"playbooks/group_vars": "../middle", "middle": "unrelated/../real", "unrelated/x": "../real"},
			map[string]string{"playbooks/group_vars/all.yml": "a: 1\n"},
		},
		{
			"requirements through a linked directory",
			map[string]string{"shared/collections/requirements.yml": "collections: [acme.base]\n"},
			map[string]string{"collections": "shared/collections"},
			map[string]string{"collections/requirements.yml": "collections: [acme.base]\n"},
		},
		{
			"an ansible.cfg",
			map[string]string{"shared/ansible.cfg": "[defaults]\nroles_path = ../vendored\n", "vendored/web/tasks/main.yml": "[]\n"},
			map[string]string{"playbooks/ansible.cfg": "../shared/ansible.cfg"},
			map[string]string{"playbooks/ansible.cfg": "[defaults]\nroles_path = ../vendored\n", "vendored/web/tasks/main.yml": "[]\n"},
		},
		{
			"links that lead to each other's directories",
			map[string]string{"playbooks/files/a": "a", "files/b": "b"},
			map[string]string{"playbooks/files/up": "../../files", "files/down": "../playbooks/files"},
			map[string]string{"playbooks/files/up/b": "b", "files/down/a": "a"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := t.TempDir()
			writeFile(t, repo, "playbooks/site.yml", "- hosts: all\n  roles: [web]\n")
			for file, content := range tt.files {
				writeFile(t, repo, file, content)
			}
			for link, target := range tt.links {
				symlink(t, repo, link, target)
			}
			dir, _ := restored(t, repo)
			for file, want := range tt.want {
				got, err := os.ReadFile(filepath.Join(dir, file)) //nolint:gosec // G304: the test's own directory
				if err != nil || string(got) != want {
					t.Errorf("%s = %q, %v; want %q", file, got, err, want)
				}
			}
		})
	}
}

// A link that leaves the repository, reaches Git's metadata or leads nowhere is not in a snapshot.
func TestPlaybookSnapshot_LeavesOutLinksThatLeaveTheRepository(t *testing.T) {
	parent := t.TempDir()
	repo := filepath.Join(parent, "repo")
	writeFile(t, parent, "outside/secret.yml", "secret")
	writeFile(t, repo, ".git/config", "secret")
	writeFile(t, repo, "site.yml", "- hosts: all\n  vars_files: [x.yml]\n")
	writeFile(t, repo, "files/ok", "ok")
	links := map[string]string{
		"files/outside":  "../../outside",
		"files/back":     "../../repo/files",
		"files/absolute": filepath.Join(repo, "files", "ok"),
		"files/git":      "../.git",
		"files/config":   "../.git/config",
		"files/nowhere":  "missing",
		"files/loop":     "loop",
		"files/indirect": "outside/secret.yml",
	}
	for link, target := range links {
		symlink(t, repo, link, target)
	}
	dir, _ := restored(t, repo)
	for link := range links {
		if _, err := os.Lstat(filepath.Join(dir, link)); err == nil {
			t.Errorf("the job has %s, which leads to %s", link, links[link])
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "files/ok")); err != nil {
		t.Errorf("the job lacks a regular file: %v", err)
	}
}

// The API reads the requirements files of a stored snapshot. It finds what the job finds.
func TestPlaybookSnapshot_RequirementsAreReadThroughLinks(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "site.yml", "- hosts: all\n")
	writeFile(t, repo, "shared/requirements.yml", "collections: [acme.base]\n")
	symlink(t, repo, "collections", "shared")
	symlink(t, repo, "requirements.yml", "shared/requirements.yml")
	_, data := restored(t, repo)
	files, err := cachedesc.ReadSnapshotFiles(bytes.NewReader(data), cachedesc.RequirementsFiles("site.yml"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"collections/requirements.yml", "requirements.yml"} {
		if string(files[name]) != "collections: [acme.base]\n" {
			t.Errorf("%s = %q, want the linked file's content", name, files[name])
		}
	}
}

// A repository's author chooses its links, so many that lead through each other are followed once
// each, and a capture stops with its work item.
func TestCapturePaths_FollowsManyLinksOnce(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "d/file", "x")
	const chain, users = 200, 1000
	detour := strings.Repeat("d/../", 700)
	symlink(t, repo, "c0", "d/file")
	for i := 1; i < chain; i++ {
		symlink(t, repo, "c"+strconv.Itoa(i), detour+"c"+strconv.Itoa(i-1))
	}
	for i := range users {
		symlink(t, repo, "users/"+strconv.Itoa(i), "../c"+strconv.Itoa(chain-1))
	}
	// The work is counted in allocations, which a busy host does not change. Following a link once
	// allocates a few times for each part of its target; the detours are nearly all the parts.
	allocs := testing.AllocsPerRun(1, func() {
		if _, _, err := capturePaths(t.Context(), repo, []string{"."}); err != nil {
			t.Error(err)
		}
	})
	if parts := float64(chain * strings.Count(detour, "/")); allocs > 4*parts {
		t.Errorf("the capture allocated %.0f times for %.0f parts of link targets, want each link followed once", allocs, parts)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := capturePaths(ctx, repo, []string{"."}); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled capture = %v, want context.Canceled", err)
	}
}

// A configuration's archive holds what a walk of the repository finds, in its order. Git allows names
// that are not valid UTF-8.
func TestCaptureTree_IsAWalk(t *testing.T) {
	repo := t.TempDir()
	for _, name := range []string{"a/x", "a-b", "a/y/z", "caf\xe9/file", ".git/config", "sub/.git"} {
		writeFile(t, repo, name, "x")
	}
	data, _, err := captureTree(t.Context(), repo, models.WorkItemConfigurationSnapshot, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, h.Name)
	}
	want := []string{"a/", "a/x", "a/y/", "a/y/z", "a-b", "caf\xe9/", "caf\xe9/file", "sub/"}
	if !slices.Equal(got, want) {
		t.Errorf("archive = %q, want %q", got, want)
	}
}
