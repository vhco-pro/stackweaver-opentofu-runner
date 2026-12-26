// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// keepingGalaxyStub is an ansible-galaxy that keeps a copy of every requirements file it is given,
// named by the kind of install and its turn.
func keepingGalaxyStub(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	writeFile(t, dir, "ansible-galaxy", `#!/bin/sh
rec="$(dirname "$0")"
kind="$1"
n=$(ls "$rec" | grep -c "^$kind-")
while [ $# -gt 0 ]; do
  if [ "$1" = "-r" ]; then cp "$2" "$rec/$kind-$n"; fi
  shift
done
`)
	if err := os.Chmod(filepath.Join(dir, "ansible-galaxy"), 0o700); err != nil { //nolint:gosec // G302: the stub must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

// given returns the requirements ansible-galaxy was given for a kind of install, in turn.
func given(t *testing.T, stub, kind string) []cachedesc.Requirements {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(stub, kind+"-*"))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	var out []cachedesc.Requirements
	for _, f := range files {
		reqs, _, err := readRequirements(f, nil)
		if err != nil {
			t.Fatalf("ansible-galaxy was given an unreadable file: %v", err)
		}
		out = append(out, reqs)
	}
	return out
}

func names(reqs []cachedesc.Requirement) []string {
	var out []string
	for _, r := range reqs {
		out = append(out, strings.TrimSpace(r.Name+" "+r.Version))
	}
	return out
}

// The install is given the repository's requirements without the entries named exactly as an image
// collection, and everything else as it stands.
func TestInstallGalaxyRequirements_LeavesOutImageCollections(t *testing.T) {
	const azure = "azure.azcollection"
	for _, tc := range []struct {
		name, file, body   string
		collections, roles []string
		skipped            []string
		notInstalled       bool // no install ran
		roleList           bool // the file is a bare list of roles, which the collection install refuses
	}{
		{
			name: "a pin beside another collection", body: "collections:\n  - name: azure.azcollection\n    version: 2.7.0\n  - name: community.general\n    version: 9.4.0\n",
			collections: []string{"community.general 9.4.0"}, skipped: []string{"2.7.0"},
		},
		{
			name: "list form, twice", body: "collections:\n  - azure.azcollection\n  - community.general\n  - name: azure.azcollection\n    version: '>=2.0.0'\n    source: https://galaxy.example\n",
			collections: []string{"community.general"}, skipped: []string{"", ">=2.0.0"},
		},
		{
			name: "roles stay", body: "collections:\n  - azure.azcollection\nroles:\n  - name: azure.azcollection\n    version: 1.0.0\n",
			roles: []string{"azure.azcollection 1.0.0"}, skipped: []string{""},
		},
		{name: "nothing left", body: "---\ncollections:\n  - name: azure.azcollection\n    version: 2.7.0\n", skipped: []string{"2.7.0"}, notInstalled: true},
		{name: "nothing left with an empty role list", body: "collections: [azure.azcollection]\nroles: []\n", skipped: []string{""}, notInstalled: true},
		{
			name: "a name that only starts alike", body: "collections:\n  - azure.azcollection_extra\n  - azure\n",
			collections: []string{"azure.azcollection_extra", "azure"},
		},
		{
			name: "a source of another kind", body: "collections:\n  - name: https://git.example/azure.azcollection.git\n    type: git\n    version: main\n  - name: azure.azcollection\n    type: dir\n",
			collections: []string{"https://git.example/azure.azcollection.git main", "azure.azcollection"},
		},
		{name: "the older bare list of roles", body: "- azure.azcollection\n", roles: []string{"azure.azcollection"}, roleList: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := keepingGalaxyStub(t)
			repo := t.TempDir()
			writeFile(t, repo, "requirements.yml", tc.body)
			image := &imageCollections{found: []imageCollection{{name: azure, version: "3.20.0"}}}
			stage, roleStage, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo, Image: image})
			if err != nil {
				t.Fatal(err)
			}
			// Also when nothing is installed: the play then keeps the role search path it has without the
			// setting.
			if stage == "" || roleStage == "" {
				t.Errorf("staged %q and %q", stage, roleStage)
			}
			for _, dir := range []string{stage, roleStage} {
				if info, err := os.Stat(dir); err != nil || !info.IsDir() {
					t.Errorf("the staged directory %q does not exist: %v", dir, err)
				}
			}
			if got := image.skipped[azure]; !slices.Equal(got, tc.skipped) {
				t.Errorf("skipped pins = %q, want %q", got, tc.skipped)
			}
			roles := given(t, stub, "role")
			if tc.notInstalled {
				if len(roles) != 0 || len(given(t, stub, "collection")) != 0 {
					t.Error("an install ran for a file that names only image collections")
				}
			} else {
				if len(roles) != 1 || !slices.Equal(names(roles[0].Roles), tc.roles) {
					t.Errorf("role install got %+v, want roles %v", roles, tc.roles)
				}
				collections := given(t, stub, "collection")
				if tc.roleList {
					if len(collections) != 0 {
						t.Errorf("collection install got a bare list of roles: %+v", collections)
					}
				} else if len(collections) != 1 || !slices.Equal(names(collections[0].Collections), tc.collections) {
					t.Errorf("collection install got %+v, want one with collections %v", collections, tc.collections)
				}
			}
			if raw, err := os.ReadFile(filepath.Join(repo, "requirements.yml")); err != nil || string(raw) != tc.body { //nolint:gosec // G304: the test's own file
				t.Errorf("the repository's file changed to %q, %v", raw, err)
			}
		})
	}
}

// The install writes nothing in the checkout, whose files the play sees, and leaves none of its own
// requirements files behind, also when it fails.
func TestInstallGalaxyRequirements_LeavesTheCheckoutAlone(t *testing.T) {
	const repoURL, commit = "https://git.example/c.git", "0123456789abcdef0123456789abcdef01234567"
	for _, fails := range []bool{false, true} {
		t.Run(fmt.Sprintf("fails %v", fails), func(t *testing.T) {
			stub := keepingGalaxyStub(t)
			repo, job := t.TempDir(), t.TempDir()
			// The names an earlier version wrote to: a tracked file, and a link to one.
			files := map[string]string{
				"requirements.yml":                    "collections:\n  - azure.azcollection\n  - name: " + repoURL + "\n    type: git\n    version: " + commit + "\n",
				".stackweaver-image-requirements.yml": "tracked\n",
				"site.yml":                            "- hosts: all\n",
			}
			for name, body := range files {
				writeFile(t, repo, name, body)
			}
			if err := os.Symlink("site.yml", filepath.Join(repo, ".stackweaver-requirements.yml")); err != nil {
				t.Fatal(err)
			}
			// What the checkout holds while ansible-galaxy runs is recorded, and what it was given.
			script := "#!/bin/sh\nLC_ALL=C ls -A '" + repo + "' > '" + stub + "/during'\nwhile [ $# -gt 0 ]; do if [ \"$1\" = \"-r\" ]; then cp \"$2\" '" + stub + "/given'; fi; shift; done\n"
			if fails {
				script += "exit 1\n"
			}
			if err := os.WriteFile(filepath.Join(stub, "ansible-galaxy"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
				t.Fatal(err)
			}
			archive := gitSourceArchive(t, map[string]string{"galaxy.yml": "namespace: acme\nname: c\nversion: 1.0.0\n"})
			entry := cachedEntry(runnercontract.CacheKindGit, repoURL, commit, archive)
			reader, _ := cacheReader(t, map[string][]byte{entry.Path: archive})
			_, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, GalaxyInstall{
				JobDir: job, RepoDir: repo, Image: &imageCollections{found: []imageCollection{{name: "azure.azcollection"}}},
				Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{entry}},
			})
			if fails != (err != nil) {
				t.Fatalf("the install answered %v", err)
			}
			if raw, err := os.ReadFile(filepath.Join(stub, "given")); err != nil || strings.Contains(string(raw), "azure") || strings.Contains(string(raw), repoURL) { //nolint:gosec // G304: the stub's own record
				t.Errorf("the install got %q, %v; want the rewritten requirements", raw, err)
			}
			want := ".stackweaver-image-requirements.yml\n.stackweaver-requirements.yml\nrequirements.yml\nsite.yml\n"
			if raw, err := os.ReadFile(filepath.Join(stub, "during")); err != nil || string(raw) != want { //nolint:gosec // G304: the stub's own record
				t.Errorf("during the install the checkout holds %q, %v; want %q", raw, err, want)
			}
			for name, body := range files {
				if raw, err := os.ReadFile(filepath.Join(repo, name)); err != nil || string(raw) != body { //nolint:gosec // G304: the test's own file
					t.Errorf("%s changed to %q, %v", name, raw, err)
				}
			}
			if left, _ := filepath.Glob(filepath.Join(job, "galaxy", "requirements-*")); len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// An entry that defines what another part of the file refers to cannot be left out alone: the file
// goes to ansible-galaxy as it is, and the link selects the image's copy afterwards.
func TestInstallGalaxyRequirements_AnAnchorInUseIsNotFiltered(t *testing.T) {
	for name, body := range map[string]string{
		"a version":   "collections:\n  - name: azure.azcollection\n    version: &v 2.7.0\n  - name: community.general\n    version: *v\n",
		"a merge":     "collections:\n  - &base\n    name: azure.azcollection\n    version: 2.7.0\n  - <<: *base\n    name: community.general\n",
		"in the role": "collections:\n  - name: azure.azcollection\n    version: &v 2.7.0\nroles:\n  - name: acme.base\n    version: *v\n",
	} {
		t.Run(name, func(t *testing.T) {
			stub := keepingGalaxyStub(t)
			repo := t.TempDir()
			writeFile(t, repo, "requirements.yml", body)
			image := &imageCollections{found: []imageCollection{{name: "azure.azcollection"}}}
			if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo, Image: image}); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(stub, "collection-0")) //nolint:gosec // G304: the stub's own record
			if err != nil || string(raw) != body {
				t.Errorf("the collection install got %q, %v; want the file as it is", raw, err)
			}
			if len(image.skipped) != 0 {
				t.Errorf("skipped %v", image.skipped)
			}
		})
	}
}

// A form the parser does not read, here a YAML merge, goes to ansible-galaxy unfiltered.
func TestInstallGalaxyRequirements_AMergeIsNotFiltered(t *testing.T) {
	const merged = "base: &base\n  collections:\n    - name: azure.azcollection\n      version: 2.7.0\n"
	for name, body := range map[string]string{
		"alone":                        merged + "<<: *base\n",
		"in the entry":                 "x: &x\n  name: azure.azcollection\ncollections:\n  - <<: *x\n    version: 2.7.0\n",
		"beside a filtered one's file": merged + "<<: *base\nroles: []\n",
	} {
		t.Run(name, func(t *testing.T) {
			stub := keepingGalaxyStub(t)
			repo := t.TempDir()
			writeFile(t, repo, "requirements.yml", body)
			image := &imageCollections{found: []imageCollection{{name: "azure.azcollection"}}}
			if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo, Image: image}); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(stub, "collection-0")) //nolint:gosec // G304: the stub's own record
			if err != nil || string(raw) != body {
				t.Errorf("the collection install got %q, %v; want the file as it is", raw, err)
			}
			if len(image.skipped) != 0 {
				t.Errorf("skipped %v", image.skipped)
			}
		})
	}
}

// The filter works on the copy in which a cached git source installs from its archive, and keeps it.
func TestInstallGalaxyRequirements_FiltersAfterTheGitCache(t *testing.T) {
	const repoURL, commit = "https://git.example/c.git", "0123456789abcdef0123456789abcdef01234567"
	stub := keepingGalaxyStub(t)
	repo := t.TempDir()
	writeFile(t, repo, "requirements.yml", "collections:\n  - name: azure.azcollection\n    version: 2.7.0\n  - name: "+repoURL+"\n    type: git\n    version: "+commit+"\n")
	archive := gitSourceArchive(t, map[string]string{"galaxy.yml": "namespace: acme\nname: c\nversion: 1.0.0\n"})
	entry := cachedEntry(runnercontract.CacheKindGit, repoURL, commit, archive)
	reader, _ := cacheReader(t, map[string][]byte{entry.Path: archive})
	image := &imageCollections{found: []imageCollection{{name: "azure.azcollection"}}}
	if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, GalaxyInstall{
		JobDir: t.TempDir(), RepoDir: repo, Image: image,
		Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{entry}},
	}); err != nil {
		t.Fatal(err)
	}
	got := given(t, stub, "collection")
	if len(got) != 1 || len(got[0].Collections) != 1 || got[0].Collections[0].Type != "dir" {
		t.Fatalf("collection install got %+v, want the git source's verified directory alone", got)
	}
	if want := []string{"2.7.0"}; !slices.Equal(image.skipped["azure.azcollection"], want) {
		t.Errorf("skipped %v, want %v", image.skipped, want)
	}
}
