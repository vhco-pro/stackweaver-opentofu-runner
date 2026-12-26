// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The listing names each copy by the path it is under, in the order of the paths' names. The copy a
// job takes is the one Ansible would load: a configured path before the bundled collections.
func TestImageCopies_TakesTheCopyAnsibleWouldLoad(t *testing.T) {
	const bundled, added, home = "/opt/venv/lib/python3.14/site-packages/ansible_collections", "/usr/share/ansible/collections/ansible_collections", "/home/x/.ansible/collections/ansible_collections"
	listing := `{"` + home + `": {"acme.home": {"version": "0.1.0"}},
"` + bundled + `": {"azure.azcollection": {"version": "3.20.0"}, "acme.tools": {"version": "1.0.0"}},
"` + added + `": {"acme.tools": {"version": "2.0.0"}, "acme.home": {"version": "0.2.0"}}}`
	for _, tc := range []struct {
		name string
		env  []string
		want map[string]imageCollection
	}{
		{"default paths", []string{"HOME=/home/x"}, map[string]imageCollection{
			"azure.azcollection": {"azure.azcollection", "3.20.0", bundled + "/azure/azcollection"},
			"acme.tools":         {"acme.tools", "2.0.0", added + "/acme/tools"},
			"acme.home":          {"acme.home", "0.1.0", home + "/acme/home"},
		}},
		{"Ansible's home before HOME", []string{"HOME=/elsewhere", "ANSIBLE_HOME=/home/x/.ansible"}, map[string]imageCollection{
			"acme.home": {"acme.home", "0.1.0", home + "/acme/home"},
		}},
		{"a job's own empty home", []string{"HOME=/home/x", "HOME=/job", "ANSIBLE_HOME=/job/.ansible"}, map[string]imageCollection{
			"acme.home": {"acme.home", "0.2.0", added + "/acme/home"},
		}},
		{"configured paths in their order", []string{"HOME=/home/x", "ANSIBLE_COLLECTIONS_PATH=" + filepath.Dir(added) + ":" + home}, map[string]imageCollection{
			"acme.home": {"acme.home", "0.2.0", added + "/acme/home"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copies, err := imageCopies([]byte(listing), tc.env)
			if err != nil {
				t.Fatal(err)
			}
			for name, want := range tc.want {
				if got := copies[name]; got != want {
					t.Errorf("%s = %+v, want %+v", name, got, want)
				}
			}
			if _, ok := copies["no.such"]; ok {
				t.Error("a collection that is not listed was found")
			}
		})
	}
	if _, err := imageCopies([]byte("ERROR! no JSON"), nil); err == nil {
		t.Error("a listing that is not JSON was accepted")
	}
	if copies, err := imageCopies([]byte("{}"), nil); err != nil || len(copies) != 0 {
		t.Errorf("an empty listing = %v, %v", copies, err)
	}
}

// Ansible prefers a collection in a collections directory beside a playbook over any other copy.
func TestRepositoryCopy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []string
		link  [2]string // a symbolic link and its target
		want  string
	}{
		{name: "none", files: []string{"site.yml", "collections/requirements.yml"}},
		{name: "beside the entry playbook", files: []string{"collections/ansible_collections/acme/tools/galaxy.yml"}, want: "collections/ansible_collections/acme/tools"},
		{name: "beside a playbook in a subdirectory", files: []string{"site.yml", "plays/web/collections/ansible_collections/acme/tools/README.md"}, want: "plays/web/collections/ansible_collections/acme/tools"},
		{name: "another collection", files: []string{"collections/ansible_collections/acme/other/galaxy.yml", "collections/ansible_collections/tools/acme/galaxy.yml"}},
		{name: "a directory that is no collections directory", files: []string{"docs/ansible_collections/acme/tools/galaxy.yml"}},
		{name: "a file of the name", files: []string{"collections/ansible_collections/acme/tools"}},
		{name: "through a link", files: []string{"vendor/ansible_collections/acme/tools/galaxy.yml"}, link: [2]string{"plays/collections", "../vendor"}, want: "plays/collections/ansible_collections/acme/tools"},
		{name: "in the clone's own data", files: []string{".git/collections/ansible_collections/acme/tools/x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			for _, f := range tc.files {
				writeFile(t, repo, f, "x\n")
			}
			if tc.link[0] != "" {
				link := filepath.Join(repo, tc.link[0])
				if err := os.MkdirAll(filepath.Dir(link), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(tc.link[1], link); err != nil {
					t.Fatal(err)
				}
			}
			got, err := repositoryCopies(repo, []string{"acme.tools", "azure.azcollection"})
			if err != nil {
				t.Fatal(err)
			}
			if got["acme.tools"] != tc.want {
				t.Errorf("copy of acme.tools = %q, want %q", got["acme.tools"], tc.want)
			}
			if got["azure.azcollection"] != "" {
				t.Errorf("copy of azure.azcollection = %q, want none", got["azure.azcollection"])
			}
		})
	}
}

// The listing runs in an empty directory with an empty configuration, so nothing the repository or
// the job configures can stand in for the image's copy.
func TestFindImageCollections_AsksTheImageAlone(t *testing.T) {
	stub := t.TempDir()
	writeFile(t, stub, "ansible-galaxy", `#!/bin/sh
rec="$(dirname "$0")"
echo "$@" > "$rec/args"
ls -A > "$rec/ls"
wc -c < "$ANSIBLE_CONFIG" > "$rec/cfg"
env > "$rec/env"
echo "[WARNING]: a warning" >&2
echo '{"/usr/share/ansible/collections/ansible_collections": {"acme.tools": {"version": "2.0.0"}}}'
`)
	if err := os.Chmod(filepath.Join(stub, "ansible-galaxy"), 0o700); err != nil { //nolint:gosec // G302: the stub must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", stub+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("RUNNER_TOKEN", "a-launcher-secret")
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(stub, name)) //nolint:gosec // G304: the test's own directory
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(data))
	}

	found, err := findImageCollections(t.Context(), []string{"acme.tools"}, "registry.example/ansible:1", t.TempDir(), []string{"HOME=/job"})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0] != (imageCollection{"acme.tools", "2.0.0", "/usr/share/ansible/collections/ansible_collections/acme/tools"}) {
		t.Errorf("found %+v", found)
	}
	if got := read("args"); got != "collection list --format json" {
		t.Errorf("ansible-galaxy arguments = %q", got)
	}
	if got := read("ls"); got != "" {
		t.Errorf("ran in a directory that holds %q", got)
	}
	if got := read("cfg"); got != "0" {
		t.Errorf("ANSIBLE_CONFIG names a file of %s bytes, want an empty one", got)
	}
	env := read("env")
	if strings.Contains(env, "a-launcher-secret") {
		t.Error("the launcher's token reached ansible-galaxy")
	}
	if !strings.Contains(env, "HOME=/job\n") {
		t.Error("the job's own home did not reach ansible-galaxy")
	}

	for _, tc := range []struct{ image, want string }{
		{"registry.example/ansible:1", "The project takes no.such from the job image, and the image registry.example/ansible:1 does not contain it."},
		{"", "The project takes no.such from the job image, and the image does not contain it."},
	} {
		_, err = findImageCollections(t.Context(), []string{"acme.tools", "no.such"}, tc.image, t.TempDir(), nil)
		if err == nil || err.Error() != tc.want {
			t.Errorf("a collection the image lacks = %v, want %q", err, tc.want)
		}
	}
}
