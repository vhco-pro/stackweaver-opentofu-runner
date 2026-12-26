// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor/ansibleexec/galaxytest"
)

// The cases of a project's image collections (#1600) that run the real Ansible. make
// test-ansible-job-image runs them in the Ansible job image against a loopback Galaxy server, and
// fails when a program is missing or a case did not run. The other suites skip them on a host
// without the programs.

// realAnsible requires the real ansible-playbook and ansible-galaxy on PATH.
func realAnsible(t *testing.T) {
	t.Helper()
	for _, name := range []string{"ansible-playbook", "ansible-galaxy"} {
		if _, err := exec.LookPath(name); err != nil {
			if os.Getenv("REQUIRE_ANSIBLE_GALAXY") != "" {
				t.Fatalf("finding %s: %v", name, err)
			}
			t.Skipf("needs %s on PATH; run this test binary in the Ansible job image", name)
		}
	}
}

// The real ansible-galaxy resolves a version, a dependency and an artifact from the fixture server,
// and the real ansible-playbook loads the module of what it installed.
func TestGalaxyFixture_ServesTheRealAnsible(t *testing.T) {
	realAnsible(t)
	old := galaxytest.Collection{Namespace: "acme", Name: "tools", Version: "1.0.0"}
	extra := galaxytest.Collection{Namespace: "acme", Name: "extra", Version: "3.0.0", Dependencies: map[string]string{"acme.tools": "<2.0.0"}}
	server := galaxytest.NewServer(t, old, galaxytest.Collection{Namespace: "acme", Name: "tools", Version: "2.0.0"}, extra)
	cp := nestedPlaybookJob(t, map[string]any{
		"inventory_content": `{"all": {"hosts": {"localhost": {"ansible_connection": "local"}}}}`,
		"mirror":            map[string]any{"galaxy_servers": []map[string]any{{"name": "hub", "url": server.URL + "/"}}},
	}, map[string]string{
		"requirements.yml":     "collections:\n  - name: acme.extra\n    version: 3.0.0\n",
		"playbooks/x/site.yml": whichPlay(old, extra),
	})
	run := runJob(t, cp, Options{})
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v; events %+v; output:\n%s", run.result, cp.recorded(), strings.Join(cp.outputs, "\n"))
	}
	if got := server.Downloaded(); !slices.Equal(got, []string{"acme.extra 3.0.0", "acme.tools 1.0.0"}) {
		t.Errorf("downloaded %v, want the requirement and the dependency's newest allowed version", got)
	}
	wantCopies(t, cp, map[string]string{"acme.tools": "1.0.0", "acme.extra": "3.0.0"})
}

// whichPlay is a playbook that prints, for each collection, the version of the copy its module was
// loaded from.
func whichPlay(collections ...galaxytest.Collection) string {
	var b strings.Builder
	b.WriteString("- hosts: all\n  gather_facts: false\n  tasks:\n")
	for _, c := range collections {
		b.WriteString("    - " + c.Module() + ":\n      register: result\n")
		b.WriteString("    - ansible.builtin.debug:\n        msg: \"loaded " + c.FQCN() + "={{ result.loaded }};\"\n")
	}
	return b.String()
}

// wantCopies asserts the copy of each collection the play loaded.
func wantCopies(t *testing.T, cp *fakeControlPlane, want map[string]string) {
	t.Helper()
	output := strings.Join(cp.outputs, "\n")
	for name, version := range want {
		if !strings.Contains(output, "loaded "+name+"="+version+";") {
			t.Errorf("the play did not load %s %s; output:\n%s", name, version, output)
		}
	}
}

// installInImage puts a collection into a collections directory of the job image for the test: the
// Makefile target mounts an empty one there. No other host's directory is written to.
func installInImage(t *testing.T, c galaxytest.Collection) {
	t.Helper()
	realAnsible(t)
	if os.Getenv("REQUIRE_ANSIBLE_GALAXY") == "" {
		t.Skip("installs into the image's collections; run make test-ansible-job-image")
	}
	root := c.Install(t, "/usr/share/ansible/collections")
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Errorf("removing the image's %s: %v", c.FQCN(), err)
		}
	})
}

// imageCollectionJob is a job against server whose project takes names from the job image.
func imageCollectionJob(t *testing.T, server *galaxytest.Server, files map[string]string, names ...string) *fakeControlPlane {
	t.Helper()
	artifacts := map[string]any{
		"inventory_content": `{"all": {"hosts": {"localhost": {"ansible_connection": "local"}}}}`,
		"mirror":            map[string]any{"galaxy_servers": []map[string]any{{"name": "hub", "url": server.URL + "/"}}},
	}
	if len(names) > 0 {
		artifacts["image_collections"], artifacts["job_image"] = names, "registry.example/ansible:1"
	}
	return nestedPlaybookJob(t, artifacts, files)
}

func completes(t *testing.T, cp *fakeControlPlane) {
	t.Helper()
	if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
		t.Fatalf("result = %+v; events %+v; output:\n%s", run.result, cp.recorded(), strings.Join(cp.outputs, "\n"))
	}
}

func wantImageEvent(t *testing.T, cp *fakeControlPlane, want string) {
	t.Helper()
	if got := imageCollectionEvents(cp); len(got) != 1 || got[0].Event != "image_collection" || got[0].Stdout != want+"\n" {
		t.Errorf("events = %+v, want %q", got, want)
	}
}

var (
	oldTools   = galaxytest.Collection{Namespace: "acme", Name: "tools", Version: "1.0.0"}
	imageTools = galaxytest.Collection{Namespace: "acme", Name: "tools", Version: "2.0.0"}
	extra      = galaxytest.Collection{Namespace: "acme", Name: "extra", Version: "3.0.0"}
	needsOld   = galaxytest.Collection{Namespace: "acme", Name: "extra", Version: "3.0.0", Dependencies: map[string]string{"acme.tools": "<2.0.0"}}
)

// The repository pins the old release beside another collection: the job runs the image's copy,
// installs the other one and never has the old release.
func TestImageCollections_APinIsReplaced(t *testing.T) {
	installInImage(t, imageTools)
	server := galaxytest.NewServer(t, oldTools, extra)
	cp := imageCollectionJob(t, server, map[string]string{
		"collections/requirements.yml": "collections:\n  - name: acme.tools\n    version: 1.0.0\n  - name: acme.extra\n    version: 3.0.0\n",
		"playbooks/x/site.yml": whichPlay(oldTools, extra) + `    - ansible.builtin.shell: grep -rlF --include=which.py 'loaded="1.0.0"' {{ playbook_dir }}/../../.. || true
      register: old
    - ansible.builtin.debug:
        msg: "old copies [{{ old.stdout }}]"
`,
	}, "acme.tools")
	completes(t, cp)
	wantCopies(t, cp, map[string]string{"acme.tools": "2.0.0", "acme.extra": "3.0.0"})
	if !strings.Contains(strings.Join(cp.outputs, "\n"), "old copies []") {
		t.Errorf("the job's directory holds the old release; output:\n%s", strings.Join(cp.outputs, "\n"))
	}
	if got := server.Downloaded(); !slices.Equal(got, []string{"acme.extra 3.0.0"}) {
		t.Errorf("downloaded %v, want the other collection alone", got)
	}
	wantImageEvent(t, cp, "Using the job image's acme.tools 2.0.0 (project setting); the repository's requirement acme.tools 1.0.0 was not installed")
}

// Another requirement pulls the collection in: the copy it brought is replaced, and both load.
func TestImageCollections_ADependencyIsReplaced(t *testing.T) {
	installInImage(t, imageTools)
	server := galaxytest.NewServer(t, oldTools, needsOld)
	cp := imageCollectionJob(t, server, map[string]string{
		"requirements.yml":     "collections:\n  - name: acme.extra\n    version: 3.0.0\n",
		"playbooks/x/site.yml": whichPlay(oldTools, needsOld),
	}, "acme.tools")
	completes(t, cp)
	if got := server.Downloaded(); !slices.Contains(got, "acme.tools 1.0.0") {
		t.Fatalf("downloaded %v: no dependency was installed, so this proves nothing", got)
	}
	wantCopies(t, cp, map[string]string{"acme.tools": "2.0.0", "acme.extra": "3.0.0"})
	wantImageEvent(t, cp, "Using the job image's acme.tools 2.0.0 (project setting); a copy installed as a dependency was replaced")
}

// Without requirements the image's copy still comes before one on a path the repository configures,
// and roles resolve as before.
func TestImageCollections_WithoutRequirements(t *testing.T) {
	installInImage(t, imageTools)
	files := map[string]string{
		"ansible.cfg": "[defaults]\ncollections_path = vendor\nroles_path = shared\n",
		"playbooks/x/roles/beside/tasks/main.yml": "- ansible.builtin.debug:\n    msg: role beside the playbook\n",
		"shared/configured/tasks/main.yml":        "- ansible.builtin.debug:\n    msg: role on the configured path\n",
		"playbooks/x/site.yml":                    whichPlay(oldTools) + "  roles:\n    - beside\n    - configured\n",
	}
	vendor := oldTools.Install(t, t.TempDir())
	for _, name := range []string{"MANIFEST.json", "FILES.json", "README.md", "meta/runtime.yml", "plugins/modules/which.py"} {
		body, err := os.ReadFile(filepath.Join(vendor, name)) //nolint:gosec // G304: the test's own directory
		if err != nil {
			t.Fatal(err)
		}
		files["vendor/ansible_collections/acme/tools/"+name] = string(body)
	}
	server := galaxytest.NewServer(t)

	without := imageCollectionJob(t, server, files)
	completes(t, without)
	wantCopies(t, without, map[string]string{"acme.tools": "1.0.0"}) // the configured copy is really in reach

	cp := imageCollectionJob(t, server, files, "acme.tools")
	completes(t, cp)
	wantCopies(t, cp, map[string]string{"acme.tools": "2.0.0"})
	for _, role := range []string{"role beside the playbook", "role on the configured path"} {
		if !strings.Contains(strings.Join(cp.outputs, "\n"), role) {
			t.Errorf("the %s did not run", role)
		}
	}
	wantImageEvent(t, cp, "Using the job image's acme.tools 2.0.0 (project setting)")
}

// An image that adds a newer copy to the one bundled with Ansible: the newer one is what Ansible loads.
func TestImageCollections_TheCopyAnsibleWouldLoad(t *testing.T) {
	added := galaxytest.Collection{Namespace: "community", Name: "general", Version: "99.0.0"}
	realAnsible(t)
	copies, err := findImageCollections(t.Context(), []string{added.FQCN()}, "", t.TempDir(), nil)
	if os.Getenv("REQUIRE_ANSIBLE_GALAXY") != "" && (err != nil || copies[0].version == added.Version) {
		t.Fatalf("the image bundles %+v, %v; this needs a bundled copy", copies, err)
	}
	installInImage(t, added)
	cp := imageCollectionJob(t, galaxytest.NewServer(t), map[string]string{"playbooks/x/site.yml": whichPlay(added)}, added.FQCN())
	completes(t, cp)
	wantCopies(t, cp, map[string]string{added.FQCN(): added.Version})
	wantImageEvent(t, cp, "Using the job image's community.general 99.0.0 (project setting)")
}

func TestImageCollections_FailBeforeThePlay(t *testing.T) {
	installInImage(t, imageTools)
	const requirements = "collections:\n  - name: acme.extra\n    version: 3.0.0\n"
	carried := func(dir string) string {
		return "The project takes acme.tools from the job image, and the repository carries its own copy in " + dir + ", which Ansible prefers."
	}
	for _, tc := range []struct {
		name, take, want string
		files            map[string]string
	}{
		{
			"the image lacks it, and the repository configures a path that has it", "acme.missing",
			"The project takes acme.missing from the job image, and the image registry.example/ansible:1 does not contain it.",
			map[string]string{
				"ansible.cfg": "[defaults]\ncollections_path = vendor\n",
				"vendor/ansible_collections/acme/missing/MANIFEST.json": `{"collection_info": {"namespace": "acme", "name": "missing", "version": "1.0.0"}}`,
			},
		},
		{
			"beside the entry playbook", "acme.tools", carried("playbooks/x/collections/ansible_collections/acme/tools"),
			map[string]string{"playbooks/x/collections/ansible_collections/acme/tools/galaxy.yml": "namespace: acme\nname: tools\nversion: 1.0.0\n"},
		},
		{
			"beside an imported playbook", "acme.tools", carried("playbooks/y/collections/ansible_collections/acme/tools"),
			map[string]string{
				"playbooks/x/site.yml": "- import_playbook: ../y/other.yml\n", "playbooks/y/other.yml": whichPlay(oldTools),
				"playbooks/y/collections/ansible_collections/acme/tools/galaxy.yml": "namespace: acme\nname: tools\nversion: 1.0.0\n",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := galaxytest.NewServer(t, extra)
			files := map[string]string{"requirements.yml": requirements, "playbooks/x/site.yml": whichPlay(extra)}
			for name, body := range tc.files {
				files[name] = body
			}
			cp := imageCollectionJob(t, server, files, tc.take)
			run := runJob(t, cp, Options{})
			if run.result.Status != "failed" || run.result.ErrorMessage != tc.want || cp.completion["error_message"] != tc.want {
				t.Errorf("result = %+v, reported %v; want the failure %q", run.result, cp.completion, tc.want)
			}
			var events []string
			for _, ev := range cp.recorded() {
				events = append(events, ev.Event)
			}
			if !slices.Equal(events, []string{"playbook_source", "image_collection_failed"}) {
				t.Errorf("events = %v, want no seeding and no install", events)
			}
			if got := server.Downloaded(); len(got) != 0 || len(cp.outputs) != 0 {
				t.Errorf("downloaded %v and played %q", got, cp.outputs)
			}
		})
	}
}

// Without the setting a job installs and resolves as it did before the setting existed. The values
// were recorded by running this test against the executor of main at d99550d39.
func TestImageCollections_WithoutTheSetting(t *testing.T) {
	installInImage(t, imageTools)
	program, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal(err)
	}
	stub := t.TempDir()
	writeFile(t, stub, "ansible-galaxy", "#!/bin/sh\necho \"$@\" >> \""+stub+"/calls\"\nexec \""+program+"\" \"$@\"\n")
	if err := os.Chmod(filepath.Join(stub, "ansible-galaxy"), 0o700); err != nil { //nolint:gosec // G302: the wrapper must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", stub+string(os.PathListSeparator)+os.Getenv("PATH"))
	server := galaxytest.NewServer(t, oldTools, extra)
	cp := imageCollectionJob(t, server, map[string]string{
		"requirements.yml":     "collections:\n  - name: acme.tools\n    version: 1.0.0\n  - name: acme.extra\n    version: 3.0.0\n",
		"playbooks/x/site.yml": whichPlay(oldTools, extra),
	})
	run := runJob(t, cp, Options{})
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v", run.result)
	}
	calls, err := os.ReadFile(filepath.Join(stub, "calls")) //nolint:gosec // G304: the wrapper's own record
	if err != nil {
		t.Fatal(err)
	}
	const want = `collection install -r <job>/repo/requirements.yml -p <job>/galaxy/collections
role install -r <job>/repo/requirements.yml -p <job>/galaxy/roles
`
	if got := strings.ReplaceAll(string(calls), run.workDir, "<job>"); got != want {
		t.Errorf("ansible-galaxy ran as\n%s\nwant\n%s", got, want)
	}
	wantCopies(t, cp, map[string]string{"acme.tools": "1.0.0", "acme.extra": "3.0.0"})
	if got := server.Downloaded(); !slices.Equal(got, []string{"acme.extra 3.0.0", "acme.tools 1.0.0"}) {
		t.Errorf("downloaded %v", got)
	}
	if got := imageCollectionEvents(cp); len(got) != 0 {
		t.Errorf("a job without the setting recorded %+v", got)
	}
}
