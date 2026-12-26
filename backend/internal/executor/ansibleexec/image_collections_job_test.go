// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor/ansibleexec/galaxytest"
)

// imageGalaxyStub is a galaxyStub whose image holds acme.tools 2.0.0, under dir.
type imageGalaxyStub struct {
	*galaxyStub
	dir, copy string
}

func newImageGalaxyStub(t *testing.T) *imageGalaxyStub {
	t.Helper()
	s := &imageGalaxyStub{galaxyStub: newGalaxyStub(t), dir: t.TempDir()}
	image := t.TempDir()
	s.copy = galaxytest.Collection{Namespace: "acme", Name: "tools", Version: "2.0.0"}.Install(t, image)
	writeFile(t, s.dir, "ansible-galaxy", `#!/bin/sh
if [ "$2" = "list" ]; then
  echo '{"`+filepath.Join(image, "ansible_collections")+`": {"acme.tools": {"version": "2.0.0"}}}'
  exit 0
fi
exec "`+filepath.Join(s.galaxyStub.dir, "ansible-galaxy")+`" "$@"
`)
	if err := os.Chmod(filepath.Join(s.dir, "ansible-galaxy"), 0o700); err != nil { //nolint:gosec // G302: the stub must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", s.dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return s
}

// linkRecorder makes the play record where the job's acme.tools leads and which collection the
// install left beside it, before the job's directory is removed.
func linkRecorder(t *testing.T, stubs *jobStubs) {
	t.Helper()
	script := strings.Replace(ansiblePlaybookStub, "echo \"stub play ok\"\n", `stage="${ANSIBLE_COLLECTIONS_PATH%%:*}"
readlink "$stage/ansible_collections/acme/tools" > "$rec/link"
ls "$stage/ansible_collections/acme" > "$rec/staged"
echo "stub play ok"
`, 1)
	if err := os.WriteFile(filepath.Join(stubs.dir, "ansible-playbook"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
}

// imageCollectionEvents are the events a job recorded about its image collections.
func imageCollectionEvents(cp *fakeControlPlane) []Event {
	var out []Event
	for _, ev := range cp.recorded() {
		if strings.HasPrefix(ev.Event, "image_collection") {
			out = append(out, ev)
		}
	}
	return out
}

func TestExecute_LinksTheImageCollection(t *testing.T) {
	const pinned = "collections:\n  - name: acme.tools\n    version: 1.0.0\n"
	for _, tc := range []struct {
		name     string
		files    map[string]string
		installs string // what the install stages, whatever it is asked for
		staged   string // the collections of the namespace in the job's directory
		event    string // what the job says about the collection
	}{
		{"a pin, and another collection", map[string]string{"requirements.yml": pinned + "  - acme.extra\n"}, "acme extra 3.0.0\n", "extra\ntools", "; the repository's requirement acme.tools 1.0.0 was not installed"},
		{"a copy a dependency brought", map[string]string{"requirements.yml": "collections:\n  - acme.extra\n"}, "acme extra 3.0.0\nacme tools 1.0.0\n", "extra\ntools", "; a copy installed as a dependency was replaced"},
		{
			"a pin, and a copy a dependency brought",
			map[string]string{"requirements.yml": pinned + "  - acme.extra\n"},
			"acme extra 3.0.0\nacme tools 1.0.0\n", "extra\ntools",
			"; the repository's requirement acme.tools 1.0.0 was not installed; a copy installed as a dependency was replaced",
		},
		{"the pin alone", map[string]string{"requirements.yml": pinned}, "", "tools", "; the repository's requirement acme.tools 1.0.0 was not installed"},
		{"a requirement without a version", map[string]string{"requirements.yml": "collections: [acme.tools]\n"}, "", "tools", "; the repository's requirement acme.tools was not installed"},
		{"no requirements", nil, "", "tools", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unsetEnv(t, "ANSIBLE_COLLECTIONS_PATH", "ANSIBLE_ROLES_PATH")
			stubs := newJobStubs(t)
			linkRecorder(t, stubs)
			galaxy := newImageGalaxyStub(t)
			if tc.installs != "" {
				writeFile(t, galaxy.galaxyStub.dir, "installs", tc.installs)
			}
			cp := nestedPlaybookJob(t, map[string]any{"image_collections": []string{"acme.tools"}}, tc.files)
			if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v", run.result)
			}
			if got := stubs.read(t, "link"); got != galaxy.copy {
				t.Errorf("the job's acme.tools leads to %q, want the image's %s", got, galaxy.copy)
			}
			if got := stubs.read(t, "staged"); got != tc.staged {
				t.Errorf("the job's directory holds %q, want %q", got, tc.staged)
			}
			if _, err := os.Stat(filepath.Join(galaxy.copy, "MANIFEST.json")); err != nil {
				t.Errorf("the image's copy did not survive the job: %v", err)
			}
			want := Event{Event: "image_collection", Task: "Image collection", Stdout: "Using the job image's acme.tools 2.0.0 (project setting)" + tc.event + "\n"}
			if got := imageCollectionEvents(cp); len(got) != 1 || got[0] != want {
				t.Errorf("events = %+v, want %+v", got, want)
			}
		})
	}
}

// A job that has only links gets the collections search path for them, and its roles resolve as
// without the setting.
func TestExecute_LinksLeaveTheRolesPathAlone(t *testing.T) {
	unsetEnv(t, "ANSIBLE_COLLECTIONS_PATH", "ANSIBLE_ROLES_PATH")
	stubs := newJobStubs(t)
	newImageGalaxyStub(t)
	cp := nestedPlaybookJob(t, map[string]any{"image_collections": []string{"acme.tools"}}, map[string]string{
		"ansible.cfg": "[defaults]\nroles_path = vendor/roles\ncollections_path = vendor/collections\n",
	})
	run := runJob(t, cp, Options{})
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v", run.result)
	}
	env := strings.Split(stubs.read(t, "env"), "\n")
	if value, count := envValue(env, "ANSIBLE_ROLES_PATH"); count != 0 {
		t.Errorf("ANSIBLE_ROLES_PATH = %q, want it unset so ansible.cfg stays in charge", value)
	}
	repo := filepath.Join(run.workDir, "repo")
	want := strings.Join([]string{filepath.Join(run.workDir, "galaxy", "collections"), filepath.Join(repo, "playbooks/x/collections"), filepath.Join(repo, "vendor/collections")}, ":")
	if got, _ := envValue(env, "ANSIBLE_COLLECTIONS_PATH"); got != want {
		t.Errorf("ANSIBLE_COLLECTIONS_PATH = %q, want %q", got, want)
	}
}

// A repository whose requirements name nothing but image collections keeps the role search path it has
// without the setting: a playbook imported from another directory finds the roles beside the entry one.
func TestExecute_AFilteredFileKeepsTheRolesPath(t *testing.T) {
	roles := func(attributes map[string]any) string {
		t.Helper()
		unsetEnv(t, "ANSIBLE_COLLECTIONS_PATH", "ANSIBLE_ROLES_PATH")
		stubs := newJobStubs(t)
		newImageGalaxyStub(t)
		cp := nestedPlaybookJob(t, attributes, map[string]string{"requirements.yml": "collections:\n  - name: acme.tools\n    version: 1.0.0\n"})
		run := runJob(t, cp, Options{})
		if run.result.Status != "completed" {
			t.Fatalf("result = %+v", run.result)
		}
		value, _ := envValue(strings.Split(stubs.read(t, "env"), "\n"), "ANSIBLE_ROLES_PATH")
		return strings.ReplaceAll(value, run.workDir, "<job>")
	}
	without := roles(nil)
	if !strings.Contains(without, "<job>/repo/playbooks/x/roles") {
		t.Fatalf("without the setting the role search path is %q", without)
	}
	if got := roles(map[string]any{"image_collections": []string{"acme.tools"}}); got != without {
		t.Errorf("the role search path is %q, want %q as without the setting", got, without)
	}
}

// A setting that cannot take effect fails the job with the reason before anything is seeded,
// installed or played.
func TestExecute_RefusesAnImageCollectionThatCannotTakeEffect(t *testing.T) {
	for _, tc := range []struct {
		name  string
		take  []string
		files map[string]string
		want  string
	}{
		{"the image lacks it", []string{"acme.tools", "acme.missing"}, nil, "The project takes acme.missing from the job image, and the image registry.example/ansible:1 does not contain it."},
		{
			"the repository carries it",
			[]string{"acme.tools"},
			map[string]string{"playbooks/x/collections/ansible_collections/acme/tools/galaxy.yml": "x\n"},
			"The project takes acme.tools from the job image, and the repository carries its own copy in playbooks/x/collections/ansible_collections/acme/tools, which Ansible prefers.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubs := newJobStubs(t)
			galaxy := newImageGalaxyStub(t)
			files := map[string]string{"requirements.yml": "collections:\n  - acme.extra\n"}
			for name, body := range tc.files {
				files[name] = body
			}
			cp := nestedPlaybookJob(t, map[string]any{"image_collections": tc.take, "job_image": "registry.example/ansible:1"}, files)
			run := runJob(t, cp, Options{})
			if run.result.Status != "failed" || run.result.ErrorMessage != tc.want {
				t.Errorf("result = %+v, want the failure %q", run.result, tc.want)
			}
			if cp.completion["status"] != "failed" || cp.completion["error_message"] != tc.want {
				t.Errorf("the job reported %v", cp.completion)
			}
			if calls := galaxy.lines(t, "calls.log"); calls != nil {
				t.Errorf("ansible-galaxy installed: %v", calls)
			}
			if stubs.read(t, "args") != "" {
				t.Error("the play started")
			}
			want := Event{Event: "image_collection_failed", Task: "Image Collection Unavailable", Stderr: tc.want + "\n", Failed: true}
			if got := imageCollectionEvents(cp); len(got) != 1 || got[0] != want {
				t.Errorf("events = %+v, want %+v", got, want)
			}
		})
	}
}
