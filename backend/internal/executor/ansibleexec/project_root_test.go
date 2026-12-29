// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// nestedPlaybookJob is a job whose playbook sits two directories below the repository root.
func nestedPlaybookJob(t *testing.T, artifacts map[string]any, files map[string]string) *fakeControlPlane {
	t.Helper()
	const commit = "0123456789abcdef0123456789abcdef01234567"
	arts := map[string]any{
		"playbook_path": "playbooks/x/site.yml",
		// Every job has an inventory.
		"inventory_content": `{"all":{"hosts":{"localhost":{"ansible_connection":"local"}}}}`,
		"playbook_source":   map[string]any{"mode": "cached", "commit": commit, "captured_at": time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)},
	}
	for k, v := range artifacts {
		arts[k] = v
	}
	snapshot := map[string]string{"playbooks/x/site.yml": "- hosts: all\n"}
	for k, v := range files {
		snapshot[k] = v
	}
	return &fakeControlPlane{artifacts: arts, snapshot: testSnapshot(t, snapshot)}
}

// The play runs from the repository root, as AWX runs it, and reads the ansible.cfg there. An
// organization's or project's stored ansible.cfg does not replace it, and a file next to the
// playbook counts only when the root has none: Ansible reads one file and never merges two.
func TestExecute_RunsFromTheRepositoryRootWithItsAnsibleCfg(t *testing.T) {
	const cfg = "[defaults]\ngathering = smart\n"
	tests := []struct {
		name      string
		artifacts map[string]any
		files     map[string]string
		// wantCfg is the repository file ANSIBLE_CONFIG names; "" for the job's secret directory.
		wantCfg string
	}{
		{"root file", nil, map[string]string{"ansible.cfg": cfg}, "ansible.cfg"},
		{"root file before the playbook's", nil, map[string]string{"ansible.cfg": cfg, "playbooks/x/ansible.cfg": cfg}, "ansible.cfg"},
		{"playbook's file without a root file", nil, map[string]string{"playbooks/x/ansible.cfg": cfg}, "playbooks/x/ansible.cfg"},
		{"root file before a stored one", map[string]any{"ansible_cfg": "[defaults]\nforks = 3\n", "ansible_cfg_level": "organization"}, map[string]string{"ansible.cfg": cfg}, "ansible.cfg"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubs := newJobStubs(t)
			run := runJob(t, nestedPlaybookJob(t, tt.artifacts, tt.files), Options{})
			if run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			repoDir := filepath.Join(run.workDir, "repo")
			if got := stubs.read(t, "cwd"); got != repoDir {
				t.Errorf("ansible-playbook ran in %q, want the repository root %q", got, repoDir)
			}
			if got, want := stubs.read(t, "playbook_path"), filepath.Join(repoDir, "playbooks", "x", "site.yml"); got != want {
				t.Errorf("ansible-playbook ran %q, want %q", got, want)
			}
			got, _ := envValue(strings.Split(stubs.read(t, "env"), "\n"), "ANSIBLE_CONFIG")
			if tt.wantCfg == "" {
				if !inSecretDir(run.root, got) {
					t.Errorf("ANSIBLE_CONFIG = %q, want the job's own file in its secret directory", got)
				}
			} else if want := filepath.Join(repoDir, filepath.FromSlash(tt.wantCfg)); got != want {
				t.Errorf("ANSIBLE_CONFIG = %q, want %q", got, want)
			}
		})
	}
}

// A requirements file next to a playbook in a subdirectory is installed when the repository root
// has none, and the play finds what was staged, the playbook's own directories and the paths the
// root ansible.cfg configures.
func TestExecute_InstallsRequirementsNextToTheNestedPlaybook(t *testing.T) {
	stubs := newJobStubs(t)
	galaxy := newGalaxyStub(t)
	run := runJob(t, nestedPlaybookJob(t, nil, map[string]string{
		"ansible.cfg":                  "[defaults]\nroles_path = shared/roles\n",
		"playbooks/x/requirements.yml": "roles:\n  - name: geerlingguy.docker\n",
	}), Options{})
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	repoDir := filepath.Join(run.workDir, "repo")
	if got, want := galaxy.lines(t, "config.role"), []string{filepath.Join(repoDir, "ansible.cfg")}; !slices.Equal(got, want) {
		t.Errorf("ansible-galaxy saw ANSIBLE_CONFIG = %q, want %q", got, want)
	}
	got, _ := envValue(strings.Split(stubs.read(t, "env"), "\n"), "ANSIBLE_ROLES_PATH")
	want := strings.Join([]string{
		filepath.Join(run.workDir, "galaxy", "roles"),
		filepath.Join(repoDir, "playbooks", "x", "roles"),
		filepath.Join(repoDir, "shared", "roles"),
	}, ":")
	if got != want {
		t.Errorf("ANSIBLE_ROLES_PATH = %q, want %q", got, want)
	}
}

// A job installs every requirements file of the repository root in the order AWX does: roles/, then
// collections/, then the root's own. Files next to a nested playbook count only when the root has none.
func TestInstallGalaxyRequirements_EveryRequirementsFile(t *testing.T) {
	tests := []struct {
		name  string
		files []string
		want  []string
	}{
		{"all three locations", []string{"requirements.yml", "collections/requirements.yml", "roles/requirements.yml"}, []string{"roles/requirements.yml", "collections/requirements.yml", "requirements.yml"}},
		{"both directories", []string{"collections/requirements.yml", "roles/requirements.yml"}, []string{"roles/requirements.yml", "collections/requirements.yml"}},
		{"the other extension", []string{"requirements.yaml", "collections/requirements.yaml", "roles/requirements.yaml"}, []string{"roles/requirements.yaml", "collections/requirements.yaml", "requirements.yaml"}},
		{"both extensions", []string{"requirements.yml", "requirements.yaml", "roles/requirements.yml", "roles/requirements.yaml"}, []string{"roles/requirements.yml", "requirements.yaml"}},
		{"the root before the playbook's directory", []string{"roles/requirements.yml", "playbooks/x/requirements.yml"}, []string{"roles/requirements.yml"}},
		{"next to the playbook", []string{"playbooks/x/requirements.yml", "playbooks/x/roles/requirements.yml"}, []string{"playbooks/x/roles/requirements.yml", "playbooks/x/requirements.yml"}},
		{"a directory of that name is not a file", []string{"requirements.yml/keep", "playbooks/x/requirements.yml"}, []string{"playbooks/x/requirements.yml"}},
		{"another directory's file is not the playbook's", []string{"playbooks/requirements.yml"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stub := newGalaxyStub(t)
			repo := t.TempDir()
			for _, f := range tt.files {
				writeFile(t, repo, f, "roles: []\n")
			}
			in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo, PlaybookDir: filepath.Join(repo, "playbooks", "x")}
			if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
				t.Fatal(err)
			}
			var want []string
			for _, f := range tt.want {
				path := filepath.Join(repo, filepath.FromSlash(f))
				want = append(want,
					"collection "+path+" "+filepath.Join(in.JobDir, "galaxy", "collections"),
					"role "+path+" "+filepath.Join(in.JobDir, "galaxy", "roles"))
			}
			if got := stub.lines(t, "calls.log"); !slices.Equal(got, want) {
				t.Errorf("ansible-galaxy installs = %q, want %q", got, want)
			}
		})
	}
}

// ansible-galaxy refuses a file that holds only comments. It asks for nothing, so it is passed over
// rather than failing every job of the repository.
func TestInstallGalaxyRequirements_SkipsAnEmptyFile(t *testing.T) {
	for _, content := range []string{"", "# nothing yet\n", "---\n# nothing yet\n"} {
		stub := newGalaxyStub(t)
		repo := t.TempDir()
		writeFile(t, repo, "requirements.yml", content)
		sink := &recordingSink{}
		collections, _, err := InstallGalaxyRequirements(t.Context(), sink, GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo})
		if err != nil || collections != "" || len(sink.events) != 0 || stub.lines(t, "calls.log") != nil {
			t.Errorf("%q: collections = %q, events = %v, calls = %v, err = %v, want nothing installed", content, collections, sink.names(), stub.lines(t, "calls.log"), err)
		}
	}
}

// A failed install fails the job before the play: running it without its content would stop at the
// first missing module, after earlier tasks changed hosts, or use another version of a collection.
func TestExecute_AFailedGalaxyInstallFailsTheJob(t *testing.T) {
	for _, tt := range []struct{ name, fail, content, want string }{
		{"collections", "fail", "collections:\n  - name: acme.tools\n", "ansible-galaxy collection install of requirements.yml"},
		{"roles", "fail_roles", "roles:\n  - name: acme.base\n", "ansible-galaxy role install of requirements.yml"},
		{"roles beside collections", "fail_roles", "collections:\n  - name: acme.tools\nroles:\n  - name: acme.base\n", "ansible-galaxy role install of requirements.yml"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stubs := newJobStubs(t)
			writeFile(t, newGalaxyStub(t).dir, tt.fail, "")
			run := runJob(t, nestedPlaybookJob(t, nil, map[string]string{"requirements.yml": tt.content}), Options{})
			if run.result.Status != "failed" || !strings.Contains(run.result.ErrorMessage, tt.want) {
				t.Errorf("result = %+v, want a failure naming %q", run.result, tt.want)
			}
			if ran := stubs.read(t, "cwd"); ran != "" {
				t.Errorf("ansible-playbook ran in %q, want the job to stop before the play", ran)
			}
		})
	}
}

// A playbook path names a file of the repository: one that leaves it is refused, however it is
// written, and nothing runs.
func TestExecute_RefusesAPlaybookPathOutsideTheRepository(t *testing.T) {
	for _, path := range []string{"../snapshot.tar.gz", "/../snapshot.tar.gz", "playbooks/../../snapshot.tar.gz", "//../snapshot.tar.gz"} {
		t.Run(path, func(t *testing.T) {
			stubs := newJobStubs(t)
			run := runJob(t, nestedPlaybookJob(t, map[string]any{"playbook_path": path}, nil), Options{})
			if run.result.Status != "failed" || !strings.Contains(run.result.ErrorMessage, "leaves") {
				t.Errorf("result = %+v, want a failure that says the path leaves the repository", run.result)
			}
			if _, err := os.Stat(filepath.Join(stubs.dir, "playbook_path")); err == nil {
				t.Error("ansible-playbook ran")
			}
		})
	}
}

// Ansible strips a comment that follows a value after white space and a semicolon, and reads option
// names in any case. The job's search paths follow the same reading.
func TestAnsibleCfgSearchPath_ReadsValuesAsAnsibleDoes(t *testing.T) {
	dir := t.TempDir()
	for content, want := range map[string]string{
		"[defaults]\nroles_path = shared/roles ; ours\n":  filepath.Join(dir, "shared/roles"),
		"[defaults]\nroles_path = shared/roles\t;ours\n":  filepath.Join(dir, "shared/roles"),
		"[defaults]\nroles_path = shared;roles\n":         filepath.Join(dir, "shared;roles"),
		"[defaults]\nRoles_Path = shared/roles # ours\n":  filepath.Join(dir, "shared/roles # ours"),
		"[defaults]\nroles_path = ; nothing configured\n": "",
		// Ansible resolves these in the environment variable as it does in the file.
		"[defaults]\nroles_path = {{CWD}}/shared:$HOME/roles:~/roles:own\n": "{{CWD}}/shared:$HOME/roles:~/roles:" + filepath.Join(dir, "own"),
	} {
		writeFile(t, dir, "ansible.cfg", content)
		if got := ansibleCfgSearchPath([]string{filepath.Join(dir, "ansible.cfg")}, "roles_path"); got != want {
			t.Errorf("%q: search path = %q, want %q", content, got, want)
		}
	}
}

// The older requirements format is a bare list of roles, which ansible-galaxy collection install
// refuses, so only the role install runs. A mapping goes to both: it may name collections in a way
// only ansible-galaxy reads, such as a YAML merge.
func TestInstallGalaxyRequirements_RolesOnly(t *testing.T) {
	for _, tt := range []struct {
		name, content string
		wantKinds     []string
	}{
		{"list", "- src: geerlingguy.pip\n", []string{"role"}},
		{"mapping", "roles:\n  - name: geerlingguy.pip\n", []string{"collection", "role"}},
		{"merged collections", "<<: {collections: [ansible.posix]}\nroles:\n  - name: geerlingguy.pip\n", []string{"collection", "role"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stub := newGalaxyStub(t)
			repo := t.TempDir()
			writeFile(t, repo, "requirements.yml", tt.content)
			_, roles, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo})
			if err != nil || roles == "" {
				t.Errorf("roles = %q, err = %v, want the roles installed", roles, err)
			}
			var kinds []string
			for _, call := range stub.lines(t, "calls.log") {
				kind, _, _ := strings.Cut(call, " ")
				kinds = append(kinds, kind)
			}
			if !slices.Equal(kinds, tt.wantKinds) {
				t.Errorf("ansible-galaxy installs = %v, want %v", kinds, tt.wantKinds)
			}
		})
	}
}

// A role install that fails is the failure of the whole install, whatever else the file names.
func TestInstallGalaxyRequirements_ReportsAFailedRoleInstall(t *testing.T) {
	for _, content := range []string{"- src: geerlingguy.pip\n", "roles:\n  - name: geerlingguy.pip\n", "collections: [ansible.posix]\nroles:\n  - name: geerlingguy.pip\n"} {
		stub := newGalaxyStub(t)
		writeFile(t, stub.dir, "fail_roles", "")
		repo := t.TempDir()
		writeFile(t, repo, "requirements.yml", content)
		sink := &recordingSink{}
		_, roles, err := InstallGalaxyRequirements(t.Context(), sink, GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo})
		if err == nil || roles != "" {
			t.Errorf("%q: roles = %q, err = %v, want the failure", content, roles, err)
		}
		if names := sink.names(); !slices.Contains(names, "galaxy_install_failed") || slices.Contains(names, "galaxy_install_complete") {
			t.Errorf("%q: events = %v, want a failed install and no completed one", content, names)
		}
	}
}
