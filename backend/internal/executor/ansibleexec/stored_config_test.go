// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/services/ansible"
)

// storedCredentials are the credentials of the stored servers in these tests.
var storedCredentials = map[string]string{
	"token":         "placeholder-hub-token-7f3a",
	"password":      "placeholder-hub-password-91bc",
	"client_secret": "placeholder-hub-secret-c04d",
}

// storedHub is the Galaxy part of a stored ansible.cfg, as the API serves it.
func storedHub() map[string]any {
	return map[string]any{
		"server_list": []string{"private_hub", "sso_hub"},
		"servers": []map[string]any{
			{"name": "private_hub", "url": "https://hub.example.test/api/", "token": storedCredentials["token"]},
			{"name": "sso_hub", "url": "https://sso.example.test/api/", "username": "robot", "password": storedCredentials["password"], "client_secret": storedCredentials["client_secret"]},
		},
	}
}

// A repository's own ansible.cfg configures its plays, where it is and as it is, also when a stored
// file applies. The stored file's general part serves a job without one.
func TestExecute_RepositoryCfgIsThePlaysConfig(t *testing.T) {
	const repositoryCfg, storedCfg = "[defaults]\ngathering = smart\n", "[defaults]\nforks = 50\n"
	for _, tc := range []struct {
		name  string
		files map[string]string
		// want is the repository file the job is configured with, "" for the stored one.
		want string
	}{
		{"a root file", map[string]string{"ansible.cfg": repositoryCfg}, "ansible.cfg"},
		{"a root file and one beside the playbook", map[string]string{"ansible.cfg": repositoryCfg, "playbooks/x/ansible.cfg": "[defaults]\n"}, "ansible.cfg"},
		{"a file beside the playbook", map[string]string{"playbooks/x/ansible.cfg": repositoryCfg}, "playbooks/x/ansible.cfg"},
		{"no file", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubs, galaxy := newJobStubs(t), newGalaxyStub(t)
			stubs.appendToPlay(t, `cat "$ANSIBLE_CONFIG" > "$rec/play_config"`)
			files := map[string]string{"requirements.yml": "---\ncollections: []\n"}
			for name, content := range tc.files {
				files[name] = content
			}
			run := runJob(t, nestedPlaybookJob(t, map[string]any{
				"ansible_cfg": storedCfg, "ansible_cfg_level": "organization", "stored_galaxy": storedHub(),
			}, files), Options{})
			if run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			play, _ := envValue(strings.Split(stubs.read(t, "env"), "\n"), "ANSIBLE_CONFIG")
			content := repositoryCfg
			if tc.want == "" {
				content = storedCfg
				if !inSecretDir(run.root, play) {
					t.Errorf("the play's ANSIBLE_CONFIG = %q, want the job's secret directory", play)
				}
			} else if want := filepath.Join(run.workDir, "repo", filepath.FromSlash(tc.want)); play != want {
				t.Errorf("the play's ANSIBLE_CONFIG = %q, want %q", play, want)
			}
			if got := stubs.read(t, "play_config"); got != strings.TrimSpace(content) {
				t.Errorf("the play's configuration = %q, want %q", got, content)
			}
			for _, kind := range []string{"base", "connection"} {
				if got, _ := envValue(strings.Split(stubs.read(t, "probe_env."+kind), "\n"), "ANSIBLE_CONFIG"); got != play {
					t.Errorf("the %s probe's ANSIBLE_CONFIG = %q, want the play's %q", kind, got, play)
				}
			}
			for _, kind := range []string{"collection", "role"} {
				if got := galaxy.lines(t, "config."+kind); !slices.Equal(got, []string{play}) {
					t.Errorf("the %s install's ANSIBLE_CONFIG = %q, want the play's %q", kind, got, play)
				}
			}
		})
	}
}

// markerScan is appended to the ansible-playbook stub: it lists every file under the job's
// directories that holds one of the stored credentials.
const markerScan = `
roots="$(cat "$rec/roots")"
find $roots -type f | wc -l > "$rec/scanned"
grep -rlF -f "$rec/markers" $roots > "$rec/marker_files"
echo "$?" > "$rec/scan_status"
`

// A stored server's credential is in the environment of the ansible-galaxy commands alone: not in the
// Git lookups of the requirements, not in the probes, not in the play's environment and in no file
// the play can read.
func TestExecute_StoredCredentialStaysWithTheInstaller(t *testing.T) {
	requirements := "collections:\n  - name: acme.tools\n  - name: https://git.example.test/acme/net.git\n    type: git\n    version: main\n"
	stored := map[string]any{"ansible_cfg": "[defaults]\nforks = 3\n", "ansible_cfg_level": "project", "stored_galaxy": storedHub()}
	adhoc := map[string]any{"playbook_path": "adhoc.yml", "playbook_content": "- hosts: all\n"}
	for name, value := range stored {
		adhoc[name] = value
	}
	for _, tc := range []struct {
		name     string
		cp       *fakeControlPlane
		installs bool
	}{
		{"a repository file", nestedPlaybookJob(t, stored, map[string]string{"requirements.yml": requirements, "ansible.cfg": "[defaults]\nforks = 5\n"}), true},
		{"the stored file", nestedPlaybookJob(t, stored, map[string]string{"requirements.yml": requirements}), true},
		{"no repository", &fakeControlPlane{artifacts: adhoc}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubs, galaxy := newJobStubs(t), newGalaxyStub(t)
			git := "#!/bin/sh\nrec=\"$(dirname \"$0\")\"\nenv > \"$rec/git_env\"\nprintf '0123456789abcdef0123456789abcdef01234567\\trefs/heads/main\\n'\n"
			root := t.TempDir()
			markers := make([]string, 0, len(storedCredentials))
			for _, value := range storedCredentials {
				markers = append(markers, value)
			}
			for name, content := range map[string]string{"git": git, "roots": root, "markers": strings.Join(markers, "\n")} {
				if err := os.WriteFile(filepath.Join(stubs.dir, name), []byte(content), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
					t.Fatal(err)
				}
			}
			stubs.appendToPlay(t, markerScan)
			run := runJob(t, tc.cp, Options{WorkRoot: root})
			if run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}

			install := strings.Join(galaxy.lines(t, "env.collection"), "\n")
			for _, value := range storedCredentials {
				if strings.Contains(install, value) != tc.installs {
					t.Errorf("ansible-galaxy was given %q = %t, want %t", value, !tc.installs, tc.installs)
				}
			}
			if git := stubs.read(t, "git_env"); (git != "") != tc.installs {
				t.Errorf("the Git lookup ran = %t, want %t", git != "", tc.installs)
			}
			records := []string{"full_env", "probe_env.base", "probe_env.connection"}
			if tc.installs {
				records = append(records, "git_env")
			}
			for _, record := range records {
				if !strings.Contains(stubs.read(t, record), "PATH=") {
					t.Fatalf("%s is no record of an environment, so this proves nothing", record)
				}
				for name, value := range storedCredentials {
					if strings.Contains(stubs.read(t, record), value) {
						t.Errorf("%s holds the stored %s", record, name)
					}
				}
			}
			// grep exits 1 when it read every file and matched none; 2 is a file it could not read.
			if status := stubs.read(t, "scan_status"); status != "1" {
				t.Errorf("the scan of the job's directories ended with status %q, want 1; files with a credential:\n%s", status, stubs.read(t, "marker_files"))
			}
			if scanned, err := strconv.Atoi(strings.TrimSpace(stubs.read(t, "scanned"))); err != nil || scanned < 2 {
				t.Errorf("the scan covered %q files (%v), want the job's work and secret directories", stubs.read(t, "scanned"), err)
			}
		})
	}
}

// A stored credential that an installer's error or a task prints is masked in everything the job
// reports.
func TestExecute_StoredCredentialsAreMasked(t *testing.T) {
	const short, long = "abcd1234", "q8Zt3LmX0vRk5YwB7nHc2JdF9sPg4TaE6uQi1oKe"
	hub := map[string]any{"server_list": []string{"hub"}, "servers": []map[string]any{{"name": "hub", "url": "https://hub.example.test/", "token": long, "password": short}}}
	leak := fmt.Sprintf("echo 'refused %[1]s and %[2]s at https://robot:%[2]s@hub.example.test/'; echo 'again %[1]s https://%[2]s@hub.example.test/' >&2", short, long)
	for _, failing := range []string{"ansible-galaxy", "ansible-playbook"} {
		t.Run(failing, func(t *testing.T) {
			stubs := newJobStubs(t)
			newGalaxyStub(t)
			// First on PATH, so it stands in for the program under test alone.
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, failing), []byte("#!/bin/sh\n"+leak+"\nexit 1\n"), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			cp := nestedPlaybookJob(t, map[string]any{"ansible_cfg": "", "ansible_cfg_level": "organization", "stored_galaxy": hub},
				map[string]string{"requirements.yml": "---\ncollections: []\n"})
			run := runJob(t, cp, Options{})
			if run.result.Status != "failed" || stubs.read(t, "args") != "" {
				t.Fatalf("result = %+v, want the failure of %s", run.result, failing)
			}
			output, completion := fmt.Sprint(cp.recorded(), cp.outputs), fmt.Sprint(cp.completion, run.result.ErrorMessage)
			reported := output + completion
			if !strings.Contains(output, "refused *** and ***") || !strings.Contains(output, "again ***") {
				t.Errorf("the output is %s, want both messages masked", output)
			}
			// A failed play's completion quotes its stderr; a failed install's names the step alone.
			if quoted := strings.Contains(completion, "again ***"); quoted != (failing == "ansible-playbook") || !strings.Contains(completion, "failed") {
				t.Errorf("the completion is %s, with the message: %t", completion, quoted)
			}
			for _, credential := range []string{short, long} {
				if strings.Contains(reported, credential) {
					t.Errorf("the job reports the stored credential %q: %s", credential, reported)
				}
			}
		})
	}
}

// The Git lookup of the install runs without the install's configuration file: git gets the rest of
// ansible-galaxy's environment, and not the path of the stored servers.
func TestLsRemoteRunsWithoutTheInstallConfiguration(t *testing.T) {
	dir := t.TempDir()
	stub := "#!/bin/sh\nenv > \"" + filepath.Join(dir, "git_env") + "\"\nprintf '0123456789abcdef0123456789abcdef01234567\\tHEAD\\n'\n"
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte(stub), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("ANSIBLE_CONFIG", "")

	in := GalaxyInstall{Env: append(ansible.InheritedEnv(), "ANSIBLE_CONFIG=/job/secrets/galaxy-install.cfg", "HTTPS_PROXY=http://proxy.example.test:3128")}
	if _, err := in.lsRemote(t.Context(), "https://git.example.test/roles/r.git", ""); err != nil {
		t.Fatalf("lsRemote: %v", err)
	}
	env, err := os.ReadFile(filepath.Join(dir, "git_env")) //nolint:gosec // G304: a file the stub wrote into the test's own temp dir
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(env), "ANSIBLE_CONFIG=") {
		t.Errorf("git ran with ANSIBLE_CONFIG:\n%s", env)
	}
	if !strings.Contains(string(env), "HTTPS_PROXY=http://proxy.example.test:3128") {
		t.Errorf("git ran without the install's proxy setting:\n%s", env)
	}
}

// The version control programs ansible-galaxy starts inherit its environment without a server's
// credential. Git runs with its own arguments, and Mercurial is not started.
func TestExecute_InstallerGivesGitNoCredential(t *testing.T) {
	stubs := newJobStubs(t)
	child := "#!/bin/sh\nrec=\"$(dirname \"$0\")\"\nname=\"$(basename \"$0\")\"\nenv > \"$rec/$name.env\"\nfor a in \"$@\"; do echo \"<$a>\"; done > \"$rec/$name.args\"\n"
	installer := "#!/bin/sh\nenv > \"$(dirname \"$0\")/galaxy.env\"\ngit clone 'an address' \"it's here\"\nhg clone 'an address' \"it's here\" 2> \"$(dirname \"$0\")/hg.refusal\" || true\n"
	// The programs are in a directory whose name a shell would take apart.
	dir := filepath.Join(t.TempDir(), "it's $HOME")
	for name, content := range map[string]string{"git": child, "hg": child, "ansible-galaxy": installer} {
		writeFile(t, dir, name, content)
		if err := os.Chmod(filepath.Join(dir, name), 0o700); err != nil { //nolint:gosec // G302: the stub must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	run := runJob(t, nestedPlaybookJob(t, map[string]any{
		"ansible_cfg": "", "ansible_cfg_level": "organization", "stored_galaxy": storedHub(),
	}, map[string]string{"requirements.yml": "---\ncollections: []\n"}), Options{})
	if run.result.Status != "completed" || stubs.read(t, "args") == "" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: a file the stub wrote
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if _, err := os.Stat(filepath.Join(dir, "hg.env")); err == nil || !strings.Contains(read("hg.refusal"), "Mercurial") {
		t.Errorf("Mercurial was started, or its refusal does not say so: %q", read("hg.refusal"))
	}
	if got, want := read("git.args"), "<clone>\n<an address>\n<it's here>\n"; got != want {
		t.Errorf("git ran with %q, want %q", got, want)
	}
	env := read("git.env")
	if !strings.Contains(env, "ANSIBLE_CONFIG=") {
		t.Errorf("git lost the rest of the installer's environment:\n%s", env)
	}
	for name, value := range storedCredentials {
		if !strings.Contains(read("galaxy.env"), value) {
			t.Fatalf("the installer has no %s, so this proves nothing", name)
		}
		if strings.Contains(env, value) {
			t.Errorf("git holds the stored %s", name)
		}
	}
}
