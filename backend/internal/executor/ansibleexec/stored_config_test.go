// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// storedConfigProbe is appended to the ansible-playbook stub: it records the configuration file the
// play was given and every file under the job's directories that holds the marker.
const storedConfigProbe = `
cat "$ANSIBLE_CONFIG" > "$rec/play_config"
roots="$(cat "$rec/roots")"
find $roots -type f | wc -l > "$rec/scanned"
find $roots -name 'galaxy-install*' > "$rec/install_files"
grep -rlF -- "$(cat "$rec/marker")" $roots > "$rec/marker_files"
echo "$?" > "$rec/scan_status"
exit 0
`

// A stored organization or project ansible.cfg configures two things: the Galaxy servers the
// install step downloads from, and the play. The servers, with their credentials, go to the
// ansible-galaxy commands alone. The play gets the rest of the file, and by the time it starts no
// file under the job's directories holds a server's credential.
func TestRunAnsiblePlaybook_StoredGalaxyServersReachTheInstallAlone(t *testing.T) {
	const marker = "placeholder-hub-token-7f3a"
	stored := strings.Join([]string{
		"[defaults]",
		"forks = 3",
		"",
		"[galaxy]",
		"server_list = private_hub",
		"",
		"[galaxy_server.private_hub]",
		"url = https://hub.example.test/api/",
		"token = " + marker,
		"",
		"[ssh_connection]",
		"pipelining = True",
		"",
	}, "\n")

	stubs := newJobStubs(t)
	galaxy := newGalaxyStub(t)
	t.Setenv("ANSIBLE_CONFIG", "")
	root := t.TempDir()
	for name, content := range map[string]string{"marker": marker, "roots": root} {
		if err := os.WriteFile(filepath.Join(stubs.dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := strings.Replace(ansiblePlaybookStub, `echo "stub play ok"`, `echo "stub play ok"`+storedConfigProbe, 1)
	if err := os.WriteFile(filepath.Join(stubs.dir, "ansible-playbook"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}

	cp := &fakeControlPlane{
		artifacts: map[string]any{
			"playbook_path":   "site.yml",
			"ansible_cfg":     stored,
			"playbook_source": map[string]any{"mode": "cached", "commit": "abc1234", "captured_at": time.Date(2026, 10, 11, 8, 15, 0, 0, time.UTC)},
		},
		snapshot: testSnapshot(t, map[string]string{
			"site.yml":         "- hosts: all\n",
			"requirements.yml": "---\ncollections: []\n",
		}),
	}
	run := runJob(t, cp, Options{WorkRoot: root})
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}

	// The install reads the stored servers.
	installConfig := strings.Join(galaxy.lines(t, "config_content.collection"), "\n")
	for _, want := range []string{"[galaxy_server.private_hub]", "token = " + marker, "server_list = private_hub"} {
		if !strings.Contains(installConfig, want) {
			t.Errorf("ansible-galaxy's configuration lacks %q:\n%s", want, installConfig)
		}
	}

	// The play reads the rest of the stored file and nothing of a server.
	playConfig := stubs.read(t, "play_config")
	for _, want := range []string{"[defaults]", "forks = 3", "[ssh_connection]", "pipelining = True"} {
		if !strings.Contains(playConfig, want) {
			t.Errorf("the play's configuration lacks %q:\n%s", want, playConfig)
		}
	}
	for _, unwanted := range []string{marker, "galaxy_server", "hub.example.test"} {
		if strings.Contains(playConfig, unwanted) {
			t.Errorf("the play's configuration holds %q:\n%s", unwanted, playConfig)
		}
	}
	// grep exits 1 when it read every file and matched none; 2 is a file it could not read.
	if status := stubs.read(t, "scan_status"); status != "1" {
		t.Errorf("the scan of the job's directories ended with status %q, want 1 (read everything, found nothing)", status)
	}
	if scanned, err := strconv.Atoi(strings.TrimSpace(stubs.read(t, "scanned"))); err != nil || scanned < 3 {
		t.Errorf("the scan covered %q files (%v), want the job's work and secret directories", stubs.read(t, "scanned"), err)
	}
	if files := stubs.read(t, "install_files"); files != "" {
		t.Errorf("the install's configuration file is still there while the play runs:\n%s", files)
	}
	if files := stubs.read(t, "marker_files"); files != "" {
		t.Errorf("files under the job's directories hold a stored server's credential while the play runs:\n%s", files)
	}
	if env := stubs.read(t, "full_env"); strings.Contains(env, marker) {
		t.Errorf("the play's environment holds a stored server's credential")
	}
}

// TestPlayConfigOmitsGalaxySections: the play's copy of a stored ansible.cfg keeps every section
// except [galaxy] and [galaxy_server.*], whatever their spelling, and a section header ends the
// section before it.
func TestPlayConfigOmitsGalaxySections(t *testing.T) {
	for _, tc := range []struct {
		name, stored, want string
	}{
		{name: "no galaxy sections", stored: "[defaults]\nforks = 3\n", want: "[defaults]\nforks = 3\n"},
		{name: "empty", stored: "", want: ""},
		{name: "server section last", stored: "[defaults]\nforks = 3\n[galaxy_server.hub]\ntoken = t\n", want: "[defaults]\nforks = 3\n"},
		{name: "server section first", stored: "[galaxy_server.hub]\ntoken = t\nurl = u\n[defaults]\nforks = 3\n", want: "[defaults]\nforks = 3\n"},
		{name: "galaxy section", stored: "[galaxy]\nserver_list = hub\n[defaults]\nforks = 3\n", want: "[defaults]\nforks = 3\n"},
		{name: "two servers around a kept section", stored: "[galaxy_server.a]\ntoken = t\n[defaults]\nforks = 3\n[galaxy_server.b]\npassword = p\n", want: "[defaults]\nforks = 3\n"},
		{name: "spaces and case in the header", stored: "  [ Galaxy_Server.Hub ]  \ntoken = t\n[defaults]\nforks = 3\n", want: "[defaults]\nforks = 3\n"},
		{name: "header with a trailing comment", stored: "[galaxy_server.hub] ; the hub\ntoken = t\n[defaults]\nforks = 3\n", want: "[defaults]\nforks = 3\n"},
		{name: "continuation lines go with their section", stored: "[galaxy_server.hub]\ntoken = t\n  more\n\n[defaults]\nforks = 3\n", want: "[defaults]\nforks = 3\n"},
		{name: "lines before the first section stay", stored: "# stored by the platform team\n[galaxy]\nserver_list = hub\n", want: "# stored by the platform team\n"},
		{name: "windows line endings", stored: "[galaxy_server.hub]\r\ntoken = t\r\n[defaults]\r\nforks = 3\r\n", want: "[defaults]\r\nforks = 3\r\n"},
		{name: "a galaxy option name elsewhere stays", stored: "[defaults]\ntoken = not-a-server\n", want: "[defaults]\ntoken = not-a-server\n"},
		{name: "an indented header does not end a server section", stored: "[galaxy_server.hub]\ntoken = t\n  [defaults]\n  rest-of-token\n[ssh_connection]\npipelining = True\n", want: "[ssh_connection]\npipelining = True\n"},
		{name: "an indented server header starts one", stored: "[defaults]\n  [galaxy_server.hub]\ntoken = t\n[ssh_connection]\npipelining = True\n", want: "[defaults]\n[ssh_connection]\npipelining = True\n"},
		{name: "a bracket in a comment after a server header", stored: "[galaxy_server.hub] ; [defaults]\ntoken = t\n[defaults]\nforks = 3\n", want: "[defaults]\nforks = 3\n"},
		{name: "a galaxy name in a comment after another header", stored: "[defaults] ; [galaxy]\nforks = 3\n", want: "[defaults] ; [galaxy]\nforks = 3\n"},
		{name: "the shared section twice", stored: "[DEFAULT]\ntoken = t\n[defaults]\nx = 1\n[DEFAULT]\npassword = p\nkeep = 2\n", want: "[DEFAULT]\n[defaults]\nx = 1\n[DEFAULT]\nkeep = 2\n"},
		{name: "a shared server option continued across comment and blank lines", stored: "[DEFAULT]\ntoken = abc\n# c\n  rest\n\n  more\nkeep = 1\n", want: "[DEFAULT]\nkeep = 1\n"},
		{name: "server options in the shared section", stored: "[DEFAULT]\ntoken = t\nforks = 3\npassword: p\nclient_secret=s\n[defaults]\nforks = 4\n", want: "[DEFAULT]\nforks = 3\n[defaults]\nforks = 4\n"},
		{name: "a server option's continuation in the shared section", stored: "[default]\nurl = https://hub\n  .example.test/\nauth_url = a\nkeep = 1\n", want: "[default]\nkeep = 1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := withoutGalaxySections(tc.stored); got != tc.want {
				t.Errorf("withoutGalaxySections(%q) = %q, want %q", tc.stored, got, tc.want)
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

	in := GalaxyInstall{Env: []string{"ANSIBLE_CONFIG=/job/secrets/galaxy-install.cfg", "HTTPS_PROXY=http://proxy.example.test:3128"}}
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
