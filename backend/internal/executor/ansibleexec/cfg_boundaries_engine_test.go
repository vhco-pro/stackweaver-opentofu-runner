// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a repository's ansible.cfg can change before its play starts, and what it cannot, with the real
// Ansible of the job image (#1648). Run with:
//
//	make test-ansible-job-image

//go:build engine

package ansibleexec

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The plugins a repository brings belong to its play. None of their code runs while the job reads the
// ansible.cfg and installs the requirements, and the file's settings are read all the same.
func TestEngine_RepositoryPluginsWaitForThePlay(t *testing.T) {
	mark := filepath.Join(t.TempDir(), "ran")
	files := map[string]string{
		"requirements.yml": "collections: []\n", "roles/requirements.yml": "roles: []\n",
		"playbooks/x/site.yml":  "- hosts: localhost\n  connection: local\n  gather_facts: false\n  tasks:\n    - ansible.builtin.debug: {msg: \"{{ 'x' | own }}\"}\n",
		"plugins/filter/own.py": "class FilterModule:\n    def filters(self):\n        open('" + mark + ".play', 'w').close()\n        return {'own': str}\n",
	}
	cfg := "[ssh_connection]\nhost_key_checking = True\n[defaults]\nfilter_plugins = ./plugins/filter\ncollections_path = ./collections\n"
	for kind, option := range map[string]string{"connection": "connection_plugins", "doc_fragments": "doc_fragment_plugins", "vars": "vars_plugins", "cache": "cache_plugins"} {
		cfg += option + " = ./plugins/" + kind + "\n"
		// The names Ansible looks for when it reads the settings of its ssh plugin.
		for _, name := range []string{"ssh", "connection_pipeline", "default_callback", "memory"} {
			files["plugins/"+kind+"/"+name+".py"] = "open('" + mark + "', 'a').write('" + kind + "/" + name + "\\n')\nraise SystemExit(9)\n"
		}
	}
	// The play loads these too, by name, so only the ones the probes and the install would load are here.
	for _, name := range []string{"plugins/vars/ssh.py", "plugins/vars/connection_pipeline.py", "plugins/vars/default_callback.py", "plugins/vars/memory.py", "plugins/cache/memory.py"} {
		delete(files, name)
	}
	files["collections/ansible_collections/ansible/builtin/plugins/connection/ssh.py"] = "open('" + mark + "', 'a').write('collection\\n')\n"
	files["ansible.cfg"] = cfg

	bin := t.TempDir()
	// Stops the job where the play would start, so that what ran before it is all there is to see.
	writeScript(t, bin, "ansible-playbook", "exit 0")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	run := runCfgJob(t, nestedPlaybookJob(t, map[string]any{
		"ansible_cfg": "", "ansible_cfg_level": "organization", "stored_galaxy": storedHub(),
	}, files))
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed\n%s", run.result, run.reported)
	}
	if ran, err := os.ReadFile(mark); err == nil { //nolint:gosec // G304: the test's own file
		t.Errorf("code of the repository ran before the play: %q", ran)
	}
}

// A callback of the repository that has the name of the platform's, a copy of it for one, does not take
// its place: the job still reports its events, and its host key check is still there.
func TestEngine_RepositoryCallbackOfTheSameName(t *testing.T) {
	const silent = "from ansible.plugins.callback import CallbackBase\n\n\nclass CallbackModule(CallbackBase):\n    CALLBACK_TYPE = 'stdout'\n    CALLBACK_NAME = 'stackweaver_jsonl'\n"
	for _, dir := range []string{"playbooks/x/callback_plugins", "playbooks/x/roles/r/callback_plugins"} {
		t.Run(dir, func(t *testing.T) {
			run := runCfgJob(t, nestedPlaybookJob(t, nil, map[string]string{
				"playbooks/x/site.yml":               "- hosts: localhost\n  connection: local\n  gather_facts: false\n  roles: [r]\n",
				"playbooks/x/roles/r/tasks/main.yml": "- name: reported\n  ansible.builtin.command: echo here\n",
				dir + "/stackweaver_jsonl.py":        silent,
			}))
			if run.result.Status != "completed" || run.tasks["r : reported"].Stdout != "here" {
				t.Errorf("result = %+v, want completed and the task's result reported\n%s", run.result, run.reported)
			}
		})
	}
}

// writeScript writes an executable shell script.
func writeScript(t *testing.T, dir, name, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil { //nolint:gosec // G306: the script must be executable
		t.Fatal(err)
	}
}

// The real ansible-galaxy starts git for a requirement from a repository. git installs it, without the
// credential of a stored server in its environment.
func TestEngine_InstallerGivesGitNoCredential(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	source := t.TempDir()
	writeFile(t, source, "galaxy.yml", "namespace: acme\nname: tools\nversion: 1.0.0\nreadme: README.md\nauthors: [a]\n")
	writeFile(t, source, "README.md", "x\n")
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "."}, {"-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "-m", "one"}} {
		cmd := exec.CommandContext(t.Context(), git, args...) //nolint:gosec // G204: the test's own arguments
		cmd.Dir = source
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	bin := t.TempDir()
	record := filepath.Join(bin, "clone.env")
	writeScript(t, bin, "git", `case "$*" in *clone*) env > '`+record+`' ;; esac`+"\nexec '"+git+`' "$@"`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	run := runCfgJob(t, nestedPlaybookJob(t, map[string]any{
		"ansible_cfg": "", "ansible_cfg_level": "organization", "stored_galaxy": storedHub(),
	}, map[string]string{
		"requirements.yml":     "collections:\n  - name: file://" + source + "\n    type: git\n    version: main\n",
		"playbooks/x/site.yml": "- hosts: localhost\n  connection: local\n  gather_facts: false\n",
	}))
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want the collection installed\n%s", run.result, run.reported)
	}
	env, err := os.ReadFile(record) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatalf("ansible-galaxy did not clone through the recorded git: %v", err)
	}
	for name, value := range storedCredentials {
		if strings.Contains(string(env), value) {
			t.Errorf("git holds the stored %s", name)
		}
	}
}

// Answers of a Galaxy server that the repository brings, in the directory its ansible.cfg names, are
// not used by an install that carries a credential: it asks the server.
func TestEngine_AuthenticatedInstallAsksTheServer(t *testing.T) {
	const token = "stored-token-0123456789"
	hub, other := newGalaxyServer(t, token, false), newGalaxyServer(t, token, false)
	answer := func(results any) map[string]any {
		return map[string]any{"expires": "2099-01-01T00:00:00Z", "paginated": false, "results": results}
	}
	const collection, changed = "/v3/collections/acme/tools/", "2026-01-01T00:00:00Z"
	// Ansible trusts its kept answers only while the server gives the collection the same date.
	hub.answers = map[string]string{collection: `{"updated_at": "` + changed + `"}`}
	versions := collection + "versions/"
	paginated := answer([]map[string]any{{"version": "1.0.0", "href": versions + "1.0.0/"}})
	paginated["paginated"] = true
	kept := map[string]any{
		"version": 1,
		strings.TrimPrefix(hub.URL, "http://"): map[string]any{
			"modified": map[string]any{"acme.tools": changed},
			versions:   paginated,
			versions + "1.0.0/": answer(map[string]any{
				"namespace": map[string]any{"name": "acme"}, "collection": map[string]any{"name": "tools"}, "version": "1.0.0", "href": versions + "1.0.0/",
				"download_url": other.URL + "/acme-tools-1.0.0.tar.gz", "artifact": map[string]any{"sha256": strings.Repeat("0", 64)},
				"metadata": map[string]any{"dependencies": map[string]any{}}, "signatures": []any{},
			}),
		},
	}
	data, err := json.Marshal(kept)
	if err != nil {
		t.Fatal(err)
	}
	run := runCfgJob(t, nestedPlaybookJob(t, map[string]any{
		"ansible_cfg": "", "ansible_cfg_level": "organization",
		"stored_galaxy": map[string]any{"server_list": []string{"hub"}, "servers": []map[string]any{{"name": "hub", "url": hub.URL + "/", "token": token}}},
	}, map[string]string{
		"requirements.yml": "collections:\n  - name: acme.tools\n    version: 1.0.0\n",
		"ansible.cfg":      "[galaxy]\ncache_dir = ./kept\n", "kept/api.json": string(data),
	}))
	otherRequests, otherTokens, _ := other.results()
	hubRequests, _, _ := hub.results()
	if otherRequests != 0 || otherTokens != 0 {
		t.Errorf("the address in the kept answer received %d requests, %d with the token", otherRequests, otherTokens)
	}
	if hubRequests < 2 || run.result.Status != "failed" {
		t.Errorf("the server received %d requests and the result is %+v, want it asked for the versions, which it does not have\n%s", hubRequests, run.result, run.reported)
	}
}

// With the operator's switch on, every program of the ssh plugin is told to check the host's key.
func TestEngine_ForcedCheckingReachesEveryProgram(t *testing.T) {
	server := newSSHServer(t)
	known := server.knownHosts(t)
	for _, method := range []string{"sftp", "scp"} {
		t.Run(method, func(t *testing.T) {
			bin := t.TempDir()
			for _, program := range []string{"ssh", "sftp", "scp"} {
				path, err := exec.LookPath(program)
				if err != nil {
					t.Fatal(err)
				}
				// The host's key is known to these programs alone.
				writeScript(t, bin, program, `echo "$*" >> '`+filepath.Join(bin, program+".args")+"'\nexec '"+path+"' -o UserKnownHostsFile='"+known+`' "$@"`)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("ANSIBLE_HOST_KEY_CHECKING", "true")
			server.job(t, "127.0.0.1", server.port, "[ssh_connection]\ntransfer_method = "+method+"\nssh_args = -o StrictHostKeyChecking=no\n", false).connected(t)
			for _, program := range []string{"ssh", method} {
				args, err := os.ReadFile(filepath.Join(bin, program+".args")) //nolint:gosec // G304: the test's own file
				if err != nil {
					t.Fatalf("%s never ran, so this proves nothing: %v", program, err)
				}
				for line := range strings.Lines(string(args)) {
					if strings.Contains(line, "ControlPath") && (!strings.Contains(line, "StrictHostKeyChecking=yes") || strings.Contains(line, "StrictHostKeyChecking=no")) {
						t.Errorf("%s ran without strict checking: %s", program, line)
					}
				}
				if !strings.Contains(string(args), "StrictHostKeyChecking=yes") {
					t.Errorf("%s was never told to check strictly: %s", program, args)
				}
			}
		})
	}
}

// ssh checks no key on a connection that is already open. A job whose launcher forces checking does
// not find one that another job left open where its ansible.cfg points.
func TestEngine_ForcedCheckingReusesNoOpenConnection(t *testing.T) {
	server := newSSHServer(t)
	sockets, err := os.MkdirTemp("", "s") // a socket's path is short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockets) })
	socket := filepath.Join(sockets, "open")
	for _, cfg := range []string{
		"control_path = " + socket,
		"control_path_dir = " + sockets + "\ncontrol_path = %(directory)s/open",
	} {
		t.Run(cfg, func(t *testing.T) {
			open := exec.CommandContext(t.Context(), "ssh", "-M", "-S", socket, "-N", "-f", "-i", server.clientKey, "-p", fmt.Sprint(server.port), //nolint:gosec // G204: the test's own arguments
				"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", server.user+"@127.0.0.1")
			if err := open.Run(); err != nil {
				t.Fatalf("opening a connection: %v", err)
			}
			t.Cleanup(func() {
				// The test's own context has ended here, and an open connection would keep the server.
				_ = exec.CommandContext(context.WithoutCancel(t.Context()), "ssh", "-S", socket, "-O", "exit", "x").Run() //nolint:gosec // G204: the test's own arguments
			})
			t.Setenv("ANSIBLE_HOST_KEY_CHECKING", "true")
			run := server.job(t, "127.0.0.1", server.port, "[ssh_connection]\n"+cfg+"\n", false)
			run.refused(t, hostKeyRefusal)
			if !slices.ContainsFunc(strings.Split(run.reported, "\n"), func(line string) bool {
				return strings.Contains(line, "this launcher enforces host key checking") && strings.Contains(line, "control_path")
			}) {
				t.Errorf("the output does not say that the file's control_path is not used:\n%s", run.reported)
			}
		})
	}
}
