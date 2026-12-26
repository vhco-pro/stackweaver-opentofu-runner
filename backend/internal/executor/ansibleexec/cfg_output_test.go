// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// cfgMarker stands for a value of a stored or repository file, which no line of the output may hold.
const cfgMarker = "marker-value-1648"

// The output of a job names the ansible.cfg its play ran with, right after the line that names the
// commit, and what of the other files was used or left out. It names files, servers and settings and
// holds no value.
func TestExecute_CfgOutputLines(t *testing.T) {
	stored := func(level string) map[string]any {
		hub := map[string]any{"name": "private_hub", "url": "https://hub.example.test/api/", "token": cfgMarker}
		return map[string]any{
			"ansible_cfg": "[defaults]\nansible_managed = " + cfgMarker + "\n", "ansible_cfg_level": level,
			"stored_galaxy": map[string]any{"server_list": []string{"private_hub"}, "servers": []map[string]any{hub}},
		}
	}
	adhoc := func(artifacts map[string]any) map[string]any {
		all := map[string]any{"playbook_path": "adhoc.yml", "playbook_content": "- hosts: all\n"}
		for name, value := range artifacts {
			all[name] = value
		}
		return all
	}
	const (
		repositoryCfg = "[ssh_connection]\nssh_args = -o ProxyCommand=" + cfgMarker + "\n"
		requirements  = "collections:\n  - name: acme.tools\n"
		sshSettings   = `[{"ssh": [{"name": "port", "value": 22}, {"name": "ssh_args", "value": "` + cfgMarker + `"}, {"name": "ssh_common_args", "value": "` + cfgMarker + `"}]}]`
		notApplied    = "The organization's stored ansible.cfg is not applied to this play, because the repository has its own.\n"
	)
	for _, tc := range []struct {
		name       string
		repository bool
		artifacts  map[string]any
		files      map[string]string
		// forced is the operator's host key checking switch.
		forced     bool
		connection string
		want       []string
	}{
		{name: "a repository file alone", repository: true, files: map[string]string{"ansible.cfg": repositoryCfg}, want: []string{"ansible.cfg: the repository's ansible.cfg\n"}},
		{name: "a file beside the playbook", repository: true, files: map[string]string{"playbooks/x/ansible.cfg": repositoryCfg}, want: []string{"ansible.cfg: the repository's playbooks/x/ansible.cfg\n"}},
		{
			name: "a repository file, stored servers and requirements", repository: true, artifacts: stored("organization"),
			files: map[string]string{"ansible.cfg": repositoryCfg, "requirements.yml": requirements},
			want:  []string{"ansible.cfg: the repository's ansible.cfg\n" + notApplied, "Galaxy servers from the organization's stored file: private_hub\n"},
		},
		{
			name: "a repository file and stored servers without requirements", repository: true, artifacts: stored("organization"),
			files: map[string]string{"ansible.cfg": repositoryCfg}, want: []string{"ansible.cfg: the repository's ansible.cfg\n" + notApplied},
		},
		{name: "a project's file and no repository file", repository: true, artifacts: stored("project"), want: []string{"ansible.cfg: the project's stored file (the repository has none)\n"}},
		{name: "a command with an organization's file", artifacts: adhoc(stored("organization")), want: []string{"ansible.cfg: the organization's stored file (no repository)\n"}},
		{name: "neither", repository: true, want: []string{"ansible.cfg: none\n"}},
		{name: "a command with neither", artifacts: adhoc(nil), want: []string{"ansible.cfg: none\n"}},
		{
			name: "checking forced over a file's SSH settings", repository: true, files: map[string]string{"ansible.cfg": repositoryCfg}, forced: true, connection: sshSettings,
			want: []string{
				"ansible.cfg: the repository's ansible.cfg\n",
				"ansible.cfg settings not used, because this launcher enforces host key checking: ssh_args, ssh_common_args\n",
			},
		},
		{
			name: "checking forced over a file that turns it off", repository: true, files: map[string]string{"ansible.cfg": repositoryCfg}, forced: true,
			connection: `[{"ssh": [{"name": "host_key_checking", "value": false}]}]`,
			want: []string{
				"ansible.cfg: the repository's ansible.cfg\n",
				"ansible.cfg settings not used, because this launcher enforces host key checking: host_key_checking\n",
			},
		},
		{
			name: "a provisioning callback's job", repository: true, files: map[string]string{"ansible.cfg": repositoryCfg}, connection: sshSettings,
			artifacts: map[string]any{"job_config": map[string]any{"provisioning_callback": true}},
			want: []string{
				"ansible.cfg: the repository's ansible.cfg\n",
				"ansible.cfg settings not used, because a provisioning callback binds this job to the host that called: ssh_args, ssh_common_args\n",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubs := newJobStubs(t)
			newGalaxyStub(t)
			t.Setenv("ANSIBLE_HOST_KEY_CHECKING", fmt.Sprint(tc.forced))
			if tc.connection != "" {
				if err := os.WriteFile(filepath.Join(stubs.dir, "probe.connection"), []byte(tc.connection), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cp := &fakeControlPlane{artifacts: tc.artifacts}
			if tc.repository {
				cp = nestedPlaybookJob(t, tc.artifacts, tc.files)
			}
			if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			events := cp.recorded()
			if tc.repository {
				if len(events) == 0 || events[0].Event != "playbook_source" {
					t.Fatalf("events = %+v, want the commit's line first", events)
				}
				events = events[1:]
			}
			var got []string
			for _, ev := range events {
				if ev.Event == "ansible_cfg" || ev.Event == "galaxy_servers" {
					got = append(got, ev.Stdout)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("the lines are %q, want %q", got, tc.want)
			}
			if len(events) == 0 || events[0].Event != "ansible_cfg" {
				t.Errorf("events = %+v, want the configuration's line at the top", events)
			}
			if reported := fmt.Sprint(cp.recorded(), cp.outputs, cp.completion); strings.Contains(reported, cfgMarker) {
				t.Errorf("the output holds a value of a file: %s", reported)
			}
		})
	}
}

// A configuration Ansible cannot read ends the job before anything is installed or run. The message
// says whose file it is and nothing of what Ansible said, which can quote a line of the file.
func TestExecute_UnreadableCfg(t *testing.T) {
	stored := func(level string) map[string]any {
		return map[string]any{"ansible_cfg": "[defaults]\nforks = 1\n", "ansible_cfg_level": level}
	}
	for owner, tc := range map[string]struct {
		artifacts map[string]any
		files     map[string]string
	}{
		"repository's":   {stored("organization"), map[string]string{"ansible.cfg": "[defaults]\n"}},
		"organization's": {stored("organization"), nil},
		"project's":      {stored("project"), nil},
	} {
		t.Run(owner, func(t *testing.T) {
			stubs, galaxy := newJobStubs(t), newGalaxyStub(t)
			if err := os.WriteFile(filepath.Join(stubs.dir, "probe.fail"), []byte("DuplicateOptionError: "+cfgMarker+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			files := map[string]string{"requirements.yml": "collections:\n  - name: acme.tools\n"}
			for name, content := range tc.files {
				files[name] = content
			}
			cp := nestedPlaybookJob(t, tc.artifacts, files)
			run := runJob(t, cp, Options{})
			want := Result{Status: "failed", ErrorMessage: "Ansible cannot read the " + owner + " ansible.cfg. Check it with `ansible-config dump`."}
			if !reflect.DeepEqual(run.result, want) {
				t.Errorf("result = %+v, want %+v", run.result, want)
			}
			if stubs.read(t, "playbook_path") != "" || len(galaxy.lines(t, "config.collection")) != 0 {
				t.Error("the job went on to install or run something")
			}
			if reported := fmt.Sprint(cp.recorded(), cp.outputs, cp.completion); strings.Contains(reported, cfgMarker) {
				t.Errorf("the output holds what Ansible said of the file: %s", reported)
			}
		})
	}
}
