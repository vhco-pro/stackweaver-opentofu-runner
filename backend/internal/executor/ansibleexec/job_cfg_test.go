// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// What ansible-config dump prints for the ansible.cfg of a job decides the play's SSH settings. The
// answers are the ones ansible-core 2.21 gives.
func TestExecute_AnsibleCfgDecidesTheSSHSettings(t *testing.T) {
	const (
		galaxyServers = `{"GALAXY_SERVERS": {}}`
		baseChecks    = `[{"name": "HOST_KEY_CHECKING", "origin": "/r/ansible.cfg", "value": true}, ` + galaxyServers + `]`
		baseUnchecked = `[{"name": "HOST_KEY_CHECKING", "origin": "/r/ansible.cfg", "value": false}, ` + galaxyServers + `]`
		checks        = `{"name": "host_key_checking", "origin": "/r/ansible.cfg", "value": true}`
		noChecks      = `{"name": "host_key_checking", "origin": "/r/ansible.cfg", "value": false}`
		args          = `{"name": "ssh_args", "origin": "/r/ansible.cfg", "value": ""}`
		plugin        = `[{"ansible_collections.ansible.builtin.plugins.connection.ssh": [`
	)
	for _, tc := range []struct {
		name, base, connection string
		// checkingVar is the play's ANSIBLE_HOST_KEY_CHECKING, "" for none.
		checkingVar string
		argsVar     bool
	}{
		{"nothing set", "[" + galaxyServers + "]", "[]", "false", true},
		{"checking on in [defaults]", baseChecks, plugin + checks + "]}]", "", true},
		{"checking on in [ssh_connection]", "[]", plugin + checks + "]}]", "", true},
		{"checking off", baseUnchecked, plugin + noChecks + "]}]", "false", true},
		{"an empty ssh_args", "[]", plugin + args + "]}]", "false", false},
		{"both", baseChecks, plugin + checks + "," + args + "]}]", "", false},
		{"on in [defaults] and off in [ssh_connection]", baseChecks, plugin + noChecks + "]}]", "false", true},
		{"off in [defaults] and on in [ssh_connection]", baseUnchecked, plugin + checks + "]}]", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubs := newJobStubs(t)
			names := append(slices.Clone(decidedVars), "ANSIBLE_SSH_COMMON_ARGS")
			t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", strings.Join(names, ","))
			for _, name := range names {
				t.Setenv(name, "inherited")
			}
			for kind, answer := range map[string]string{"base": tc.base, "connection": tc.connection} {
				if err := os.WriteFile(filepath.Join(stubs.dir, "probe."+kind), []byte(answer), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			run := runJob(t, nestedPlaybookJob(t, nil, map[string]string{"ansible.cfg": "[defaults]\n"}), Options{})
			if run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			play := strings.Split(stubs.read(t, "full_env"), "\n")
			checking, n := envValue(play, "ANSIBLE_HOST_KEY_CHECKING")
			if checking != tc.checkingVar || (n > 0) != (tc.checkingVar != "") {
				t.Errorf("ANSIBLE_HOST_KEY_CHECKING = %q (set %d times), want %q", checking, n, tc.checkingVar)
			}
			if args, n := envValue(play, "ANSIBLE_SSH_ARGS"); (n > 0) != tc.argsVar {
				t.Errorf("ANSIBLE_SSH_ARGS = %q (set %d times), want it set: %t", args, n, tc.argsVar)
			}
			for _, kind := range []string{"base", "connection"} {
				probe := strings.Split(stubs.read(t, "probe_env."+kind), "\n")
				for _, name := range names {
					if v, n := envValue(probe, name); n > 0 && name != retryFilesVar {
						t.Errorf("the %s probe runs with %s=%q, want it unset", kind, name, v)
					}
				}
				assertProbePolicy(t, kind, probe, play)
			}
		})
	}
}

// assertProbePolicy checks that a probe loads plugins of the image alone, that Ansible's directories
// were its own and are gone, and that the rest is the policy of every stage.
func assertProbePolicy(t *testing.T, kind string, probe, play []string) {
	t.Helper()
	for name, want := range map[string]string{
		"ANSIBLE_CONNECTION_PLUGINS":   "/usr/share/ansible/plugins/connection",
		"ANSIBLE_DOC_FRAGMENT_PLUGINS": "/usr/share/ansible/plugins/doc_fragments",
		"ANSIBLE_COLLECTIONS_PATH":     "/usr/share/ansible/collections",
		"ANSIBLE_LOG_PATH":             os.DevNull,
	} {
		if got, _ := envValue(probe, name); got != want {
			t.Errorf("the %s probe runs with %s=%q, want %q", kind, name, got, want)
		}
	}
	for _, name := range []string{"ANSIBLE_HOME", "ANSIBLE_LOCAL_TEMP"} {
		dir, _ := envValue(probe, name)
		if other, _ := envValue(play, name); dir == "" || dir == other {
			t.Errorf("the %s probe's %s is %q and the play's %q, want one of its own", kind, name, dir, other)
		}
	}
	assertStagePolicy(t, "the "+kind+" probe", probe, play)
}

// assertStagePolicy checks what every stage of a job has in common with its play.
func assertStagePolicy(t *testing.T, stage string, env, play []string) {
	t.Helper()
	for _, name := range []string{"ANSIBLE_CONFIG", "ANSIBLE_CALLBACK_PLUGINS", "ANSIBLE_STDOUT_CALLBACK", "ANSIBLE_LOAD_CALLBACK_PLUGINS", "ANSIBLE_RETRY_FILES_ENABLED", "STACKWEAVER_HOST_KEY_POLICY", "HOME"} {
		got, _ := envValue(env, name)
		if want, n := envValue(play, name); n == 0 || got != want {
			t.Errorf("%s runs with %s=%q, want the play's %q", stage, name, got, want)
		}
	}
}

// Every stage of a job runs under one policy, which no variable passed on from the launcher changes.
func TestExecute_EveryStageHasTheSamePolicy(t *testing.T) {
	stubs, galaxy := newJobStubs(t), newGalaxyStub(t)
	names := append(slices.Clone(decidedVars), "ANSIBLE_SSH_COMMON_ARGS", "ANSIBLE_SSH_CONTROL_PATH", "ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD", "ANSIBLE_HOST_KEY_AUTO_ADD")
	t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", strings.Join(names, ","))
	for _, name := range names {
		t.Setenv(name, "inherited")
	}
	run := runJob(t, nestedPlaybookJob(t, nil, map[string]string{"requirements.yml": "---\ncollections: []\n"}), Options{})
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	play := strings.Split(stubs.read(t, "full_env"), "\n")
	for _, kind := range []string{"collection", "role"} {
		install := galaxy.lines(t, "env."+kind)
		assertStagePolicy(t, "the "+kind+" install", install, play)
		for _, name := range names {
			if v, _ := envValue(install, name); v == "inherited" {
				t.Errorf("the %s install inherits %s", kind, name)
			}
		}
	}
}

// Reading the ansible.cfg is bounded in time and in output, and a job that ends there says why
// without the system's own words.
func TestExecute_ProbeIsBounded(t *testing.T) {
	timeout := probeTimeout
	t.Cleanup(func() { probeTimeout = timeout })
	for _, tc := range []struct {
		name, script string
		timeout      time.Duration
		want         string
	}{
		{"it does not end", "exec sleep 60", 200 * time.Millisecond, "ansible-config did not finish within 200ms"},
		{"it prints without end", "exec yes " + cfgMarker, time.Minute, "ansible-config printed more than 1048576 bytes"},
		{"it prints no JSON", "echo " + cfgMarker, time.Minute, "ansible-config printed something other than JSON"},
		{"it cannot start", "", time.Minute, "ansible-config could not be run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probeTimeout = tc.timeout
			stubs := newJobStubs(t)
			script := "#!/bin/sh\n" + tc.script + "\n"
			if tc.script == "" {
				script = "#!/nonexistent/" + cfgMarker + "\n"
			}
			if err := os.WriteFile(filepath.Join(stubs.dir, "ansible-config"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
				t.Fatal(err)
			}
			cp := nestedPlaybookJob(t, nil, map[string]string{"ansible.cfg": "[defaults]\n"})
			started := time.Now()
			run := runJob(t, cp, Options{})
			if want := "Failed to read the job's ansible.cfg: " + tc.want; run.result.Status != "failed" || run.result.ErrorMessage != want {
				t.Errorf("result = %+v, want failed with %q", run.result, want)
			}
			if took := time.Since(started); took > 20*time.Second {
				t.Errorf("the job took %s to give up", took)
			}
			if stubs.read(t, "args") != "" {
				t.Error("the play ran")
			}
			if reported := fmt.Sprint(cp.recorded(), cp.outputs, cp.completion); strings.Contains(reported, cfgMarker) || strings.Contains(reported, "no such file") {
				t.Errorf("the job reports what the system or ansible-config said: %s", reported)
			}
		})
	}
}
