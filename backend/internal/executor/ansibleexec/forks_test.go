// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// Forks 0 means not set: the executor omits -f so ansible.cfg or Ansible's default of 5 applies,
// while any positive value passes -f <n> (#1607).
func TestJobConfigArgs_ForksOmittedWhenZero(t *testing.T) {
	args, errMsg := jobConfigArgs(&runnercontract.AnsibleJobConfig{JobType: runnercontract.AnsibleJobTypeRun, Forks: 0})
	if errMsg != "" {
		t.Fatalf("unexpected error: %s", errMsg)
	}
	if slices.Contains(args, "-f") {
		t.Errorf("jobConfigArgs(forks=0) = %q, want no -f flag", args)
	}

	args, errMsg = jobConfigArgs(&runnercontract.AnsibleJobConfig{JobType: runnercontract.AnsibleJobTypeRun, Forks: 5})
	if errMsg != "" {
		t.Fatalf("unexpected error: %s", errMsg)
	}
	idx := slices.Index(args, "-f")
	if idx < 0 || idx+1 >= len(args) || args[idx+1] != "5" {
		t.Errorf("jobConfigArgs(forks=5) = %q, want -f 5", args)
	}
}

func TestRunAnsiblePlaybook_ForksZeroPassesNoFlag(t *testing.T) {
	for _, tc := range []struct {
		name     string
		forks    int
		wantFlag string
	}{
		{name: "zero omits -f", forks: 0},
		{name: "five passes -f 5", forks: 5, wantFlag: "5"},
		{name: "twenty passes -f 20", forks: 20, wantFlag: "20"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubs := newJobStubs(t)
			cp := jobTypeControlPlane(t, "run")
			cp.artifacts["job_config"] = map[string]any{"job_type": "run", "forks": tc.forks}
			if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			args := strings.Fields(stubs.read(t, "args"))
			idx := slices.Index(args, "-f")
			if tc.wantFlag == "" {
				if idx >= 0 {
					t.Errorf("ansible-playbook args %q carry -f, want it absent when forks is 0", args)
				}
				return
			}
			if idx < 0 || idx+1 >= len(args) || args[idx+1] != tc.wantFlag {
				t.Errorf("ansible-playbook args %q want -f %s", args, tc.wantFlag)
			}
		})
	}
}

// TestRunAnsiblePlaybook_ForksZeroFollowsRepositoryAnsibleCfg runs the real ansible-playbook with
// forks = 17 in the repository's ansible.cfg and reads ansible_forks from the play (#1607).
// A job with forks 0 omits -f so the play runs with 17; the old default of 5 passes -f 5 and
// overrides ansible.cfg down to 5.
func TestRunAnsiblePlaybook_ForksZeroFollowsRepositoryAnsibleCfg(t *testing.T) {
	for _, bin := range []string{"ansible-playbook", "ansible-config"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed: %v", bin, err)
		}
	}

	const play = `- hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - name: report forks
      ansible.builtin.debug:
        msg: "effective_forks={{ ansible_forks }}"
`
	const cfg = "[defaults]\nforks = 17\n"

	readForks := func(t *testing.T, forks int) string {
		t.Helper()
		cp := nestedPlaybookJob(t, map[string]any{
			"job_config":        map[string]any{"job_type": "run", "forks": forks},
			"inventory_content": `{"all": {"hosts": {"localhost": {"ansible_connection": "local"}}}}`,
		}, map[string]string{
			"playbooks/x/site.yml": play,
			"ansible.cfg":          cfg,
		})
		run := runJob(t, cp, Options{})
		if run.result.Status != "completed" {
			t.Fatalf("forks=%d result = %+v, want completed\noutputs:\n%s", forks, run.result, strings.Join(cp.outputs, "\n"))
		}
		for _, line := range cp.outputs {
			var event struct {
				Task struct {
					Name string `json:"name"`
				} `json:"task"`
				Hosts map[string]struct {
					Msg string `json:"msg"`
				} `json:"hosts"`
			}
			if json.Unmarshal([]byte(line), &event) != nil || event.Task.Name != "report forks" {
				continue
			}
			for _, host := range event.Hosts {
				if host.Msg != "" {
					return host.Msg
				}
			}
		}
		t.Fatalf("forks=%d play reported no ansible_forks message\noutputs:\n%s", forks, strings.Join(cp.outputs, "\n"))
		return ""
	}

	if got := readForks(t, 0); got != "effective_forks=17" {
		t.Errorf("forks=0 reported %q, want effective_forks=17 from repository ansible.cfg", got)
	}
	// Proves the old default of 5 overrides ansible.cfg, so the assertion above would fail against it.
	if got := readForks(t, 5); got != "effective_forks=5" {
		t.Errorf("forks=5 reported %q, want effective_forks=5 overriding ansible.cfg", got)
	}
}
