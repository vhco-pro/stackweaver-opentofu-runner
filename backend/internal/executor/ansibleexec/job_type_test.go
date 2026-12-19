// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// jobTypeControlPlane serves a cached playbook with its snapshot and a job_config naming jobType.
func jobTypeControlPlane(t *testing.T, jobType string) *fakeControlPlane {
	t.Helper()
	capturedAt := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	return &fakeControlPlane{
		artifacts: map[string]any{
			"job_id":          "ignored",
			"playbook_path":   "site.yml",
			"project_id":      "7c1d5b0a-2f64-4c1e-9d3a-5e8f7a6b4c21",
			"playbook_source": map[string]any{"mode": "cached", "commit": "0123456789abcdef0123456789abcdef01234567", "captured_at": capturedAt, "size_bytes": 1},
			"job_config":      map[string]any{"job_type": jobType, "forks": 5},
		},
		snapshot: testSnapshot(t, map[string]string{"site.yml": "- hosts: all\n"}),
	}
}

// A job's type decides how ansible-playbook runs it (#1376): a check job is a dry run (--check),
// a syntax job only parses the playbook (--syntax-check), and a run job, an ad hoc job or a job
// whose API sends no type runs the play as written. The runner rework dropped these flags, so a
// check job changed its hosts.
func TestRunAnsiblePlaybook_JobTypeSelectsTheMode(t *testing.T) {
	cases := []struct {
		jobType string
		want    []string // flags that must be present
		absent  []string // flags that must not be
	}{
		{jobType: "check", want: []string{"--check"}, absent: []string{"--syntax-check"}},
		{jobType: "syntax", want: []string{"--syntax-check"}, absent: []string{"--check"}},
		{jobType: "run", absent: []string{"--check", "--syntax-check"}},
		{jobType: "adhoc", absent: []string{"--check", "--syntax-check"}},
		{jobType: "", absent: []string{"--check", "--syntax-check"}},
	}
	for _, tc := range cases {
		name := tc.jobType
		if name == "" {
			name = "none sent"
		}
		t.Run(name, func(t *testing.T) {
			stubs := newJobStubs(t)
			run := runJob(t, jobTypeControlPlane(t, tc.jobType), Options{})
			if run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			args := strings.Fields(stubs.read(t, "args"))
			for _, flag := range tc.want {
				if !slices.Contains(args, flag) {
					t.Errorf("ansible-playbook args %q lack %s", args, flag)
				}
			}
			for _, flag := range tc.absent {
				if slices.Contains(args, flag) {
					t.Errorf("ansible-playbook args %q carry %s, want it absent", args, flag)
				}
			}
		})
	}
}

// A job type the executor does not know fails the job before ansible-playbook starts: running it
// as a plain play could change the hosts of a job that asked for something else.
func TestRunAnsiblePlaybook_UnknownJobTypeFailsWithoutRunning(t *testing.T) {
	stubs := newJobStubs(t)
	run := runJob(t, jobTypeControlPlane(t, "dry-run"), Options{})
	if run.result.Status == "completed" {
		t.Fatalf("result = %+v, want the job failed", run.result)
	}
	if !strings.Contains(run.result.ErrorMessage, `"dry-run"`) {
		t.Errorf("error message = %q, want it to name the job type", run.result.ErrorMessage)
	}
	if args := stubs.read(t, "args"); args != "" {
		t.Errorf("ansible-playbook ran with %q, want it never started", args)
	}
}
