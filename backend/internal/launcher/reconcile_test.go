// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"slices"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A restarted launcher re-attaches to its two running placements without claiming them again,
// fails the job whose placement died while it was down, and stops a placement whose job is over
// (#933, D3, AC16).
func TestReconcileAfterARestart(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	api.statuses["run-a"], api.statuses["job-b"], api.statuses["run-dead"], api.statuses["run-over"] = "applying", "running", "planning", "applied"
	// Current claims carry the original identity. Finished placements require an explicit
	// terminal refusal for that original claim before they release capacity.
	api.activeClaims = []runnercontract.ActiveClaim{
		{JobID: "run-a", JobType: "tofu_run", Attempt: 1, Phase: "apply", RunType: "apply"},
		{JobID: "job-b", JobType: "ansible_job", Attempt: 1},
		{JobID: "run-dead", JobType: "tofu_run", Attempt: 1, Phase: "plan", RunType: "plan"},
	}
	api.claims = map[string]runnercontract.PendingJob{}
	for _, claim := range api.activeClaims {
		api.claims[claim.JobID] = runnercontract.PendingJob{JobID: claim.JobID, JobType: claim.JobType, Attempt: claim.Attempt, Phase: claim.Phase, RunType: claim.RunType}
	}
	api.claims["run-over"] = runnercontract.PendingJob{JobID: "run-over", JobType: "tofu_run", Attempt: 1, Phase: "apply", RunType: "apply"}
	d := newFakeDriver("container")
	d.reattach = true
	placement := func(job string, ended bool) driver.Placement {
		labels := map[string]string{driver.LabelJob: job, driver.LabelRunner: "runner-1", driver.LabelManaged: "true", driver.LabelAttempt: "1", driver.LabelKind: "tofu"}
		if job == "job-b" {
			labels[driver.LabelKind] = "ansible"
		} else {
			labels[driver.LabelRunType] = api.claims[job].RunType
		}
		return driver.Placement{ID: "c-" + job, Ended: ended, Labels: labels}
	}
	d.listed = []driver.Placement{placement("run-a", false), placement("job-b", false), placement("run-dead", true), placement("run-over", false)}
	d.end("run-dead", exitFailed)
	l := New(testConfig(api), d)
	l.goos = "linux"
	runLauncher(t, l)

	eventually(t, "the re-attachment", func() bool { return l.running() == 2 })
	eventually(t, "the dead placement's job failed", func() bool { _, _, failed, _ := api.snapshot(); return failed["run-dead"] != "" })
	eventually(t, "the finished job's placement stopped", func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return slices.Contains(d.killed, "run-over")
	})
	// Re-attaching claims nothing, so no new attempt starts. It does mint a token for each job the
	// launcher still holds, of the attempt that is running: the launcher reports a job's failure
	// with the job's token (the API's JobData guard refuses the runner token there), and the token
	// carries the timeout the supervision enforces.
	// Each re-attached job's token request runs on its own supervision goroutine, so it can land
	// after the counts above; wait for all three before comparing.
	eventually(t, "a token for each active job", func() bool { _, tokens, _, _ := api.snapshot(); return len(tokens) >= 3 })
	started, tokens, failed, _ := api.snapshot()
	slices.Sort(tokens)
	if len(started) != 0 || !slices.Equal(tokens, []string{"job-b", "run-a", "run-dead"}) {
		t.Errorf("re-attaching claimed %v and minted %v: want no claim and a token for each active job", started, tokens)
	}
	if failed["run-a"] != "" || failed["job-b"] != "" {
		t.Errorf("a re-attached job was failed: %v", failed)
	}
	d.end("run-a", exitCompleted)
	d.end("job-b", exitCompleted)
	eventually(t, "the re-attached jobs finished", func() bool { return l.running() == 0 })
}

func TestReconcileReportsTheEndedPodsImagePullReason(t *testing.T) {
	const job = "run-pull-timeout"
	pull := models.ImagePull{Image: "registry.example.test/team/runner:1", Reason: "access refused"}
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	api.statuses[job] = "planning"
	api.activeClaims = []runnercontract.ActiveClaim{{JobID: job, JobType: "tofu_run", Attempt: 1, Phase: "plan", RunType: "plan"}}
	api.claims = map[string]runnercontract.PendingJob{job: {JobID: job, JobType: "tofu_run", Attempt: 1, Phase: "plan", RunType: "plan"}}
	d := newFakeDriver(driver.NameKubernetes)
	d.reattach = true
	p := driver.Placement{ID: "pod", Ended: true, Labels: map[string]string{
		driver.LabelJob: job, driver.LabelRunner: "runner-1", driver.LabelManaged: "true",
		driver.LabelAttempt: "1", driver.LabelKind: "tofu", driver.LabelRunType: "plan",
	}}
	d.listed = []driver.Placement{p}
	d.exitCh(p) <- driver.Exit{Code: 125, ImagePull: pull}

	l := New(testConfig(api), d)
	l.goos = "linux"
	runLauncher(t, l)
	eventually(t, "the ended placement reported", func() bool {
		api.mu.Lock()
		defer api.mu.Unlock()
		return len(api.completions[job]) > 0
	})
	api.mu.Lock()
	defer api.mu.Unlock()
	got := api.completions[job][0]
	if got.ImagePull == nil || *got.ImagePull != pull || got.ErrorMessage != pull.Message(true) {
		t.Errorf("recovered completion = %+v, want structured reason %+v", got, pull)
	}
}
