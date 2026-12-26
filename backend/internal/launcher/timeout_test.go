// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A job or a sync that runs past the timeout its token carries is stopped and reported failed with
// the timeout as the reason, whatever its kind (#933, D2, AC12).
func TestSupervisionStopsWorkPastItsTimeout(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	api.timeouts = map[string]int{"wi-slow": 1, "run-slow": 1}
	d := newFakeDriver("container")
	// The failure is reported before the kill: an executor stopped by the kill reports itself
	// canceled, and the API keeps the first completion it is given.
	d.onKill = func(job string) {
		if _, _, failed, _ := api.snapshot(); !strings.Contains(failed[job], "exceeded its timeout") {
			t.Errorf("%s was killed before its timeout was reported (reported %q)", job, failed[job])
		}
	}
	l := New(testConfig(api), d)
	l.goos = "linux"
	api.offer(
		runnercontract.PendingJob{JobID: "wi-slow", JobType: runnercontract.JobTypeWorkItem},
		runnercontract.PendingJob{JobID: "run-slow", JobType: "tofu_run", RunType: "plan"},
	)

	runLauncher(t, l)
	for _, job := range []string{"wi-slow", "run-slow"} {
		eventually(t, job+" stopped at its timeout", func() bool {
			d.mu.Lock()
			defer d.mu.Unlock()
			return slices.Contains(d.killed, job)
		})
		eventually(t, job+" reported failed with the timeout", func() bool {
			_, _, failed, _ := api.snapshot()
			return strings.Contains(failed[job], "exceeded its timeout")
		})
		// A timeout fails the job, so its placement is removed as a failure, which a pool's keep
		// window may keep (AC25), although its executor ends with the stopped code.
		eventually(t, job+" removed", func() bool { _, ok := d.removal(job); return ok })
		if p, _ := d.removal(job); p.Canceled {
			t.Errorf("%s, stopped at its timeout, was removed as canceled", job)
		}
	}
}

// The launcher's timer is the job's clock from the start of its placement, whatever the placement is
// doing: it reports the stop as a timeout of the job, with the flag and phase the API classifies by,
// and only then stops the placement (#1618, D2, AC-03). A failure before the deadline carries neither.
func TestWatch_ReportsATimeoutBeforeStopping(t *testing.T) {
	const slow, preparing, failing = "job-slow", "job-preparing", "job-failing"
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	api.timeouts = map[string]int{slow: 1, preparing: 1, failing: 30}
	d := newFakeDriver("container")

	// The executor of job-preparing never gets to its play: it says that it is preparing until it is
	// stopped.
	var prepared, stopped atomic.Int64
	api.onStart = func(job string) {
		if job != preparing {
			return
		}
		go func() {
			for stopped.Load() == 0 && t.Context().Err() == nil {
				prepared.Add(1)
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	d.onKill = func(job string) {
		if job == preparing {
			stopped.Add(1)
		}
		reports := api.reports(job)
		if len(reports) == 0 {
			t.Errorf("%s was stopped before its timeout was reported", job)
			return
		}
		if first := reports[0]; first.Status != "failed" || !first.TimedOut || first.TimeoutPhase != runnercontract.TimeoutPhaseJob {
			t.Errorf("the first report of %s is %s, timed_out %t, phase %q; want failed, true, job", job, first.Status, first.TimedOut, first.TimeoutPhase)
		}
	}
	cfg := testConfig(api)
	cfg.Capacity = 3
	l := New(cfg, d)
	l.goos = "linux"
	api.offer(
		runnercontract.PendingJob{JobID: slow, JobType: "ansible_job"},
		runnercontract.PendingJob{JobID: preparing, JobType: "ansible_job"},
		runnercontract.PendingJob{JobID: failing, JobType: "ansible_job"},
	)

	runLauncher(t, l)
	eventually(t, "the failing job placed", func() bool {
		return slices.ContainsFunc(d.placements(), func(r driver.Request) bool { return r.JobID == failing })
	})
	// An exit code that is not one of the executor's own: it ended without reporting, so the launcher does.
	d.end(failing, 137)
	for _, job := range []string{slow, preparing} {
		eventually(t, job+" stopped at its limit", func() bool {
			d.mu.Lock()
			defer d.mu.Unlock()
			return slices.Contains(d.killed, job)
		})
	}
	if prepared.Load() == 0 {
		t.Error("the preparing placement was never seen preparing before it was stopped")
	}
	eventually(t, "the ordinary failure reported", func() bool { return len(api.reports(failing)) > 0 })
	if r := api.reports(failing)[0]; r.TimedOut || r.TimeoutPhase != "" {
		t.Errorf("a failure before the deadline was reported with timed_out %t and phase %q", r.TimedOut, r.TimeoutPhase)
	}
}

// heldDriver accepts a stop and lets the placement run on until the test ends it.
type heldDriver struct{ *fakeDriver }

func (d heldDriver) Kill(_ context.Context, p driver.Placement, _ time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.killed = append(d.killed, p.Labels[driver.LabelJob])
	return driver.ErrStopUnconfirmed
}

// The report of a job's time limit comes before the job stops, so it is no proof of the stop. When the
// executor is killed before it can report itself, the launcher reports the stop, once the placement has
// ended and without the marks of a timeout.
func TestWatch_ReportsTheStopAfterATimeout(t *testing.T) {
	const job = "job-held"
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	api.timeouts = map[string]int{job: 1}
	d := heldDriver{newFakeDriver("container")}
	l := New(testConfig(api), d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: job, JobType: "ansible_job"})

	runLauncher(t, l)
	eventually(t, "the job placed", func() bool { return len(d.placements()) == 1 })
	api.mu.Lock()
	api.statuses[job] = "deleted"
	api.mu.Unlock()
	eventually(t, "the timeout reported", func() bool { return len(api.reports(job)) > 0 })
	time.Sleep(300 * time.Millisecond) // several status checks and stops
	if reports := api.reports(job); len(reports) != 1 || !reports[0].TimedOut {
		t.Fatalf("the launcher reported %+v while the job still ran, want the timeout alone", reports)
	}
	d.end(job, 137)
	eventually(t, "the placement removed", func() bool { _, ok := d.removal(job); return ok })
	reports := api.reports(job)
	if len(reports) != 2 || reports[1].TimedOut || reports[1].TimeoutPhase != "" || reports[1].Status != "failed" {
		t.Errorf("the launcher reported %+v, want the stop after the timeout", reports)
	}
}

// A placement of a deleted job whose end nobody confirmed is not reported as stopped.
func TestWatch_ReportsNoStopItCannotConfirm(t *testing.T) {
	const job = "job-lost"
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	d := &lostWaitDriver{fakeDriver: newFakeDriver("container"), lost: make(chan struct{})}
	l := New(testConfig(api), d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: job, JobType: "ansible_job"})

	runLauncher(t, l)
	eventually(t, "the job placed", func() bool { return len(d.placements()) == 1 })
	api.mu.Lock()
	api.statuses[job] = "deleted"
	api.mu.Unlock()
	eventually(t, "the job stopped", func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return slices.Contains(d.killed, job)
	})
	close(d.lost)
	eventually(t, "the placement removed", func() bool { _, ok := d.removal(job); return ok })
	if reports := api.reports(job); len(reports) != 0 {
		t.Errorf("the launcher reported %+v for a placement it lost sight of", reports)
	}
}

// lostWaitDriver fails its waits once the test says so.
type lostWaitDriver struct {
	*fakeDriver
	lost chan struct{}
}

func (d *lostWaitDriver) Wait(ctx context.Context, _ driver.Placement) (driver.Exit, error) {
	select {
	case <-d.lost:
		return driver.Exit{}, errors.New("the engine refused the wait")
	case <-ctx.Done():
		return driver.Exit{}, ctx.Err()
	}
}
