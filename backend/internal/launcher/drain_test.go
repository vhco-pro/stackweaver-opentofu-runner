// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestDrainRetainsInProcessWorkWhenStopCannotBeConfirmed(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	started, canceled := make(chan struct{}), make(chan struct{})
	// The executor sees the stop but keeps cleaning up, as a job saving its state does.
	d := &driver.InProcess{Executors: map[string]driver.ExecutorFunc{"tofu": func(ctx context.Context, _ driver.Invocation) int {
		close(started)
		<-ctx.Done()
		close(canceled)
		<-release
		return exitCompleted
	}}}
	cfg := testConfig(api)
	cfg.DrainGrace = 10 * time.Millisecond
	cfg.KillGrace = 5 * time.Millisecond
	d.JobImages = cfg.JobImages
	l := New(cfg, d)
	l.goos = "linux"
	stopUnconfirmed := make(chan struct{})
	var signal sync.Once
	l.Client().Log = func(_ string, args ...any) {
		for _, arg := range args {
			if err, ok := arg.(error); ok && errors.Is(err, driver.ErrStopUnconfirmed) {
				signal.Do(func() { close(stopUnconfirmed) })
			}
		}
	}
	api.offer(runnercontract.PendingJob{JobID: "run-confirm-stop", JobType: "tofu_run"})

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	result := make(chan error, 1)
	go func() { result <- l.Run(ctx) }()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("launcher exited before starting the executor: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("launcher did not start the executor")
	}

	stop()
	for name, ch := range map[string]chan struct{}{"the executor was not canceled": canceled, "the stop grace period did not elapse": stopUnconfirmed} {
		select {
		case <-ch:
		case err := <-result:
			t.Fatalf("launcher exited while the job was still running: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal(name)
		}
	}
	api.mu.Lock()
	beats := api.heartbeats
	api.mu.Unlock()

	// Hold for many heartbeat intervals: the launcher keeps the slot, stays registered and keeps
	// heartbeating, so the monitor does not mark it offline while the job exits.
	for hold := time.Now().Add(300 * time.Millisecond); time.Now().Before(hold); time.Sleep(10 * time.Millisecond) {
		select {
		case err := <-result:
			t.Fatalf("launcher exited while the job was still running: %v", err)
		default:
		}
		if _, _, _, deregistered := api.snapshot(); deregistered {
			t.Fatal("launcher deregistered before observing executor exit")
		}
		if n := l.running(); n != 1 {
			t.Fatalf("launcher running = %d, want one retained slot", n)
		}
	}
	api.mu.Lock()
	beatsWhileWaiting := api.heartbeats - beats
	api.mu.Unlock()
	if beatsWhileWaiting == 0 {
		t.Error("launcher stopped heartbeating while it waited for the job to exit")
	}

	unblock()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("drain after job exit: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("launcher did not exit after the job stopped")
	}
	if n := l.running(); n != 0 {
		t.Errorf("launcher running = %d after job exit, want zero", n)
	}
	if _, _, _, deregistered := api.snapshot(); !deregistered {
		t.Error("launcher did not deregister after the job stopped")
	}
}

// Told to stop (SIGTERM), a launcher claims nothing more, lets its in-flight job finish and then
// deregisters (#933, D3, AC18).
func TestDrainFinishesInFlightWorkAndDeregisters(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	d := newFakeDriver("container")
	cfg := testConfig(api)
	cfg.DrainGrace = 5 * time.Second
	l := New(cfg, d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: "run-1", JobType: "tofu_run", RunType: "plan"})

	ctx, stop := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { result <- l.Run(ctx) }()
	eventually(t, "the first job placed", func() bool { return len(d.placements()) == 1 })

	stop() // SIGTERM
	api.offer(runnercontract.PendingJob{JobID: "run-2", JobType: "tofu_run", RunType: "plan"})
	time.Sleep(100 * time.Millisecond)
	if _, _, _, deregistered := api.snapshot(); deregistered {
		t.Fatal("the launcher deregistered while a job was still running")
	}
	d.end("run-1", exitCompleted)

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the launcher did not finish draining")
	}
	started, _, failed, deregistered := api.snapshot()
	if !deregistered {
		t.Error("the drained launcher did not deregister")
	}
	if slices.Contains(started, "run-2") {
		t.Error("a draining launcher claimed new work")
	}
	if msg, ok := failed["run-1"]; ok {
		t.Errorf("a job that completed was reported failed: %q", msg)
	}
}

// An executor whose completion did not reach the API exits with the unreported code (2, as a Go
// panic does): the launcher reports the job, so it does not stay running for ever.
func TestSupervisionReportsAnExecutorThatCouldNotReport(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	d := newFakeDriver("kubernetes")
	l := New(testConfig(api), d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: "run-unreported", JobType: "tofu_run"})

	runLauncher(t, l)
	eventually(t, "the job placed", func() bool { return len(d.placements()) == 1 })
	d.end("run-unreported", 2)
	eventually(t, "the job reported", func() bool { _, _, failed, _ := api.snapshot(); return failed["run-unreported"] != "" })
}

// A placement whose executor ends without reporting (a crash, an OOM kill) is reported failed by
// the launcher; a canceled job's placement is stopped.
func TestSupervisionReportsACrashAndStopsACancel(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	d := newFakeDriver("container")
	l := New(testConfig(api), d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: "run-crash", JobType: "tofu_run"}, runnercontract.PendingJob{JobID: "job-cancel", JobType: "ansible_job"})

	runLauncher(t, l)
	eventually(t, "both jobs placed", func() bool { return len(d.placements()) == 2 })

	d.end("run-crash", 137)
	eventually(t, "the crash reported", func() bool { _, _, failed, _ := api.snapshot(); return failed["run-crash"] != "" })

	api.mu.Lock()
	api.statuses["job-cancel"] = "canceled"
	api.mu.Unlock()
	eventually(t, "the canceled job stopped", func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return slices.Contains(d.killed, "job-cancel")
	})
	if _, _, failed, _ := api.snapshot(); failed["job-cancel"] != "" {
		t.Errorf("a canceled job whose executor stopped was reported failed: %q", failed["job-cancel"])
	}
	// A cancel is not a failure: the placement is removed as canceled, so keep_failed_jobs_for does
	// not keep it and the container or pod is gone within the cancel's ten seconds (AC12). A crash is
	// removed as a failure, which a keep window may keep (AC25).
	eventually(t, "the canceled job's placement removed", func() bool { _, ok := d.removal("job-cancel"); return ok })
	if p, _ := d.removal("job-cancel"); !p.Canceled {
		t.Errorf("the canceled job's placement was removed as a failure: %+v", p)
	}
	if p, ok := d.removal("run-crash"); !ok || p.Canceled {
		t.Errorf("the crashed job's placement = %+v (removed %t), want it removed as a failure", p, ok)
	}
	for _, p := range d.placements() {
		if p.Token == "" || p.Kind == "" {
			t.Errorf("placement %+v lacks its token or engine", p)
		}
	}
}

// A job deleted while it runs answers 404 with job-deleted. Its
// placement is stopped and removed as a cancel is, and the launcher reports nothing: the executor
// reported the stop itself.
func TestSupervisionStopsAPlacementWhoseJobWasDeleted(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	d := newFakeDriver("container")
	l := New(testConfig(api), d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: "job-deleted", JobType: "ansible_job"})

	runLauncher(t, l)
	eventually(t, "the job placed", func() bool { return len(d.placements()) == 1 })
	api.mu.Lock()
	api.statuses["job-deleted"] = "deleted"
	api.mu.Unlock()
	eventually(t, "the deleted job stopped", func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return slices.Contains(d.killed, "job-deleted")
	})
	eventually(t, "its placement removed", func() bool { _, ok := d.removal("job-deleted"); return ok })
	if p, _ := d.removal("job-deleted"); !p.Canceled {
		t.Errorf("the deleted job's placement was removed as a failure: %+v", p)
	}
	if _, _, failed, _ := api.snapshot(); failed["job-deleted"] != "" {
		t.Errorf("a deleted job was reported failed: %q", failed["job-deleted"])
	}
}

// An executor of a deleted job that was killed before it could report is reported by the launcher: its
// execution outlives the job's row, and a workflow run waits for its end.
func TestSupervisionReportsAKilledExecutorOfADeletedJob(t *testing.T) {
	const job = "job-killed"
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	d := newFakeDriver("container")
	d.onKill = func(id string) { d.end(id, 137) }
	l := New(testConfig(api), d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: job, JobType: "ansible_job"})

	runLauncher(t, l)
	eventually(t, "the job placed", func() bool { return len(d.placements()) == 1 })
	api.mu.Lock()
	api.statuses[job] = "deleted"
	api.mu.Unlock()
	eventually(t, "its placement removed", func() bool { _, ok := d.removal(job); return ok })
	if p, _ := d.removal(job); !p.Canceled {
		t.Errorf("the deleted job's placement was removed as a failure: %+v", p)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	reason, token := api.failed[job], api.failedBy[job]
	if want := "the job's process ended with exit code 137 without reporting"; reason != want || token != "swj-"+job {
		t.Errorf("the launcher reported %q with %q, want %q with the job token", reason, token, want)
	}
}

// A job deleted while it runs gives its slot back once it has stopped, whichever engine ran it: the API's
// answer to the report of its end is final.
func TestSupervisionFreesTheSlotsOfDeletedJobs(t *testing.T) {
	jobs := []runnercontract.PendingJob{{JobID: "job-gone", JobType: "ansible_job"}, {JobID: "run-gone", JobType: "tofu_run"}}
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	d := newFakeDriver("container")
	d.onKill = func(id string) { d.end(id, 137) } // killed before it could report
	l := New(testConfig(api), d)
	l.goos = "linux"
	free := func(want int) func() bool {
		return func() bool {
			api.mu.Lock()
			defer api.mu.Unlock()
			return api.free == want
		}
	}
	api.offer(jobs...)

	runLauncher(t, l)
	eventually(t, "both slots taken", func() bool { return len(d.placements()) == 2 && free(0)() })
	api.mu.Lock()
	for _, job := range jobs {
		api.statuses[job.JobID] = "deleted"
	}
	api.mu.Unlock()
	eventually(t, "both slots free", free(2))
	for _, job := range jobs {
		if n := len(api.reports(job.JobID)); n != 1 {
			t.Errorf("the end of %s was reported %d times, want once", job.JobID, n)
		}
	}
}

// An executor stops a canceled job itself within one of its status polls, often before the
// launcher's own poll sees the cancel: it exits with the stopped code, which it uses for a cancel
// alone. That placement is removed as canceled too, never kept as a failure (AC12). A placement the
// launcher stopped at the job's timeout ends with the same code and is a failure (AC25).
func TestSupervisionRemovesAPlacementTheExecutorStoppedAsCanceled(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	d := newFakeDriver("container")
	l := New(testConfig(api), d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: "run-self-stopped", JobType: "tofu_run"})

	runLauncher(t, l)
	eventually(t, "the job placed", func() bool { return len(d.placements()) == 1 })
	d.end("run-self-stopped", exitStopped)
	eventually(t, "the placement removed", func() bool { _, ok := d.removal("run-self-stopped"); return ok })
	if p, _ := d.removal("run-self-stopped"); !p.Canceled {
		t.Errorf("a placement its executor stopped for a cancel was removed as a failure: %+v", p)
	}
}

// A drain requested through the API (the heartbeat answers Drain) stops claiming, lets the
// in-flight job finish and deregisters, like SIGTERM does (#933, D11, AC18).
func TestRemoteDrainFinishesInFlightWorkAndDeregisters(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	d := newFakeDriver("container")
	cfg := testConfig(api)
	cfg.DrainGrace = 5 * time.Second
	l := New(cfg, d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: "run-1", JobType: "tofu_run", RunType: "plan"})

	result := make(chan error, 1)
	go func() { result <- l.Run(t.Context()) }()
	eventually(t, "the first job placed", func() bool { return len(d.placements()) == 1 })

	api.mu.Lock()
	api.drain = true
	api.mu.Unlock()
	api.offer(runnercontract.PendingJob{JobID: "run-2", JobType: "tofu_run", RunType: "plan"})
	time.Sleep(200 * time.Millisecond)
	if _, _, _, deregistered := api.snapshot(); deregistered {
		t.Fatal("the launcher deregistered while a job was still running")
	}
	d.end("run-1", exitCompleted)

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the launcher did not finish draining")
	}
	started, _, _, deregistered := api.snapshot()
	if !deregistered {
		t.Error("the drained launcher did not deregister")
	}
	if slices.Contains(started, "run-2") {
		t.Error("a draining launcher claimed new work")
	}
}
