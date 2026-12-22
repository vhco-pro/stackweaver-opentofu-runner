// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/jobproc"
)

// blockingJobs returns a driver whose jobs run until their release channel closes, with a counting
// sweep that fails while failing is set.
func blockingJobs(release map[string]chan struct{}, sweeps *atomic.Int32, failing *atomic.Bool) *InProcess {
	d := &InProcess{ReapLeftovers: true, Executors: map[string]ExecutorFunc{"tofu": func(_ context.Context, inv Invocation) int {
		if ch := release[inv.JobID]; ch != nil {
			<-ch
		}
		return 0
	}}}
	d.sweep = func(context.Context) (jobproc.Result, error) {
		sweeps.Add(1)
		if failing != nil && failing.Load() {
			return jobproc.Result{}, errors.New("one process would not stop")
		}
		return jobproc.Result{}, nil
	}
	return d
}

// A sweep runs only when no job runs, so it never kills a running job's processes, and a job's
// end is reported only after it (#1426).
func TestInProcessSweepsOnlyWhenNoJobRuns(t *testing.T) {
	var sweeps atomic.Int32
	release := map[string]chan struct{}{"a": make(chan struct{}), "b": make(chan struct{})}
	d := blockingJobs(release, &sweeps, nil)
	pa, err := d.Place(t.Context(), Request{JobID: "a", Kind: "tofu"})
	if err != nil {
		t.Fatal(err)
	}
	pb, err := d.Place(t.Context(), Request{JobID: "b", Kind: "tofu"})
	if err != nil {
		t.Fatal(err)
	}
	close(release["a"])
	if _, err := d.Wait(t.Context(), pa); err != nil {
		t.Fatal(err)
	}
	if n := sweeps.Load(); n != 0 {
		t.Fatalf("swept %d times while job b runs, want 0", n)
	}
	close(release["b"])
	if _, err := d.Wait(t.Context(), pb); err != nil {
		t.Fatal(err)
	}
	if n := sweeps.Load(); n != 1 {
		t.Fatalf("swept %d times once no job runs, want 1", n)
	}
}

// Once a job has ended, the driver takes no new job until every running job has ended and its
// leftovers are swept, so a leftover cannot outlive its job into a later one however busy the
// launcher stays (#1426).
func TestInProcessDrainsBeforeTakingAJobAfterOneEnded(t *testing.T) {
	var sweeps atomic.Int32
	release := map[string]chan struct{}{"a": make(chan struct{}), "b": make(chan struct{}), "c": make(chan struct{})}
	t.Cleanup(func() { close(release["c"]) })
	d := blockingJobs(release, &sweeps, nil)
	if !d.Accepting() {
		t.Fatal("a fresh driver takes no jobs")
	}
	pa, err := d.Place(t.Context(), Request{JobID: "a", Kind: "tofu"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Place(t.Context(), Request{JobID: "b", Kind: "tofu"}); err != nil {
		t.Fatal(err)
	}
	if !d.Accepting() {
		t.Fatal("the driver held jobs back while no job had ended")
	}
	close(release["a"])
	if _, err := d.Wait(t.Context(), pa); err != nil {
		t.Fatal(err)
	}
	if d.Accepting() {
		t.Fatal("the driver takes jobs while job a's leftovers wait for job b to end")
	}
	placed := make(chan error, 1)
	go func() {
		_, err := d.Place(t.Context(), Request{JobID: "c", Kind: "tofu"})
		placed <- err
	}()
	select {
	case err := <-placed:
		t.Fatalf("job c was placed while job b runs: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release["b"])
	select {
	case err := <-placed:
		if err != nil {
			t.Fatalf("job c after the sweep: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("job c was not placed once the jobs ended and were swept")
	}
	if n := sweeps.Load(); n != 1 {
		t.Errorf("swept %d times, want 1", n)
	}
}

// A placement that waits for the sweep gives up when its context ends.
func TestInProcessWaitingPlacementEndsWithItsContext(t *testing.T) {
	var sweeps atomic.Int32
	release := map[string]chan struct{}{"a": make(chan struct{}), "b": make(chan struct{})}
	t.Cleanup(func() { close(release["b"]) })
	d := blockingJobs(release, &sweeps, nil)
	pa, _ := d.Place(t.Context(), Request{JobID: "a", Kind: "tofu"})
	if _, err := d.Place(t.Context(), Request{JobID: "b", Kind: "tofu"}); err != nil {
		t.Fatal(err)
	}
	close(release["a"])
	if _, err := d.Wait(t.Context(), pa); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := d.Place(ctx, Request{JobID: "c", Kind: "tofu"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting placement = %v, want its context's deadline", err)
	}
}

// While leftovers cannot be stopped, the driver offers no capacity and refuses jobs, and admits
// them again once a retried sweep succeeds.
func TestInProcessRefusesJobsWhileLeftoversRemain(t *testing.T) {
	var sweeps atomic.Int32
	var failing atomic.Bool
	failing.Store(true)
	d := blockingJobs(nil, &sweeps, &failing)
	p, err := d.Place(t.Context(), Request{JobID: "first", Kind: "tofu"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := d.Wait(ctx, p); err != nil {
		t.Fatal(err)
	}
	if d.Accepting() {
		t.Fatal("the driver offers capacity while an earlier job's processes may remain")
	}
	if _, err := d.Place(t.Context(), Request{JobID: "second", Kind: "tofu"}); err == nil {
		t.Fatal("placed a job while an earlier job's processes may remain")
	}
	failing.Store(false)
	d.jobsMu.Lock()
	d.lastSweep = time.Time{}
	d.jobsMu.Unlock()
	if !d.Accepting() {
		t.Fatal("a retried sweep that succeeded did not reopen the driver")
	}
	if _, err := d.Place(t.Context(), Request{JobID: "third", Kind: "tofu"}); err != nil {
		t.Fatalf("a job after a successful sweep: %v", err)
	}
}
