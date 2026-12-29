// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A launcher whose engine or cluster takes no jobs stops asking for work instead of failing the
// pool's whole queue, tries one job after each pause, and is back to normal once one is placed.
func TestLauncherThatCannotPlaceStopsAskingForWork(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	for i := range 20 {
		api.offer(runnercontract.PendingJob{JobID: fmt.Sprintf("run-%02d", i), JobType: "tofu_run"})
	}
	d := newFakeDriver("kubernetes")
	d.placeErr = &driver.UnavailableError{Err: errors.New("exceeded quota")}
	cfg := testConfig(api)
	cfg.IdleBeat = 200 * time.Millisecond
	l := New(cfg, d)
	l.goos = "linux"
	runLauncher(t, l)

	eventually(t, "a first failure reported as unplaced", func() bool {
		api.mu.Lock()
		defer api.mu.Unlock()
		return len(api.unplaced) > 0
	})
	time.Sleep(time.Second)
	started, _, _, _ := api.snapshot()
	// Two at first, then one after 200, 400 and 800 ms.
	if len(started) > 5 {
		t.Fatalf("claimed %d jobs in a second without placing any", len(started))
	}

	d.mu.Lock()
	d.placeErr = nil
	d.mu.Unlock()
	eventually(t, "the launcher at its full capacity again", func() bool { return len(d.placements()) == cfg.Capacity })
}

// A job's own failure, such as an image that cannot be pulled, pauses nothing and is final.
func TestAJobsOwnPlacementFailurePausesNothing(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	for i := range 6 {
		api.offer(runnercontract.PendingJob{JobID: fmt.Sprintf("run-%02d", i), JobType: "tofu_run"})
	}
	d := newFakeDriver("container")
	d.placeErr = errors.New("pulling the job image registry.test/none: not found")
	l := New(testConfig(api), d)
	l.goos = "linux"
	runLauncher(t, l)
	eventually(t, "every job failed", func() bool { _, _, failed, _ := api.snapshot(); return len(failed) == 6 })
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.unplaced) != 0 {
		t.Errorf("reported %v as unplaced", api.unplaced)
	}
	if l.gate.allow(2) != 2 {
		t.Error("the launcher holds its capacity back")
	}
}

func TestPlacementGatePauseGrowsAndIsBounded(t *testing.T) {
	var g placementGate
	last := time.Duration(0)
	for i := range 40 {
		g.until = time.Time{}
		pause := g.record(false, true, 10*time.Second)
		if pause < last || pause > maxPlacementPause {
			t.Fatalf("failure %d pauses %s after %s", i, pause, last)
		}
		if again := g.record(false, true, 10*time.Second); again != 0 {
			t.Fatalf("a second failure of the same outage paused %s more", again)
		}
		last = pause
	}
	if last != maxPlacementPause {
		t.Errorf("the pause settled at %s, want %s", last, maxPlacementPause)
	}
	if g.allow(4) != 0 {
		t.Error("work is asked for during a pause")
	}
	g.until = time.Time{}
	if g.allow(4) != 1 {
		t.Error("after a pause more or less than one job is tried")
	}
	g.enter()
	if g.allow(4) != 0 {
		t.Error("a second job is claimed while the first is being tried")
	}
	g.record(true, false, 0)
	g.leave()
	if g.allow(4) != 4 {
		t.Error("a placed job does not restore the capacity")
	}
}

// A placement whose last step got no answer may run after all: the launcher pauses, and the job is
// reported failed rather than returned to its pool, where it could run twice.
func TestAnUnansweredStartIsNotReportedUnplaced(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	api.offer(runnercontract.PendingJob{JobID: "run-1", JobType: "tofu_run"})
	d := newFakeDriver("container")
	d.placeErr = &driver.UnavailableError{Err: errors.New("starting the job container: no answer"), MayRun: true}
	l := New(testConfig(api), d)
	l.goos = "linux"
	runLauncher(t, l)
	eventually(t, "the job reported failed", func() bool { _, _, failed, _ := api.snapshot(); return len(failed) == 1 })
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.unplaced) != 0 {
		t.Error("the job was reported as never placed")
	}
	if reports := api.completions["run-1"]; len(reports) != 1 || reports[0].Stopped {
		t.Errorf("reports %+v, want one that does not say that the job stopped", reports)
	}
}

// An apply that could not be placed is not returned to its pool: the launcher reports it failed.
func TestAnUnplacedApplyFails(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	api.offer(runnercontract.PendingJob{JobID: "run-1", JobType: "tofu_run", RunType: "apply"})
	d := newFakeDriver("kubernetes")
	d.placeErr = &driver.UnavailableError{Err: errors.New("exceeded quota")}
	l := New(testConfig(api), d)
	l.goos = "linux"
	runLauncher(t, l)
	eventually(t, "the apply reported failed", func() bool { _, _, failed, _ := api.snapshot(); return len(failed) == 1 })
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.unplaced) != 0 || api.failedBy["run-1"] != "swj-run-1" {
		t.Errorf("unplaced %v, reported with %s; want a failure with the job's token", api.unplaced, api.failedBy["run-1"])
	}
}

// A placement that never started goes back to its pool, as one that could not be made does.
func TestAPlacementThatNeverStartedIsReportedUnplaced(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	api.offer(runnercontract.PendingJob{JobID: "run-1", JobType: "tofu_run"})
	d := newFakeDriver("kubernetes")
	l := New(testConfig(api), d)
	l.goos = "linux"
	runLauncher(t, l)
	eventually(t, "the job placed", func() bool { return len(d.placements()) == 1 })
	d.exitCh(driver.Placement{Labels: map[string]string{driver.LabelJob: "run-1"}}) <- driver.Exit{Code: 2, Reason: "Unschedulable: no room", NeverRan: true}
	eventually(t, "the job reported", func() bool { _, _, failed, _ := api.snapshot(); return len(failed) == 1 })
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.unplaced) != 1 || api.failed["run-1"] != "the job never started (Unschedulable: no room)" {
		t.Errorf("unplaced %v, reported %q; want it returned to its pool with the reason", api.unplaced, api.failed["run-1"])
	}
}

// An answer whose offers cannot be claimed is not asked for again at once.
func TestUnclaimableOffersDoNotSpinTheHeartbeat(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	api.keepOffering = true
	api.offer(runnercontract.PendingJob{JobID: "", JobType: "tofu_run"})
	cfg := testConfig(api)
	cfg.IdleBeat = 100 * time.Millisecond
	l := New(cfg, newFakeDriver("container"))
	l.goos = "linux"
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	_ = l.Run(ctx)
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.heartbeats > 30 {
		t.Errorf("%d heartbeats in a second for an offer that cannot be claimed", api.heartbeats)
	}
}
