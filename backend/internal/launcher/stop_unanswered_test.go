// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// lostStopDriver loses the first stop: its engine neither answers it nor carries it out.
type lostStopDriver struct {
	*fakeDriver
	stops   atomic.Int32
	down    atomic.Int32 // how many stops after the first find no engine to talk to
	waitErr error        // every Wait after the first stop fails with it when set
}

func (d *lostStopDriver) Kill(ctx context.Context, p driver.Placement, grace time.Duration) error {
	if d.stops.Add(1) == 1 {
		return driver.ErrStopUnconfirmed
	}
	if d.down.Add(-1) >= 0 {
		return errors.New("connection refused")
	}
	return d.fakeDriver.Kill(ctx, p, grace)
}

func (d *lostStopDriver) Wait(ctx context.Context, p driver.Placement) (driver.Exit, error) {
	if d.waitErr != nil && d.stops.Load() > 0 {
		return driver.Exit{}, d.waitErr
	}
	return d.fakeDriver.Wait(ctx, p)
}

// A launcher whose drain is over sends a stop its engine did not answer again, so a job that never
// got it does not hold the launcher until the job ends by itself.
func TestDrainSendsAnUnansweredStopAgain(t *testing.T) {
	for name, waitErr := range map[string]error{"the wait goes on": nil, "the wait fails": errors.New("the engine refuses to wait")} {
		t.Run(name, func(t *testing.T) {
			api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
			d := &lostStopDriver{fakeDriver: newFakeDriver("container"), waitErr: waitErr}
			cfg := testConfig(api)
			cfg.DrainGrace = 10 * time.Millisecond
			l := New(cfg, d)
			l.goos = "linux"
			api.offer(runnercontract.PendingJob{JobID: "run-lost-stop", JobType: "tofu_run"})

			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			result := make(chan error, 1)
			go func() { result <- l.Run(ctx) }()
			eventually(t, "the job placed", func() bool { return len(d.placements()) == 1 })
			stop()
			select {
			case err := <-result:
				if err != nil {
					t.Fatalf("Run: %v", err)
				}
			case <-time.After(5 * time.Second):
				d.end("run-lost-stop", exitStopped)
				t.Fatalf("the launcher still waits after %d stop(s)", d.stops.Load())
			}
			if n := d.stops.Load(); n != 2 {
				t.Errorf("sent %d stops, want the lost one and one more", n)
			}
			if _, ok := d.removal("run-lost-stop"); !ok {
				t.Error("the stopped placement was not removed")
			}
		})
	}
}

// Once a stop is unconfirmed the job may still be saving its state, so a later stop that fails, as it
// does while the engine restarts, never leads to the removal of a placement that still runs.
func TestAFailedStopAfterAnUnansweredOneRemovesNothing(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	d := &lostStopDriver{fakeDriver: newFakeDriver("container")}
	d.down.Store(3)
	l := New(testConfig(api), d)
	s := &supervised{jobID: "run-saving", placement: driver.Placement{ID: "c-run-saving", Labels: map[string]string{driver.LabelJob: "run-saving"}}}
	var early atomic.Bool
	d.onKill = func(job string) { // the first stop that gets through: the job runs until here
		_, removed := d.removal(job)
		early.Store(removed)
	}
	l.stopPlacement(t.Context(), s)
	if early.Load() {
		t.Error("the placement was removed while its job still ran")
	}
	if n := d.stops.Load(); n != 5 {
		t.Errorf("sent %d stops, want five: one unanswered, three failed and one carried out", n)
	}
	if _, ok := d.removal("run-saving"); !ok {
		t.Error("the stopped placement was not removed")
	}
}
