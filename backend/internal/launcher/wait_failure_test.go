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

// refusedWaitDriver refuses its first waits, as an engine that answers a wait with an error does. That
// says nothing about the job, which runs on.
type refusedWaitDriver struct {
	*fakeDriver
	refusals atomic.Int32
	waits    atomic.Int32
}

func (d *refusedWaitDriver) Wait(ctx context.Context, p driver.Placement) (driver.Exit, error) {
	d.waits.Add(1)
	if d.refusals.Add(-1) >= 0 {
		return driver.Exit{}, errors.New("the engine refuses to wait")
	}
	return d.fakeDriver.Wait(ctx, p)
}

// A wait that fails is no proof that the job stopped. The launcher asks again and says nothing until it
// knows: a report would end the claim of an apply that still runs and may still store its state.
func TestAFailedWaitIsNotTheEndOfTheJob(t *testing.T) {
	for name, status := range map[string]string{"a running apply": "applying", "a canceled apply that is stopping": "canceled"} {
		t.Run(name, func(t *testing.T) {
			api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
			d := &refusedWaitDriver{fakeDriver: newFakeDriver("container")}
			d.refusals.Store(2)
			l := New(testConfig(api), d)
			l.waitBackoff = 20 * time.Millisecond
			s := &supervised{jobID: "run-waits", token: "job-token", placement: driver.Placement{
				ID: "c-run-waits", Canceled: status == "canceled",
				Labels: map[string]string{driver.LabelJob: "run-waits", driver.LabelKind: "tofu"},
			}}
			done := make(chan struct{})
			go func() { l.watch(t.Context(), s, 0); close(done) }()

			eventually(t, "the wait asked again", func() bool { return d.waits.Load() == 3 })
			api.mu.Lock()
			reports := len(api.failed)
			api.mu.Unlock()
			if _, removed := d.removal("run-waits"); removed || reports != 0 {
				t.Errorf("after two refused waits: removed %t with %d reports, want the job left alone", removed, reports)
			}
			d.end("run-waits", exitStopped)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the launcher still watches a job that ended")
			}
			if _, removed := d.removal("run-waits"); !removed {
				t.Error("the ended placement was not removed")
			}
		})
	}
}
