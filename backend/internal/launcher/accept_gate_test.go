// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// gatedDriver is a fake driver that holds new jobs back while its gate is closed.
type gatedDriver struct {
	*fakeDriver
	open atomic.Bool
}

func (g *gatedDriver) Accepting() bool { return g.open.Load() }

// While its driver holds new jobs back, as the in-process driver does until an ended job's
// leftovers are stopped, the launcher offers no capacity and claims nothing (#1426).
func TestLauncherOffersNoCapacityWhileItsDriverHoldsJobsBack(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	d := &gatedDriver{fakeDriver: newFakeDriver("container")}
	l := New(testConfig(api), d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: "run-1", JobType: "tofu_run"})

	ctx, stop := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer stop()
	_ = l.Run(ctx)
	if started, _, _, _ := api.snapshot(); len(started) != 0 || len(d.placements()) != 0 {
		t.Fatalf("claimed %v and placed %d while the driver held jobs back", started, len(d.placements()))
	}

	d.open.Store(true)
	l = New(testConfig(api), d)
	l.goos = "linux"
	runLauncher(t, l)
	deadline := time.Now().Add(5 * time.Second)
	for len(d.placements()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the launcher did not claim the job once its driver took jobs again")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
