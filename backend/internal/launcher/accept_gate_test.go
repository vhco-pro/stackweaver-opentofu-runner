// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"sync/atomic"
	"testing"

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

	runLauncher(t, l)
	eventually(t, "startup recovery", l.startupReady.Load)
	api.mu.Lock()
	before := api.heartbeats
	api.mu.Unlock()
	// The first new heartbeat can still carry capacity calculated before startup was ready.
	eventually(t, "two heartbeats after startup recovery", func() bool {
		api.mu.Lock()
		defer api.mu.Unlock()
		return api.heartbeats >= before+2
	})
	api.mu.Lock()
	free := api.free
	api.mu.Unlock()
	if free != 0 {
		t.Fatalf("offered %d slots while the driver held jobs back", free)
	}
	if started, _, _, _ := api.snapshot(); len(started) != 0 || len(d.placements()) != 0 {
		t.Fatalf("claimed %v and placed %d while the driver held jobs back", started, len(d.placements()))
	}

	d.open.Store(true)
	eventually(t, "the job placed once the driver accepts it", func() bool {
		return len(d.placements()) == 1
	})
}
