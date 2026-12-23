// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"sync"
	"time"
)

// maxPlacementPause bounds how long a launcher that cannot place waits before it tries a job again.
const maxPlacementPause = 5 * time.Minute

// placementGate holds a launcher's capacity back while its engine or cluster takes no jobs, so it
// does not claim and fail everything its pool has queued. After a pause that doubles with every
// failure it lets one job through at a time, until one is placed.
type placementGate struct {
	mu       sync.Mutex
	failures int
	until    time.Time
	// acquiring counts the claims that have not reached the driver's answer yet.
	acquiring int
}

// allow is how much of free the launcher may ask for now.
func (g *placementGate) allow(free int) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failures == 0 {
		return free
	}
	if g.acquiring > 0 || time.Now().Before(g.until) {
		return 0
	}
	return min(free, 1)
}

func (g *placementGate) enter() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.acquiring++
}

func (g *placementGate) leave() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.acquiring--
}

// record takes in a placement's outcome and returns the pause it starts, if any. A failure during
// a pause is of a job claimed before it, and a failure the job itself caused says nothing.
func (g *placementGate) record(placed, unavailable bool, base time.Duration) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if placed {
		g.failures = 0
		return 0
	}
	if !unavailable || time.Now().Before(g.until) {
		return 0
	}
	pause := maxPlacementPause
	if g.failures < 10 {
		pause = min(pause, base<<g.failures)
	}
	g.failures++
	g.until = time.Now().Add(pause)
	return pause
}
