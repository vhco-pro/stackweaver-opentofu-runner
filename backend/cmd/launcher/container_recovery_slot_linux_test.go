// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
)

// A reservation whose container was never created gives the slot back: to the next run once it is old
// enough, and never while a container carries it or the engine cannot say.
func TestAnAbandonedRecoveryReservationFreesItsSlot(t *testing.T) {
	const image = "sha256:1"
	request := func(run string) driver.ContainerRecoveryRequest {
		return driver.ContainerRecoveryRequest{JobID: run, Attempt: 1, Image: image, User: "1001"}
	}
	for name, c := range map[string]struct {
		age      time.Duration
		attached string
		placed   bool
		lookup   error
		free     bool
	}{
		"no container":                    {age: time.Hour, free: true},
		"no container yet":                {age: time.Second},
		"a container that was attached":   {age: time.Hour, attached: "c1"},
		"a container that never attached": {age: time.Hour, placed: true},
		"an engine without an answer":     {age: time.Hour, lookup: errors.New("no answer")},
	} {
		t.Run(name, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			h := &containerRecoveryHost{
				cfg:    containerRecoveryHostConfig{Slot: driver.ContainerRecoverySlot{Image: image, Driver: driver.NameContainer}},
				root:   root,
				placed: func(context.Context, string) (bool, error) { return c.placed, c.lookup },
			}
			first, err := h.Reserve(t.Context(), request("run-a"))
			if err != nil {
				t.Fatal(err)
			}
			a, err := h.readAllocation()
			if err != nil {
				t.Fatal(err)
			}
			a.ReservedAt, a.ContainerID = time.Now().Add(-c.age), c.attached
			if err := h.saveAllocation(a); err != nil {
				t.Fatal(err)
			}
			if again, err := h.Reserve(t.Context(), request("run-a")); err != nil || again.ID != first.ID {
				t.Errorf("the same run got %q (%v), want its own reservation %q", again.ID, err, first.ID)
			}
			if a, err := h.readAllocation(); err != nil || c.attached == "" && time.Since(a.ReservedAt) > time.Minute {
				t.Errorf("asking again left the reservation from %s (%v)", a.ReservedAt, err)
			}
			if err := h.saveAllocation(a); err != nil {
				t.Fatal(err)
			}
			next, err := h.Reserve(t.Context(), request("run-b"))
			if (err == nil) != c.free {
				t.Fatalf("the next run: %v, want the slot free = %t", err, c.free)
			}
			if c.free && next.ID == first.ID {
				t.Error("the next run got the abandoned reservation's identity")
			}
		})
	}
}
