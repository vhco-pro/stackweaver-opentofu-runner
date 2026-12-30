// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"slices"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The driver gets the toolchain a preparation names, and learns from the API which toolchains are
// in use, so that it keeps those and removes the others (D3).
func TestLauncherPassesAndKeepsToolchains(t *testing.T) {
	const reference = "registry.example.test/node@sha256:0123456789abcdef0123456789abcdef"
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	api.preparations = map[string]bool{"wi-1": true}
	api.toolchains = map[string]*runnercontract.JobImage{"wi-1": {Ref: reference}}
	api.toolchainDigests = []string{"sha256:in-use"}
	d := newFakeDriver("container")
	l := New(testConfig(api), d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: "wi-1", JobType: runnercontract.JobTypeWorkItem, Engine: runnercontract.EngineTofu})
	runLauncher(t, l)

	eventually(t, "the preparation was placed and the toolchains pruned", func() bool {
		return len(d.placements()) > 0 && len(d.pruned()) > 0
	})
	if got := d.placements()[0].Toolchain; got != reference {
		t.Errorf("placed with the toolchain %q, want %q", got, reference)
	}
	if got := d.pruned()[0]; !slices.Equal(got, []string{"sha256:in-use"}) {
		t.Errorf("kept %v, want the API's list", got)
	}
}
