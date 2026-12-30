// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"slices"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A preparation runs a command of the repository, so a launcher whose jobs can reach the launcher
// or the node's identity refuses it (D4). A sync with a stored credential still runs with
// host-identity (AC-08).
func TestLauncherRefusesAPreparationItCannotConfine(t *testing.T) {
	for name, tc := range map[string]struct {
		driver, network string
		isolatedOnly    bool
		refused         bool
	}{
		"in-process":                {driver: "inprocess", refused: true},
		"container, host identity":  {driver: "container", network: NetworkHostIdentity, refused: true},
		"kubernetes, host identity": {driver: "kubernetes", network: NetworkHostIdentity, refused: true},
		"container":                 {driver: "container"},
		"kubernetes":                {driver: "kubernetes"},
		"a sync with a credential, host identity": {driver: "kubernetes", network: NetworkHostIdentity, isolatedOnly: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", "GALAXY_TOKEN")
			t.Setenv("GALAXY_TOKEN", "secret")
			api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
			if tc.isolatedOnly {
				api.isolated = map[string]bool{"wi-1": true}
			} else {
				api.preparations = map[string]bool{"wi-1": true}
			}
			cfg := testConfig(api)
			cfg.NetworkMode = tc.network
			d := newFakeDriver(tc.driver)
			l := New(cfg, d)
			l.goos = "linux"
			api.offer(runnercontract.PendingJob{JobID: "wi-1", JobType: runnercontract.JobTypeWorkItem, Engine: runnercontract.EngineTofu})
			runLauncher(t, l)

			eventually(t, "the job was refused or placed", func() bool {
				_, _, failed, _ := api.snapshot()
				return failed["wi-1"] != "" || len(d.placements()) > 0
			})
			_, _, failed, _ := api.snapshot()
			placed := d.placements()
			if (len(placed) > 0) == tc.refused {
				t.Fatalf("the job was placed = %t, want %t (%q)", len(placed) > 0, !tc.refused, failed["wi-1"])
			}
			if tc.refused {
				if failed["wi-1"] != runnercontract.PreparationRefusal {
					t.Errorf("the job failed with %q", failed["wi-1"])
				}
				return
			}
			if placed[0].Kind != "tofu" {
				t.Errorf("placed as %q, want the engine the offer names", placed[0].Kind)
			}
			// The operator's passed-through variables stay out of a preparation's definition.
			if got := slices.Contains(placed[0].Env, "GALAXY_TOKEN=secret"); got != tc.isolatedOnly {
				t.Errorf("the job's environment holds the passed-through variable: %t, want %t", got, tc.isolatedOnly)
			}
		})
	}
}
