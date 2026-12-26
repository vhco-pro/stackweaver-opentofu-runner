// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A sync that gets a stored cloud credential is not placed by the in-process driver, whose jobs can
// read each other, and fails with the reason; a driver that isolates jobs places it (#1320, AC-06).
func TestInProcessRefusesAJobThatRequiresIsolation(t *testing.T) {
	const refusal = "A VCS inventory with a credential needs a launcher that isolates jobs (container or Kubernetes driver)"
	for _, tt := range []struct {
		driver  string
		refused bool
	}{{"inprocess", true}, {"container", false}, {"kubernetes", false}} {
		t.Run(tt.driver, func(t *testing.T) {
			api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
			api.isolated = map[string]bool{"wi-1": true}
			d := newFakeDriver(tt.driver)
			l := New(testConfig(api), d)
			l.goos = "linux"
			api.offer(runnercontract.PendingJob{JobID: "wi-1", JobType: runnercontract.JobTypeWorkItem})
			runLauncher(t, l)

			eventually(t, "the job was refused or placed", func() bool {
				_, _, failed, _ := api.snapshot()
				return failed["wi-1"] != "" || len(d.placements()) > 0
			})
			_, _, failed, _ := api.snapshot()
			if placed := len(d.placements()) > 0; placed == tt.refused {
				t.Errorf("the job was placed = %t, want %t (%q)", placed, !tt.refused, failed["wi-1"])
			}
			if tt.refused && failed["wi-1"] != refusal {
				t.Errorf("the job failed with %q, want %q", failed["wi-1"], refusal)
			}
		})
	}
}
