// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"errors"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// Under strict hosted isolation a job's organization reads the reason its own settings caused, and a
// reference to the launcher's log for everything the shared engine or cluster says.
func TestFailureReason(t *testing.T) {
	cluster := errors.New(`pods "sw-job-1" is forbidden: exceeded quota: tenants, namespace: prod-jobs`)
	image := &driver.JobError{Public: "the run image acme/none could not be pulled", Err: errors.New("pulling acme/none on /run/engine.sock: dial tcp 10.0.0.5:443")}
	l := New(Config{Strict: true}, newFakeDriver("kubernetes"))
	lines := logLines(l)
	got := l.failureReason("run-1", "the job could not be placed", cluster)
	if strings.Contains(got, "prod-jobs") || !strings.Contains(got, "reference ") {
		t.Errorf("reason = %q, want a reference only", got)
	}
	_, ref, _ := strings.Cut(got, "reference ")
	if logged := strings.Join(lines(), "\n"); !strings.Contains(logged, ref) || !strings.Contains(logged, "prod-jobs") {
		t.Errorf("the log %q lacks the reference or the reason", logged)
	}
	if got := l.failureReason("run-1", "the job could not be placed", image); !strings.Contains(got, "acme/none could not be pulled") || strings.Contains(got, "10.0.0.5") || strings.Contains(got, "engine.sock") {
		t.Errorf("reason = %q, want the job's own", got)
	}
	l.cfg.Strict = false
	if got := l.failureReason("run-1", "the job could not be placed", cluster); !strings.Contains(got, "prod-jobs") {
		t.Errorf("reason = %q, want the whole of it on an installation that is not strict", got)
	}
	// What the job's own settings caused is said in the driver's words for the job there too, ahead
	// of the engine's.
	if got := l.failureReason("run-1", "the job could not be placed", image); !strings.Contains(got, "acme/none could not be pulled") || !strings.Contains(got, "10.0.0.5") {
		t.Errorf("reason = %q, want the job's own reason and the engine's on an installation that is not strict", got)
	}
	same := &driver.JobError{Public: "the job image runs as root", Err: errors.New("the job image runs as root")}
	if got := l.failureReason("run-1", "the job could not be placed", same); strings.Count(got, "runs as root") != 1 {
		t.Errorf("reason = %q, want the reason once", got)
	}
}

// The same holds for how a placement ended: the kubelet's word is passed on, its message is not.
func TestExitReasonUnderStrictIsolation(t *testing.T) {
	for reason, want := range map[string]string{"OOMKilled": "(OOMKilled)", "ErrImagePull: pull from 10.0.0.5 failed": "(ErrImagePull)", "0/3 nodes are available: node-a tainted": "without reporting"} {
		api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
		cfg := testConfig(api)
		cfg.Strict = true
		l := New(cfg, newFakeDriver("kubernetes"))
		s := &supervised{jobID: "run-1", token: "swj-run-1"} //nolint:gosec // G101: the fake API's token
		l.ended(t.Context(), s, driver.Exit{Code: 137, Reason: reason}, nil)
		_, _, failed, _ := api.snapshot()
		if got := failed["run-1"]; !strings.HasSuffix(got, want) {
			t.Errorf("%q: reported %q, want it to end in %q", reason, got, want)
		}
	}
}
