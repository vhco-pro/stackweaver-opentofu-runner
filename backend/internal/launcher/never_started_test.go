// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"errors"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The report of an apply that failed says that it never started only when that is certain: its driver was
// never asked, refused it before it made anything, or proved that the placement never ran. Whatever may
// have run, if only for a moment, is not reported so, because the API then lets the workspace be deleted.
func TestFailedApplySaysWhetherItNeverStarted(t *testing.T) {
	for _, tt := range []struct {
		name     string
		driver   string
		isolated bool
		noCred   bool
		placeErr error
		exit     *driver.Exit
		want     bool
	}{
		{name: "refused for isolation", driver: "inprocess", isolated: true, want: true},
		{name: "no pull credential", noCred: true, want: true},
		{name: "a run image that cannot be pulled", placeErr: &driver.JobError{Public: "no such image", Err: errors.New("manifest unknown")}, want: true},
		{name: "an exceeded quota", placeErr: &driver.UnavailableError{Err: errors.New("exceeded quota")}, want: true},
		{name: "a start without an answer", placeErr: &driver.UnavailableError{Err: errors.New("EOF"), MayRun: true}},
		{name: "a start that failed", placeErr: errors.New("starting the job container: exec format error")},
		{name: "a pod that never got a node", exit: &driver.Exit{Code: exitUnreportedForTest, NeverRan: true}, want: true},
		{name: "an executor that ended without a report", exit: &driver.Exit{Code: exitUnreportedForTest, Confirmed: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const job = "run-1"
			api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
			api.isolated = map[string]bool{job: tt.isolated}
			if tt.noCred {
				api.images = map[string]*runnercontract.JobImage{job: {ID: "img-1", Ref: "registry.example/custom:1", PullCredential: true}}
			}
			d := newFakeDriver("container")
			if tt.driver != "" {
				d.name = tt.driver
			}
			d.placeErr = tt.placeErr
			l := New(testConfig(api), d)
			l.goos = "linux"
			api.offer(runnercontract.PendingJob{JobID: job, JobType: "tofu_run", RunType: "apply"})
			runLauncher(t, l)
			if tt.exit != nil {
				eventually(t, "the apply was placed", func() bool { return len(d.placements()) == 1 })
				d.exitCh(driver.Placement{Labels: map[string]string{driver.LabelJob: job}}) <- *tt.exit
			}
			eventually(t, "the failure was reported", func() bool { return len(api.reports(job)) > 0 })
			got := api.reports(job)[0]
			if got.NeverStarted != tt.want || !got.ReportedByLauncher || got.Phase != "apply" {
				t.Errorf("reported %+v, want never started %t", got, tt.want)
			}
			if tt.want && !got.Stopped {
				t.Error("an apply that never started is not reported as stopped")
			}
		})
	}
}

// exitUnreportedForTest is the exit code of an executor that did not report (executor.ExitCode).
const exitUnreportedForTest = 2
