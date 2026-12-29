// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// timedOutApply is a launcher that re-attached to an apply with a time limit of ten minutes. The
// placement ends when the test closes the driver's ended channel, never by a stop alone.
type timedOutApply struct {
	api *reconciliationAPI
	d   *slowStopDriver

	mu   sync.Mutex
	keys []string // the credential of each report that arrived
}

const applyLimit = 10 * time.Minute

func newTimedOutApply() *timedOutApply {
	f := &timedOutApply{api: newReconciliationAPI(), d: &slowStopDriver{fakeDriver: newFakeDriver("container"), ended: make(chan struct{})}}
	f.api.base.jobOffers = []runnercontract.PendingJob{}
	f.d.reattach = true
	f.d.listed = []driver.Placement{restartedDestroyPlacement()}
	return f
}

// roundTrip records the credential of each report the API takes in.
func (f *timedOutApply) roundTrip(request *http.Request) (*http.Response, error) {
	if strings.HasSuffix(request.URL.Path, "/complete") && !time.Now().Before(f.api.completeReadyAt) {
		f.mu.Lock()
		f.keys = append(f.keys, strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))
		f.mu.Unlock()
	}
	return f.api.roundTrip(request)
}

func (f *timedOutApply) reports() ([]runnercontract.JobCompleteRequest, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.api.base.mu.Lock()
	defer f.api.base.mu.Unlock()
	return slices.Clone(f.api.base.failed), slices.Clone(f.keys)
}

func (f *timedOutApply) stops() int {
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	return f.d.kills
}

// checkStopReport fails the test unless the launcher reported the timeout and then, with its own key and
// without the marks of a timeout, that the apply stopped.
func (f *timedOutApply) checkStopReport(t *testing.T) {
	t.Helper()
	reports, keys := f.reports()
	if len(reports) != 2 || !reports[0].TimedOut || reports[1].TimedOut || reports[1].TimeoutPhase != "" {
		t.Fatalf("reports = %+v, want the timeout and then the stop", reports)
	}
	if stop := reports[1]; stop.Attempt != 3 || stop.Phase != "apply" || stop.Status != "failed" || !stop.Stopped || !stop.ReportedByLauncher || keys[1] != "runner-token" {
		t.Errorf("the stop was reported as %+v with %q, want attempt 3 of the apply with the launcher's key", stop, keys[1])
	}
}

// The API keeps the workspace of an apply that ran out of time until the launcher reports that nothing of
// the apply runs any more, so the launcher says so once the placement ended, and not before (#1477).
func TestWatch_ReportsTheStopOfATimedOutApply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newTimedOutApply()
		launcher, cancel, done := startReconciliationLauncher(t, f.api, &confirmedStopDriver{f.d}, func(l *Launcher) {
			l.client.http.Transport = claimRecoveryRoundTrip(f.roundTrip)
		})
		defer finishRecoveryLauncher(t, f.d.fakeDriver, cancel, done)
		time.Sleep(applyLimit + time.Minute)
		synctest.Wait()
		if reports, _ := f.reports(); len(reports) != 1 || !reports[0].TimedOut || reports[0].Stopped || f.stops() == 0 {
			t.Fatalf("reports while the apply still stops = %+v after %d stops, want the timeout alone", reports, f.stops())
		}
		close(f.d.ended)
		time.Sleep(10 * time.Second)
		synctest.Wait()
		f.checkStopReport(t)
		if _, removed := f.d.removal("run-recovery"); !removed || launcher.running() != 0 {
			t.Errorf("after the end: removed %t, %d jobs counted; want it gone", removed, launcher.running())
		}
	})
}

// Nobody confirmed the end of a placement whose node is lost, so the launcher does not report it.
func TestWatch_ReportsNoStopOfATimedOutApplyItCannotConfirm(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newTimedOutApply()
		d := &lostNodeAfterStopDriver{slowStopDriver: f.d}
		launcher, cancel, done := startReconciliationLauncher(t, f.api, d, func(l *Launcher) {
			l.client.http.Transport = claimRecoveryRoundTrip(f.roundTrip)
		})
		defer finishRecoveryLauncher(t, f.d.fakeDriver, cancel, done)
		time.Sleep(applyLimit + time.Minute)
		close(f.d.ended)
		time.Sleep(time.Minute)
		synctest.Wait()
		if reports, _ := f.reports(); len(reports) != 1 || !reports[0].TimedOut || launcher.running() != 0 {
			t.Errorf("reports = %+v with %d jobs counted, want the timeout alone and the slot free", reports, launcher.running())
		}
	})
}

// confirmedStopDriver ends the placement as a cluster does: the stop is only accepted, and the end is
// confirmed later.
type confirmedStopDriver struct{ *slowStopDriver }

func (d *confirmedStopDriver) Wait(ctx context.Context, p driver.Placement) (driver.Exit, error) {
	select {
	case <-d.ended:
		return driver.Exit{Code: exitStopped, Confirmed: true}, nil
	case <-ctx.Done():
		return driver.Exit{}, ctx.Err()
	}
}

// lostNodeAfterStopDriver ends the placement without its node's confirmation.
type lostNodeAfterStopDriver struct{ *slowStopDriver }

func (d *lostNodeAfterStopDriver) Wait(ctx context.Context, p driver.Placement) (driver.Exit, error) {
	select {
	case <-d.ended:
		return driver.Exit{Code: exitStopped, Reason: driver.LostNodeReason}, nil
	case <-ctx.Done():
		return driver.Exit{}, ctx.Err()
	}
}

// An API that does not answer cannot put off the stop: OpenTofu would go on changing infrastructure for
// as long. The reports still arrive in order.
func TestWatch_StopsAtTheDeadlineWhileTheAPIIsAway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newTimedOutApply()
		f.api.completeReadyAt = time.Now().Add(applyLimit + 5*time.Minute)
		_, cancel, done := startReconciliationLauncher(t, f.api, &confirmedStopDriver{f.d}, func(l *Launcher) {
			l.client.http.Transport = claimRecoveryRoundTrip(f.roundTrip)
		})
		defer finishRecoveryLauncher(t, f.d.fakeDriver, cancel, done)
		time.Sleep(applyLimit + 15*time.Second)
		synctest.Wait()
		if reports, _ := f.reports(); f.stops() == 0 || len(reports) != 0 {
			t.Fatalf("fifteen seconds past the deadline: %d stops and reports %+v, want a stop before any report arrived", f.stops(), reports)
		}
		close(f.d.ended)
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		f.checkStopReport(t)
	})
}

// A launcher that drains after the timeout stops the apply and reports it.
func TestWatch_AHardDrainReportsTheStopOfATimedOutApply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newTimedOutApply()
		_, cancel, done := startReconciliationLauncher(t, f.api, &confirmedStopDriver{f.d}, func(l *Launcher) {
			l.client.http.Transport = claimRecoveryRoundTrip(f.roundTrip)
		})
		time.Sleep(applyLimit + time.Minute)
		time.AfterFunc(20*time.Second, func() { close(f.d.ended) })
		finishTimedOutDrain(t, cancel, done)
		f.checkStopReport(t)
	})
}

// An engine that confirmed the stop and then refuses every wait has proved the end, which is reported once.
func TestWatch_ReportsAProvenStopOfATimedOutApplyWhoseWaitIsRefused(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	const job = "run-refused"
	d := &provingDriver{lostWaitDriver{fakeDriver: newFakeDriver("container"), lost: make(chan struct{})}}
	close(d.lost)
	l := New(testConfig(api), d)
	l.waitBackoff = 10 * time.Millisecond
	api.mu.Lock()
	api.statuses[job] = "applying"
	api.claims = map[string]runnercontract.PendingJob{job: {JobID: job, JobType: "tofu_run", Attempt: 1, Phase: "apply"}}
	api.mu.Unlock()
	l.client.runnerID, l.client.runnerToken = "runner-1", "swr-1"
	s := &supervised{
		jobID: job, token: "swj-" + job, expected: runnercontract.JobTokenRequest{Attempt: 1, Phase: "apply"},
		placement: driver.Placement{ID: "c-" + job, Labels: map[string]string{driver.LabelJob: job, driver.LabelKind: "tofu"}},
	}
	l.watch(t.Context(), s, 50*time.Millisecond)
	l.reportStop(t.Context(), s)
	reports := api.reports(job)
	if len(reports) != 2 || !reports[0].TimedOut || reports[0].Stopped || reports[1].TimedOut || !reports[1].Stopped {
		t.Errorf("reports = %+v, want the timeout and then the stop", reports)
	}
}

func finishTimedOutDrain(t *testing.T, cancel func(), done <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Minute):
		t.Fatal("the launcher did not finish draining")
	}
}

// The launcher dies between the report of the timeout and the end of the apply, and starts again. The run
// is over for the API, which gives out no token for it, but its placement still runs: the launcher stops
// it and reports the stop only once it ended, so no second apply starts beside it (#1477).
func TestReconcileRecovery_ReportsTheStopOfATimedOutApply(t *testing.T) {
	for _, tt := range []struct {
		name     string
		lostNode bool
	}{{name: "the placement ends"}, {name: "its node is lost", lostNode: true}} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newTimedOutApply()
				f.api.claims = []runnercontract.ActiveClaim{}
				var placementDriver driver.Driver = &confirmedStopDriver{f.d}
				if tt.lostNode {
					placementDriver = &lostNodeAfterStopDriver{slowStopDriver: f.d}
				}
				launcher, cancel, done := startReconciliationLauncher(t, f.api, placementDriver, func(l *Launcher) {
					l.client.http.Transport = claimRecoveryRoundTrip(func(request *http.Request) (*http.Response, error) {
						switch {
						case strings.HasSuffix(request.URL.Path, "/status"):
							return recoveryResponse(request, http.StatusOK, map[string]string{"status": "errored"})
						case strings.HasSuffix(request.URL.Path, "/token"):
							return recoveryResponse(request, http.StatusConflict, map[string]any{"errors": []map[string]string{{"code": runnercontract.ErrorCodeJobTerminal}}})
						}
						return f.roundTrip(request)
					})
				})
				defer finishRecoveryLauncher(t, f.d.fakeDriver, cancel, done)
				time.Sleep(time.Minute)
				synctest.Wait()
				if reports, _ := f.reports(); len(reports) != 0 || f.stops() == 0 || launcher.running() != 1 {
					t.Fatalf("while the apply still runs: %+v reported, %d stops, %d jobs counted; want no report, a stop and its slot held", reports, f.stops(), launcher.running())
				}
				close(f.d.ended)
				time.Sleep(20 * time.Second)
				synctest.Wait()
				reports, keys := f.reports()
				if launcher.running() != 0 {
					t.Errorf("%d jobs counted after the end, want none", launcher.running())
				}
				if tt.lostNode {
					if len(reports) != 0 {
						t.Errorf("reported %+v for an end nobody confirmed", reports)
					}
					return
				}
				if len(reports) != 1 || reports[0].Attempt != 3 || reports[0].Phase != "apply" || reports[0].TimedOut || !reports[0].Stopped || !reports[0].ReportedByLauncher || keys[0] != "runner-token" {
					t.Errorf("reported %+v with %q, want the stop of attempt 3 with the launcher's key", reports, keys)
				}
			})
		})
	}
}
