// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A launcher that restarts over a canceled run that is still stopping leaves its executor the time to
// deliver the state, and then reports the end itself: the executor may have been killed before it did.
func TestReconcileRecovery_CanceledRunDeliversItsStateBeforeItsPlacementGoes(t *testing.T) {
	for _, tt := range []struct {
		name string
		// answered is the API's refusal of the launcher's report, when the executor's own arrived first.
		answered bool
	}{
		{name: "the executor sent no completion"},
		{name: "the executor completed first", answered: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := newReconciliationAPI()
				api.claims = []runnercontract.ActiveClaim{}
				api.base.jobOffers = []runnercontract.PendingJob{}
				api.statusReadyAt = time.Now().Add(time.Hour)
				api.statusValue = "canceled"
				d := &slowStopDriver{fakeDriver: newFakeDriver("container"), ended: make(chan struct{})}
				d.reattach = true
				d.listed = []driver.Placement{restartedDestroyPlacement()}
				var keys []string
				reportedBeforeEnd, uploaded := false, false
				launcher, cancel, done := startReconciliationLauncher(t, api, d, func(l *Launcher) {
					l.client.http.Transport = claimRecoveryRoundTrip(func(request *http.Request) (*http.Response, error) {
						if strings.HasSuffix(request.URL.Path, "/complete") {
							keys = append(keys, request.Header.Get("Authorization"))
							reportedBeforeEnd = reportedBeforeEnd || !uploaded
							if tt.answered {
								return recoveryResponse(request, http.StatusConflict, map[string]any{"errors": []map[string]string{{"code": runnercontract.ErrorCodeJobTerminal}}})
							}
						}
						return api.roundTrip(request)
					})
				})
				defer finishRecoveryLauncher(t, d.fakeDriver, cancel, done)
				time.Sleep(10 * time.Second)
				synctest.Wait()
				if _, removed := d.removal("run-recovery"); removed || len(keys) != 0 || launcher.running() != 1 {
					t.Fatalf("while the executor uploads: removed %t, %d reports, %d jobs counted; want it left alone", removed, len(keys), launcher.running())
				}
				// The upload finishes and the executor exits.
				uploaded = true
				close(d.ended)
				time.Sleep(20 * time.Second)
				synctest.Wait()
				if _, removed := d.removal("run-recovery"); !removed || launcher.running() != 0 {
					t.Errorf("after the end: removed %t, %d jobs counted; want it gone", removed, launcher.running())
				}
				if len(keys) != 1 || keys[0] != "Bearer runner-token" || reportedBeforeEnd {
					t.Fatalf("reports with keys %q, before the end %t; want one with the launcher's key after it", keys, reportedBeforeEnd)
				}
				api.base.mu.Lock()
				defer api.base.mu.Unlock()
				if tt.answered {
					return
				}
				if r := api.base.failed; len(r) != 1 || r[0].Attempt != 3 || r[0].Phase != "apply" || r[0].Status != "failed" || !r[0].ReportedByLauncher {
					t.Errorf("reports = %+v, want the failed apply of attempt 3, reported by the launcher", r)
				}
			})
		})
	}
}
