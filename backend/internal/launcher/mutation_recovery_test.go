// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

type fixtureMutationRuntime struct {
	placement runnercontract.MutationPlacement
}

func (r fixtureMutationRuntime) Placement(context.Context, string, int, driver.Placement) (runnercontract.MutationPlacement, error) {
	return r.placement, nil
}

func (r fixtureMutationRuntime) Isolation(context.Context, driver.Placement, string) (runnercontract.MutationIsolationRequest, error) {
	return runnercontract.MutationIsolationRequest{AuthorityID: "original-runtime", Evidence: []byte("signed observation fixture")}, nil
}

func TestReconcileGuardedApplyDoesNotReplaceReporterOrDiscardPlacement(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		name := "stopped original scope"
		if conflict {
			name = "replaced scope"
		}
		t.Run(name, func(t *testing.T) {
			original := runnercontract.MutationPlacement{
				Attempt: 3, Driver: "container", PlacementID: "surviving-destroy",
				RuntimeIdentity: `{"boot_id":"original-boot","scope_id":"original-scope","container_id":"surviving-destroy"}`,
			}
			placement := restartedDestroyPlacement()
			placement.Ended = true
			drv := newFakeDriver(driver.NameContainer)
			l := New(Config{ServerURL: "https://stackweaver.invalid"}, drv)
			l.noteAPICapabilities(runnercontract.APICapabilities)
			l.SetMutationRecoveryRuntime(fixtureMutationRuntime{placement: original})
			l.client.runnerToken = "original-launcher-fixture"
			var actions []string
			l.client.http.Transport = claimRecoveryRoundTrip(func(req *http.Request) (*http.Response, error) {
				action := strings.TrimPrefix(req.URL.Path, "/api/v2/runner/jobs/run-recovery/")
				actions = append(actions, action)
				if got := req.Header.Get("Authorization"); got != "Bearer original-launcher-fixture" {
					t.Errorf("recovery used a different identity: %q", got)
				}
				switch action {
				case "reattach":
					var got runnercontract.MutationPlacement
					if err := json.NewDecoder(req.Body).Decode(&got); err != nil || got != original {
						t.Errorf("reattach did not present the original scope: %+v, %v", got, err)
					}
					if conflict {
						return recoveryResponse(req, http.StatusConflict, map[string]any{"errors": []map[string]string{{"code": runnercontract.ErrorCodeMutationRecovery}}})
					}
					return recoveryResponse(req, http.StatusOK, runnercontract.MutationRecoveryResponse{Meta: runnercontract.MutationRecoveryStatus{
						HoldID: "original-hold", ExecutionDeadline: time.Now().Add(time.Minute), ReportDeadline: time.Now().Add(time.Hour),
						Disposition: runnercontract.MutationAwaitingReport,
					}})
				case "settle-failure":
					var evidence runnercontract.MutationIsolationRequest
					if err := json.NewDecoder(req.Body).Decode(&evidence); err != nil || evidence.AuthorityID != "original-runtime" {
						t.Errorf("failure did not carry supervisor evidence: %+v, %v", evidence, err)
					}
					return recoveryResponse(req, http.StatusOK, runnercontract.MutationRecoveryStatus{Disposition: runnercontract.MutationPlacementIsolated})
				default:
					t.Errorf("guarded recovery attempted %s", action)
					return recoveryResponse(req, http.StatusForbidden, nil)
				}
			})
			l.recoverPlacement(t.Context(), &supervised{jobID: "run-recovery", placement: placement})
			want := []string{"reattach"}
			if !conflict {
				want = append(want, "settle-failure")
			}
			if !slices.Equal(actions, want) || len(drv.removed) != 0 || len(drv.killed) != 0 {
				t.Fatalf("recovery calls=%v, removals=%v, stops=%v", actions, drv.removed, drv.killed)
			}
		})
	}
}
