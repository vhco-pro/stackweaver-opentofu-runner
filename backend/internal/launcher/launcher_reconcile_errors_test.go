// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func restartedDestroyClaim() runnercontract.ActiveClaim {
	return runnercontract.ActiveClaim{JobID: "run-recovery", JobType: "tofu_run", Attempt: 3, Phase: "apply", RunType: "apply-destroy", TimeoutSeconds: 600}
}

func restartedDestroyPlacement() driver.Placement {
	return driver.Placement{ID: "surviving-destroy", Labels: map[string]string{
		driver.LabelManaged: "true", driver.LabelRunner: "runner-1", driver.LabelJob: "run-recovery",
		driver.LabelKind: "tofu", driver.LabelAttempt: "3", driver.LabelRunType: "apply-destroy",
	}}
}

// reconciliationAPI supplies complete inventories separately from offers. The underlying
// fixture validates every token request against the original claim.
type reconciliationAPI struct {
	mu                  sync.Mutex
	holdHeartbeatsAfter time.Time
	heartbeatHeld       bool
	base                *recoveryAPI
	claims              []runnercontract.ActiveClaim
	claimsReadyAt       time.Time
	statusReadyAt       time.Time
	statusHTTP          int
	statusCode          string
	statusValue         string
	statusNetworkError  bool
	completeReadyAt     time.Time
	tokenClaim          *runnercontract.ActiveClaim
}

func (api *reconciliationAPI) roundTrip(request *http.Request) (*http.Response, error) {
	if strings.HasSuffix(request.URL.Path, "/heartbeat") && !api.holdHeartbeatsAfter.IsZero() && !time.Now().Before(api.holdHeartbeatsAfter) {
		api.mu.Lock()
		hold := !api.heartbeatHeld
		api.heartbeatHeld = true
		api.mu.Unlock()
		if hold {
			<-request.Context().Done()
			return nil, request.Context().Err()
		}
	}
	if strings.HasSuffix(request.URL.Path, "run-recovery/status") && time.Now().Before(api.statusReadyAt) {
		if api.statusNetworkError {
			return nil, errors.New("injected connection failure")
		}
		if api.statusValue != "" {
			return recoveryResponse(request, http.StatusOK, map[string]string{"status": api.statusValue})
		}
		if api.statusHTTP != 0 {
			return recoveryResponse(request, api.statusHTTP, map[string]any{"errors": []map[string]string{{"code": api.statusCode}}})
		}
		return recoveryResponse(request, http.StatusInternalServerError, nil)
	}
	if strings.HasSuffix(request.URL.Path, "/complete") && time.Now().Before(api.completeReadyAt) {
		return recoveryResponse(request, http.StatusServiceUnavailable, nil)
	}
	if strings.HasSuffix(request.URL.Path, "/token") && api.tokenClaim != nil {
		var expected runnercontract.JobTokenRequest
		if err := json.NewDecoder(request.Body).Decode(&expected); err != nil {
			return nil, err
		}
		claim := *api.tokenClaim
		api.base.mu.Lock()
		api.base.tokenCalls++
		api.base.boundRequests = api.base.boundRequests && expected.Attempt == claim.Attempt && expected.Phase == claim.Phase && expected.RunType == claim.RunType
		api.base.mu.Unlock()
		return recoveryResponse(request, http.StatusOK, runnercontract.JobToken{
			JobID: claim.JobID, Attempt: claim.Attempt, Phase: claim.Phase, RunType: claim.RunType,
			Token: "original-token", ContractVersion: runnercontract.Version, TimeoutSeconds: claim.TimeoutSeconds,
		})
	}
	response, err := api.base.roundTrip(request)
	if err != nil || response.StatusCode != http.StatusOK && response.StatusCode != http.StatusCreated {
		return response, err
	}
	claims := api.claims
	if time.Now().Before(api.claimsReadyAt) {
		claims = nil
	}
	if strings.HasSuffix(request.URL.Path, "/register") {
		var registration runnercontract.RegisterResponse
		if err := json.NewDecoder(response.Body).Decode(&registration); err != nil {
			return nil, err
		}
		_ = response.Body.Close()
		registration.ActiveClaims = claims
		return recoveryResponse(request, response.StatusCode, registration)
	}
	if strings.HasSuffix(request.URL.Path, "/heartbeat") {
		var heartbeat runnercontract.HeartbeatResponse
		if err := json.NewDecoder(response.Body).Decode(&heartbeat); err != nil {
			return nil, err
		}
		_ = response.Body.Close()
		heartbeat.ActiveClaims = claims
		return recoveryResponse(request, response.StatusCode, heartbeat)
	}
	return response, nil
}

func startReconciliationLauncher(t *testing.T, api *reconciliationAPI, placementDriver driver.Driver, prepare ...func(*Launcher)) (*Launcher, context.CancelFunc, <-chan error) {
	t.Helper()
	launcher := New(Config{
		ServerURL: "http://control.example.test", RegistrationToken: "registration-token", PoolID: "pool-1",
		Engines: []string{"tofu", "ansible"}, Capacity: 2,
		JobImages:     map[string]string{"tofu": "platform:1", "ansible": "platform:1"},
		HeartbeatWait: time.Second, IdleBeat: time.Second, StatusInterval: time.Second,
		DrainGrace: 5 * time.Second, KillGrace: time.Millisecond,
	}, placementDriver)
	launcher.goos = "linux"
	launcher.client.http.Transport = claimRecoveryRoundTrip(api.roundTrip)
	for _, f := range prepare {
		f(launcher)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- launcher.Run(ctx) }()
	return launcher, cancel, done
}

func newReconciliationAPI() *reconciliationAPI {
	return &reconciliationAPI{
		base: &recoveryAPI{
			boundRequests: true, jobOffers: recoveryOffers()[:1],
			capabilities: []string{runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery},
		},
		claims: []runnercontract.ActiveClaim{restartedDestroyClaim()},
	}
}

func TestReconcileRecovery_PreservesPlacementAndHeartbeatsThroughStatusFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newReconciliationAPI()
		api.statusReadyAt = time.Now().Add(95 * time.Second)
		d := newFakeDriver("container")
		d.reattach = true
		d.listed = []driver.Placement{restartedDestroyPlacement()}
		launcher, cancel, done := startReconciliationLauncher(t, api, d)
		defer finishRecoveryLauncher(t, d, cancel, done)
		time.Sleep(105 * time.Second)
		synctest.Wait()
		d.mu.Lock()
		if len(d.killed) != 0 || len(d.removed) != 0 {
			t.Errorf("transient status failure discarded owned work, killed %v removed %d", d.killed, len(d.removed))
		}
		d.mu.Unlock()
		if launcher.running() != 2 {
			t.Errorf("running %d, want surviving work and the other job", launcher.running())
		}
		placements := d.placements()
		if len(placements) != 1 || placements[0].JobID != "job-existing" {
			t.Errorf("restart changed or duplicated placement: %+v", placements)
		}
		api.base.mu.Lock()
		defer api.base.mu.Unlock()
		if !api.base.boundRequests || api.base.startCalls != 1 || len(api.base.failed) != 0 {
			t.Errorf("reconciliation changed original identity, starts %d failures %+v", api.base.startCalls, api.base.failed)
		}
		if len(api.base.heartbeats) < 40 {
			t.Errorf("reconciliation starved heartbeats, got %d", len(api.base.heartbeats))
		}
		for _, beat := range api.base.heartbeats {
			if beat.at.Before(api.statusReadyAt) && beat.at.After(api.statusReadyAt.Add(-90*time.Second)) && (beat.current != 2 || beat.free != 0) {
				t.Errorf("existing work lost capacity during recovery, current %d free %d", beat.current, beat.free)
				break
			}
		}
	})
}

type recoveringInventoryDriver struct {
	*fakeDriver
	mu         sync.Mutex
	recoverAt  time.Time
	first      bool
	firstStall time.Duration
}

func (d *recoveringInventoryDriver) List(ctx context.Context, selector map[string]string) ([]driver.Placement, error) {
	d.mu.Lock()
	first := !d.first
	d.first = true
	d.mu.Unlock()
	if first {
		started := time.Now()
		<-ctx.Done()
		d.mu.Lock()
		d.firstStall = time.Since(started)
		d.mu.Unlock()
		return nil, ctx.Err()
	}
	if time.Now().Before(d.recoverAt) {
		return nil, errors.New("injected inventory failure")
	}
	return d.fakeDriver.List(ctx, selector)
}

func TestReconcileRecovery_WaitsForCompleteInventories(t *testing.T) {
	for _, missing := range []string{"claims", "placements"} {
		t.Run(missing, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				api := newReconciliationAPI()
				d := newFakeDriver("container")
				d.reattach = true
				d.listed = []driver.Placement{restartedDestroyPlacement()}
				var placementDriver driver.Driver = d
				var recovering *recoveringInventoryDriver
				if missing == "claims" {
					api.claimsReadyAt = time.Now().Add(95 * time.Second)
				} else {
					recovering = &recoveringInventoryDriver{fakeDriver: d, recoverAt: time.Now().Add(95 * time.Second)}
					placementDriver = recovering
				}
				launcher, cancel, done := startReconciliationLauncher(t, api, placementDriver)
				defer finishRecoveryLauncher(t, d, cancel, done)
				time.Sleep(30 * time.Second)
				synctest.Wait()
				if len(d.placements()) != 0 {
					t.Error("admitted offers before the complete startup join")
				}
				api.base.mu.Lock()
				if len(api.base.heartbeats) < 10 {
					t.Error("incomplete inventory blocked heartbeats")
				}
				for _, beat := range api.base.heartbeats {
					if beat.free != 0 || beat.at.After(started.Add(3*time.Second)) && beat.current < 1 {
						t.Errorf("incomplete inventory advertised capacity, current %d free %d", beat.current, beat.free)
						break
					}
				}
				api.base.mu.Unlock()
				time.Sleep(75 * time.Second)
				synctest.Wait()
				if launcher.running() != 2 || len(d.placements()) != 1 {
					t.Error("complete inventories did not recover existing work and admit the other job")
				}
				if recovering != nil {
					recovering.mu.Lock()
					if recovering.firstStall <= 0 || recovering.firstStall > 20*time.Second {
						t.Errorf("inventory request stalled %s, want at most twenty seconds", recovering.firstStall)
					}
					recovering.mu.Unlock()
				}
			})
		})
	}
}

func TestReconcileRecovery_AbandonsClaimWithoutPlacement(t *testing.T) {
	for _, kind := range []string{"ansible_job", runnercontract.JobTypeWorkItem, "tofu_run"} {
		for _, reattach := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reattach=%v", kind, reattach), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					claim := restartedDestroyClaim()
					claim.JobType = kind
					if kind != "tofu_run" {
						claim.Phase, claim.RunType = "", ""
					}
					api := newReconciliationAPI()
					api.claims = []runnercontract.ActiveClaim{claim}
					api.base.jobOffers = []runnercontract.PendingJob{}
					d := newFakeDriver("container")
					d.reattach = reattach
					launcher, cancel, done := startReconciliationLauncher(t, api, d)
					defer finishRecoveryLauncher(t, d, cancel, done)
					time.Sleep(5 * time.Second)
					synctest.Wait()
					api.base.mu.Lock()
					defer api.base.mu.Unlock()
					if len(api.base.failed) != 1 || api.base.failed[0].Attempt != claim.Attempt || api.base.failed[0].Phase != claim.Phase {
						t.Errorf("restart-before-ack reports %+v, want one original claim failure", api.base.failed)
					}
					if api.base.startCalls != 0 || api.base.tokenCalls != 0 || len(d.placements()) != 0 || launcher.running() != 0 {
						t.Error("claim without placement was restarted or left unresolved")
					}
				})
			})
		}
	}
}

func TestReconcileRecovery_HardDrainBoundsInFlightHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newReconciliationAPI()
		api.holdHeartbeatsAfter = time.Now().Add(7 * time.Second)
		d := newFakeDriver("container")
		d.reattach = true
		d.listed = []driver.Placement{restartedDestroyPlacement()}
		_, cancel, done := startReconciliationLauncher(t, api, d)
		time.Sleep(6 * time.Second)
		synctest.Wait()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("in-flight drain heartbeat exceeded the configured hard grace")
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	})
}

func TestReconcileRecovery_UnknownIdentityRetainsCapacity(t *testing.T) {
	for _, field := range []string{driver.LabelAttempt, driver.LabelKind, driver.LabelRunType} {
		t.Run(field, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := newReconciliationAPI()
				api.base.jobOffers = []runnercontract.PendingJob{}
				d := newFakeDriver("container")
				d.reattach = true
				placement := restartedDestroyPlacement()
				placement.Labels[field] = "unknown"
				d.listed = []driver.Placement{placement}
				launcher, cancel, done := startReconciliationLauncher(t, api, d)
				defer finishRecoveryLauncher(t, d, cancel, done)
				time.Sleep(100 * time.Second)
				synctest.Wait()
				api.base.mu.Lock()
				defer api.base.mu.Unlock()
				if api.base.tokenCalls != 0 || len(api.base.failed) != 0 || api.base.startCalls != 0 {
					t.Errorf("unknown original identity acquired credentials or changed a claim: token=%d failed=%v start=%d", api.base.tokenCalls, api.base.failed, api.base.startCalls)
				}
				d.mu.Lock()
				defer d.mu.Unlock()
				if launcher.running() != 1 || len(d.killed) != 0 || len(d.removed) != 0 || len(d.placed) != 0 {
					t.Error("unknown placement lost its reservation or was replaced")
				}
			})
		})
	}
}

func TestReconcileRecovery_LaterClaimCannotSupplyPlacementIdentity(t *testing.T) {
	for _, later := range []runnercontract.ActiveClaim{
		{JobID: "run-recovery", JobType: "tofu_run", Attempt: 4, Phase: "apply", RunType: "apply-destroy"},
		{JobID: "run-recovery", JobType: "tofu_run", Attempt: 4, Phase: "plan", RunType: "plan-destroy"},
	} {
		t.Run(later.RunType, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := newReconciliationAPI()
				api.claims = []runnercontract.ActiveClaim{later}
				api.base.jobOffers = []runnercontract.PendingJob{}
				d := newFakeDriver("container")
				d.reattach = true
				d.listed = []driver.Placement{restartedDestroyPlacement()}
				launcher, cancel, done := startReconciliationLauncher(t, api, d)
				defer finishRecoveryLauncher(t, d, cancel, done)
				time.Sleep(10 * time.Second)
				synctest.Wait()
				api.base.mu.Lock()
				defer api.base.mu.Unlock()
				if len(api.base.failed) != 1 || api.base.failed[0].Attempt != later.Attempt || api.base.failed[0].Phase != later.Phase {
					t.Errorf("later claim without its own placement was not resolved exactly: %+v", api.base.failed)
				}
				if !api.base.boundRequests || api.base.startCalls != 0 || len(d.placements()) != 0 || launcher.running() != 1 {
					t.Error("old placement was rebound or lost its uncertainty reservation")
				}
			})
		})
	}
}

func TestReconcileRecovery_OriginalOperationAndWorkItemEngine(t *testing.T) {
	for _, operation := range []struct {
		kind, engine, phase, runType, label string
	}{
		{"tofu_run", "tofu", "plan", "plan-destroy", "plan-destroy"},
		{"tofu_run", "tofu", "apply", "apply-destroy", "apply-destroy"},
		{"tofu_run", "tofu", "plan", "plan", "plan-only"},
		{"ansible_job", "ansible", "", "", ""},
		{runnercontract.JobTypeWorkItem, "ansible", "", "", ""},
		{runnercontract.JobTypeWorkItem, "tofu", "", "", ""},
		{runnercontract.JobTypeWorkItem, "tofu", "", runnercontract.RunTypeCostEstimate, runnercontract.RunTypeCostEstimate},
		{runnercontract.JobTypeWorkItem, "ansible", "", runnercontract.RunTypeCostEstimate, runnercontract.RunTypeCostEstimate},
	} {
		t.Run(operation.kind+"/"+operation.engine+"/"+operation.label, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				claim := restartedDestroyClaim()
				claim.JobType, claim.Phase, claim.RunType = operation.kind, operation.phase, operation.runType
				api := newReconciliationAPI()
				api.claims, api.tokenClaim = []runnercontract.ActiveClaim{claim}, &claim
				api.base.jobOffers = []runnercontract.PendingJob{}
				d := newFakeDriver("container")
				d.reattach = true
				placement := restartedDestroyPlacement()
				placement.Labels[driver.LabelKind], placement.Labels[driver.LabelRunType] = operation.engine, operation.label
				d.listed = []driver.Placement{placement}
				launcher, cancel, done := startReconciliationLauncher(t, api, d)
				defer finishRecoveryLauncher(t, d, cancel, done)
				time.Sleep(10 * time.Second)
				synctest.Wait()
				api.base.mu.Lock()
				defer api.base.mu.Unlock()
				d.mu.Lock()
				defer d.mu.Unlock()
				if api.base.tokenCalls != 1 || !api.base.boundRequests || len(api.base.failed) != 0 || d.exits[claim.JobID] == nil || launcher.running() != 1 {
					t.Errorf("original placement was not reattached: tokens=%d bound=%v failed=%+v waiting=%v", api.base.tokenCalls, api.base.boundRequests, api.base.failed, d.exits[claim.JobID] != nil)
				}
			})
		})
	}
}

func TestReconcileRecovery_EndedPlacementRetainsCapacityUntilFailureDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newReconciliationAPI()
		api.completeReadyAt = time.Now().Add(205 * time.Second)
		api.base.jobOffers = []runnercontract.PendingJob{}
		d := newFakeDriver("container")
		d.reattach = true
		placement := restartedDestroyPlacement()
		placement.Ended = true
		d.listed = []driver.Placement{placement}
		launcher, cancel, done := startReconciliationLauncher(t, api, d)
		defer finishRecoveryLauncher(t, d, cancel, done)
		time.Sleep(150 * time.Second)
		synctest.Wait()
		d.mu.Lock()
		if launcher.running() != 1 || len(d.removed) != 0 {
			t.Error("undelivered ended-placement failure released capacity or removed its evidence")
		}
		d.mu.Unlock()
		time.Sleep(75 * time.Second)
		synctest.Wait()
		api.base.mu.Lock()
		defer api.base.mu.Unlock()
		d.mu.Lock()
		defer d.mu.Unlock()
		if len(api.base.failed) != 1 || api.base.failed[0].Attempt != 3 || api.base.failed[0].Phase != "apply" || launcher.running() != 0 || len(d.removed) != 1 {
			t.Errorf("ended-placement report did not resolve the exact original claim: %+v", api.base.failed)
		}
	})
}

func TestReconcileRecovery_ReducedCapacityPreservesSurvivingWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newReconciliationAPI()
		api.claims = []runnercontract.ActiveClaim{}
		d := newFakeDriver("container")
		d.reattach = true
		for index := range 3 {
			placement := restartedDestroyPlacement()
			placement.ID = fmt.Sprintf("surviving-%d", index)
			placement.Labels[driver.LabelJob] = fmt.Sprintf("original-%d", index)
			d.listed = append(d.listed, placement)
		}
		launcher, cancel, done := startReconciliationLauncher(t, api, d)
		defer finishRecoveryLauncher(t, d, cancel, done)
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if launcher.running() != 3 || len(d.placements()) != 0 || len(d.killed) != 0 {
			t.Error("reduced configured capacity displaced or replaced surviving work")
		}
		api.base.mu.Lock()
		defer api.base.mu.Unlock()
		for _, heartbeat := range api.base.heartbeats {
			if heartbeat.free != 0 {
				t.Errorf("over-capacity launcher advertised %d free slots", heartbeat.free)
			}
		}
	})
}

func TestReconcileRecovery_RequiresExplicitStatusStop(t *testing.T) {
	for _, scenario := range []struct {
		name, code, status string
		http               int
		network, stop      bool
	}{
		{name: "network", network: true},
		{name: "bare401", http: http.StatusUnauthorized},
		{name: "bare403", http: http.StatusForbidden},
		{name: "coded403", http: http.StatusForbidden, code: runnercontract.ErrorCodeJobTokenRevoked},
		{name: "bare404", http: http.StatusNotFound},
		{name: "wrong404", http: http.StatusNotFound, code: runnercontract.ErrorCodeJobTerminal},
		{name: "server500", http: http.StatusInternalServerError},
		{name: "server503", http: http.StatusServiceUnavailable},
		{name: "final-status", status: "applied"},
		{name: "deleted", http: http.StatusNotFound, code: runnercontract.ErrorCodeJobDeleted, stop: true},
		{name: "canceled", status: "canceled", stop: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := newReconciliationAPI()
				api.statusReadyAt = time.Now().Add(95 * time.Second)
				api.statusHTTP, api.statusCode, api.statusValue = scenario.http, scenario.code, scenario.status
				api.statusNetworkError = scenario.network
				api.base.jobOffers = []runnercontract.PendingJob{}
				d := newFakeDriver("container")
				d.reattach = true
				d.listed = []driver.Placement{restartedDestroyPlacement()}
				launcher, cancel, done := startReconciliationLauncher(t, api, d)
				defer finishRecoveryLauncher(t, d, cancel, done)
				time.Sleep(30 * time.Second)
				synctest.Wait()
				if scenario.stop {
					if launcher.running() != 0 || len(d.killed) != 1 || len(d.removed) != 1 || !d.removed[0].Canceled {
						t.Error("explicit stop did not clean the original placement once")
					}
				} else if launcher.running() != 1 || len(d.killed) != 0 || len(d.removed) != 0 {
					t.Error("indeterminate status discarded the original placement")
				}
			})
		})
	}
}

// restartedAnsiblePlacement is the placement of an Ansible job that a restarted launcher finds.
func restartedAnsiblePlacement() driver.Placement {
	return driver.Placement{ID: "surviving-play", Labels: map[string]string{
		driver.LabelManaged: "true", driver.LabelRunner: "runner-1", driver.LabelJob: "job-recovery",
		driver.LabelKind: "ansible", driver.LabelAttempt: "2",
	}}
}

// lostNodeDriver ends every wait without a node's confirmation.
type lostNodeDriver struct{ *fakeDriver }

func (d lostNodeDriver) Wait(context.Context, driver.Placement) (driver.Exit, error) {
	return driver.Exit{Code: exitStopped, Reason: driver.LostNodeReason}, nil
}

// A restarted launcher that finds the placement of a job deleted or canceled meanwhile reports that it
// stopped, after it has: the executor may have been killed before it could, and a workflow run waits.
func TestReconcileRecovery_ReportsTheStopOfAnEndedJob(t *testing.T) {
	for _, tt := range []struct {
		name, status, code string
		http               int
		lostNode           bool
		want               int
	}{
		{name: "deleted", http: http.StatusNotFound, code: runnercontract.ErrorCodeJobDeleted, want: 1},
		{name: "canceled", http: http.StatusOK, status: "canceled", want: 1},
		{name: "deleted, its node lost", http: http.StatusNotFound, code: runnercontract.ErrorCodeJobDeleted, lostNode: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := newReconciliationAPI()
				api.claims = []runnercontract.ActiveClaim{}
				api.base.jobOffers = []runnercontract.PendingJob{}
				d := newFakeDriver("container")
				d.reattach = true
				d.listed = []driver.Placement{restartedAnsiblePlacement()}
				var placementDriver driver.Driver = d
				if tt.lostNode {
					placementDriver = lostNodeDriver{d}
				}
				var keys []string
				stopped := false
				launcher, cancel, done := startReconciliationLauncher(t, api, placementDriver, func(l *Launcher) {
					l.client.http.Transport = claimRecoveryRoundTrip(func(request *http.Request) (*http.Response, error) {
						if strings.HasSuffix(request.URL.Path, "/status") {
							if tt.http == http.StatusOK {
								return recoveryResponse(request, tt.http, map[string]string{"status": tt.status})
							}
							return recoveryResponse(request, tt.http, map[string]any{"errors": []map[string]string{{"code": tt.code}}})
						}
						if strings.HasSuffix(request.URL.Path, "/complete") {
							d.mu.Lock()
							stopped = len(d.killed) == 1
							d.mu.Unlock()
							keys = append(keys, request.Header.Get("Authorization"))
						}
						return api.roundTrip(request)
					})
				})
				defer finishRecoveryLauncher(t, d, cancel, done)
				time.Sleep(30 * time.Second)
				synctest.Wait()
				api.base.mu.Lock()
				defer api.base.mu.Unlock()
				reports := api.base.failed
				if len(reports) != tt.want || launcher.running() != 0 {
					t.Fatalf("the launcher reported %+v and still runs %d, want %d reports and none", reports, launcher.running(), tt.want)
				}
				if tt.want == 1 && (reports[0].Attempt != 2 || reports[0].Status != "failed" || keys[0] != "Bearer runner-token" || !reports[0].Stopped || !stopped) {
					t.Errorf("the launcher reported %+v with %q, after the stop %t; want attempt 2 with its own key", reports[0], keys[0], stopped)
				}
			})
		})
	}
}

func TestReconcileRecovery_LateReservationInheritsHardDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newFakeDriver("container")
		launcher := New(Config{IdleBeat: time.Second, KillGrace: time.Millisecond}, d)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		// Startup inventory can finish as hard drain cancels discovery. A reservation
		// created in that interleaving must inherit the same hard cancellation.
		claim := runnercontract.ActiveClaim{JobID: "unknown-claim"}
		launcher.startRecovered(ctx, "claim:"+claim.JobID, claim.JobID, driver.Placement{}, &claim)
		finished := make(chan struct{})
		go func() { launcher.wg.Wait(); close(finished) }()
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Error("late recovery reservation escaped hard drain cancellation")
			launcher.stopAll(t.Context())
			<-finished
		}
	})
}

func TestReconcileRecovery_SettledOriginalClaimReleasesItsPlacement(t *testing.T) {
	for _, scenario := range []struct {
		name, code     string
		status         int
		stop, canceled bool
	}{
		{name: "terminal403", code: runnercontract.ErrorCodeJobTerminal, status: http.StatusForbidden, stop: true},
		{name: "terminal409", code: runnercontract.ErrorCodeJobTerminal, status: http.StatusConflict, stop: true},
		{name: "deleted", code: runnercontract.ErrorCodeJobDeleted, status: http.StatusNotFound, stop: true, canceled: true},
		{name: "bare403", status: http.StatusForbidden},
		{name: "bare404", status: http.StatusNotFound},
		{name: "server-error", code: runnercontract.ErrorCodeJobTerminal, status: http.StatusInternalServerError},
		{name: "unexpected-credential", status: http.StatusOK},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := newReconciliationAPI()
				api.claims = []runnercontract.ActiveClaim{}
				api.base.jobOffers = []runnercontract.PendingJob{}
				d := newFakeDriver("container")
				d.reattach = true
				d.listed = []driver.Placement{restartedDestroyPlacement()}
				var mu sync.Mutex
				probes := 0
				bound := true
				launcher := New(Config{ServerURL: "http://control.example.test", RegistrationToken: "fixture", Hosted: true, Capacity: 1, IdleBeat: time.Second, HeartbeatWait: time.Second, StatusInterval: time.Second, DrainGrace: 5 * time.Second, KillGrace: time.Millisecond}, d)
				launcher.goos = "linux"
				launcher.client.http.Transport = claimRecoveryRoundTrip(func(request *http.Request) (*http.Response, error) {
					if strings.HasSuffix(request.URL.Path, "/status") {
						return recoveryResponse(request, http.StatusOK, map[string]string{"status": "applied"})
					}
					if strings.HasSuffix(request.URL.Path, "/token") {
						var expected runnercontract.JobTokenRequest
						if err := json.NewDecoder(request.Body).Decode(&expected); err != nil {
							return nil, err
						}
						mu.Lock()
						probes++
						bound = bound && expected.Attempt == 3 && expected.Phase == "apply" && expected.RunType == "apply-destroy" && expected.Placed
						mu.Unlock()
						if scenario.status == http.StatusOK {
							return recoveryResponse(request, http.StatusOK, runnercontract.JobToken{JobID: "run-recovery", Attempt: 3, Phase: "apply", RunType: "apply-destroy", Token: "unmatched-original-token", ContractVersion: runnercontract.Version})
						}
						return recoveryResponse(request, scenario.status, map[string]any{"errors": []map[string]string{{"code": scenario.code}}})
					}
					return api.roundTrip(request)
				})
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan error, 1)
				go func() { done <- launcher.Run(ctx) }()
				defer finishRecoveryLauncher(t, d, cancel, done)
				time.Sleep(10 * time.Second)
				synctest.Wait()
				mu.Lock()
				defer mu.Unlock()
				d.mu.Lock()
				defer d.mu.Unlock()
				if !bound || probes == 0 {
					t.Errorf("original identity was not validated: probes=%d bound=%v", probes, bound)
				}
				if scenario.stop {
					if probes != 1 || launcher.running() != 0 || len(d.killed) != 1 || len(d.removed) != 1 || d.removed[0].Canceled != scenario.canceled {
						t.Errorf("classified original claim remains reserved or has wrong cancellation: probes=%d running=%d killed=%v removed=%+v", probes, launcher.running(), d.killed, d.removed)
					}
				} else if launcher.running() != 1 || len(d.killed) != 0 || len(d.removed) != 0 || (scenario.name != "bare403" && d.exits["run-recovery"] != nil) {
					t.Error("unclassified outcome or unmatched credentials changed supervision or capacity")
				}
			})
		})
	}
}

func TestReconcileRecovery_InconsistentClaimKindCannotMintCredentials(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newReconciliationAPI()
		api.claims = []runnercontract.ActiveClaim{{JobID: "run-recovery", JobType: "ansible_job", Attempt: 3}}
		api.base.jobOffers = []runnercontract.PendingJob{}
		placement := restartedDestroyPlacement()
		placement.Labels[driver.LabelRunType] = ""
		d := newFakeDriver("container")
		d.reattach = true
		d.listed = []driver.Placement{placement}
		launcher, cancel, done := startReconciliationLauncher(t, api, d)
		defer finishRecoveryLauncher(t, d, cancel, done)
		time.Sleep(10 * time.Second)
		synctest.Wait()
		api.base.mu.Lock()
		defer api.base.mu.Unlock()
		if api.base.tokenCalls != 0 || len(api.base.failed) != 0 || launcher.running() != 1 {
			t.Errorf("inconsistent original engine acquired credentials or changed the claim: tokens=%d failed=%v running=%d", api.base.tokenCalls, api.base.failed, launcher.running())
		}
	})
}

func TestReconcileRecovery_UnknownActiveIdentityRetainsOneReservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newReconciliationAPI()
		claim := restartedDestroyClaim()
		claim.Phase, claim.RunType = "", ""
		api.claims = []runnercontract.ActiveClaim{claim}
		api.base.jobOffers = []runnercontract.PendingJob{}
		d := newFakeDriver("container")
		d.reattach = true
		d.listed = []driver.Placement{restartedDestroyPlacement()}
		launcher, cancel, done := startReconciliationLauncher(t, api, d)
		defer finishRecoveryLauncher(t, d, cancel, done)
		time.Sleep(10 * time.Second)
		synctest.Wait()
		api.base.mu.Lock()
		defer api.base.mu.Unlock()
		if api.base.tokenCalls != 0 || len(api.base.failed) != 0 || launcher.running() != 1 {
			t.Errorf("unknown active phase changed or duplicated the original reservation: tokens=%d failed=%v running=%d", api.base.tokenCalls, api.base.failed, launcher.running())
		}
	})
}

// slowStopDriver stops a placement only when the test says so: the first failures calls of Kill
// fail, and a killed placement ends once ended is closed, as a pod does after its grace period.
type slowStopDriver struct {
	*fakeDriver
	failures int
	kills    int
	ended    chan struct{}
	exit     driver.Exit
}

func (d *slowStopDriver) Kill(context.Context, driver.Placement, time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.kills++
	if d.kills <= d.failures {
		return errors.New("the engine does not answer")
	}
	return nil
}

func (d *slowStopDriver) Wait(ctx context.Context, p driver.Placement) (driver.Exit, error) {
	if p.ID != "surviving-destroy" {
		return d.fakeDriver.Wait(ctx, p)
	}
	select {
	case <-d.ended:
		if d.exit.Confirmed {
			return d.exit, nil
		}
		return driver.Exit{}, driver.ErrNotFound
	case <-ctx.Done():
		return driver.Exit{}, ctx.Err()
	}
}

// A restarted launcher that stops a canceled job keeps the job's slot until the job has ended, and
// tries a failed stop again, so it never runs more jobs than its limit (#1512).
func TestReconcileRecovery_StoppedPlacementKeepsItsSlotUntilItEnds(t *testing.T) {
	for _, failures := range []int{0, 3} {
		t.Run(fmt.Sprintf("%d failed stops", failures), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := newReconciliationAPI()
				api.claims = []runnercontract.ActiveClaim{}
				api.statusReadyAt = time.Now().Add(time.Hour)
				api.statusValue = "canceled"
				d := &slowStopDriver{fakeDriver: newFakeDriver("container"), failures: failures, ended: make(chan struct{})}
				d.reattach = true
				d.listed = []driver.Placement{restartedDestroyPlacement()}
				var lines func() []string
				launcher, cancel, done := startReconciliationLauncher(t, api, d, func(l *Launcher) {
					l.cfg.Capacity = 1
					lines = logLines(l)
				})
				defer finishRecoveryLauncher(t, d.fakeDriver, cancel, done)
				time.Sleep(30 * time.Second)
				synctest.Wait()
				if len(d.placements()) != 0 || launcher.running() != 1 {
					t.Errorf("%d jobs placed and %d counted while the old one still runs, want 0 and 1", len(d.placements()), launcher.running())
				}
				d.mu.Lock()
				kills := d.kills
				d.mu.Unlock()
				if kills != failures+1 {
					t.Errorf("%d stops tried, want %d", kills, failures+1)
				}
				if logged := strings.Join(lines(), "\n"); strings.Contains(logged, "the engine does not answer") != (failures > 0) {
					t.Errorf("log = %q", logged)
				}
				close(d.ended)
				time.Sleep(5 * time.Second)
				synctest.Wait()
				if len(d.placements()) != 1 {
					t.Errorf("%d jobs placed once the old one ended, want 1", len(d.placements()))
				}
			})
		})
	}
}

// silentStopDriver accepts a stop and a removal and never answers them. Its placement runs on, or
// has ended although the stop is not answered.
type silentStopDriver struct {
	*fakeDriver
	hasEnded bool
	kills    []time.Time
}

func (d *silentStopDriver) Kill(ctx context.Context, _ driver.Placement, _ time.Duration) error {
	d.kills = append(d.kills, time.Now())
	<-ctx.Done()
	return ctx.Err()
}

func (d *silentStopDriver) Remove(ctx context.Context, _ driver.Placement) error {
	<-ctx.Done()
	return ctx.Err()
}

func (d *silentStopDriver) Wait(ctx context.Context, _ driver.Placement) (driver.Exit, error) {
	if d.hasEnded {
		return driver.Exit{}, nil
	}
	<-ctx.Done()
	return driver.Exit{}, ctx.Err()
}

// An engine that never answers a stop holds neither the retry nor a drain.
func TestReconcileRecovery_UnansweredStopIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &silentStopDriver{fakeDriver: newFakeDriver("container")}
		l := New(Config{ServerURL: "http://control.example.test", KillGrace: time.Second, IdleBeat: time.Second}, d)
		lines := logLines(l)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
		defer cancel()
		start := time.Now()
		l.removeRecovered(ctx, restartedDestroyPlacement())
		if took := time.Since(start); took < 5*time.Minute || took > 7*time.Minute {
			t.Errorf("the drain ended after %s, want soon after 5m", took)
		}
		if n := len(lines()); n < 2 {
			t.Errorf("%d attempts logged, want the stop repeated", n)
		}
		if last := d.kills[len(d.kills)-1]; len(d.kills) < 3 || last.Before(start.Add(5*time.Minute)) {
			t.Errorf("%d stops, the last after %s, want one more once the drain began", len(d.kills), last.Sub(start))
		}
	})
}

// A placement that has ended is found so, also when the engine fails its stop.
func TestReconcileRecovery_FailedStopOfAnEndedPlacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &silentStopDriver{fakeDriver: newFakeDriver("container"), hasEnded: true}
		l := New(Config{ServerURL: "http://control.example.test", KillGrace: time.Second, IdleBeat: time.Second}, d)
		l.removeRecovered(t.Context(), restartedDestroyPlacement())
		if len(d.kills) != 1 {
			t.Errorf("%d stops of a placement that had ended, want 1", len(d.kills))
		}
	})
}

// A job the API refuses keeps its slot while its placement runs. Once the placement has ended, there is
// nothing left to protect: the slot is free, and the job itself is left alone.
func TestReconcileRecovery_ARefusedJobFreesItsSlotWhenItEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newReconciliationAPI()
		api.claims = []runnercontract.ActiveClaim{}
		api.statusHTTP, api.statusReadyAt = http.StatusForbidden, time.Now().Add(24*time.Hour)
		api.base.jobOffers = []runnercontract.PendingJob{}
		d := newFakeDriver("container")
		d.reattach = true
		d.listed = []driver.Placement{restartedDestroyPlacement()}
		launcher, cancel, done := startReconciliationLauncher(t, api, d)
		defer finishRecoveryLauncher(t, d, cancel, done)
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if launcher.running() != 1 {
			t.Fatal("a refused job that still runs lost its slot")
		}
		d.end("run-recovery", 0)
		time.Sleep(time.Minute)
		synctest.Wait()
		if launcher.running() != 0 {
			t.Error("a refused job that has ended still holds its slot")
		}
		api.base.mu.Lock()
		defer api.base.mu.Unlock()
		if len(api.base.failed) != 0 {
			t.Errorf("the launcher reported the refused job: %+v", api.base.failed)
		}
	})
}

type retryingRemovalDriver struct {
	*fakeDriver
	removals []string
	failures int
}

func (d *retryingRemovalDriver) Remove(ctx context.Context, p driver.Placement) error {
	d.removals = append(d.removals, p.ID)
	if len(d.removals) <= d.failures {
		return errors.New("injected removal error")
	}
	return d.fakeDriver.Remove(ctx, p)
}

type refusedPlacementDriver struct {
	*retryingRemovalDriver
	stopDelay time.Duration
	unproven  bool
}

func (d *refusedPlacementDriver) Kill(ctx context.Context, p driver.Placement, grace time.Duration) error {
	if d.stopDelay > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d.stopDelay):
		}
	}
	return d.fakeDriver.Kill(ctx, p, grace)
}

func (d *refusedPlacementDriver) Wait(ctx context.Context, p driver.Placement) (driver.Exit, error) {
	exit, err := d.fakeDriver.Wait(ctx, p)
	if d.unproven && err == nil {
		return driver.Exit{}, driver.ErrNotFound
	}
	return exit, err
}

func TestReconcileRecovery_StopsAndSettlesRefusedClaim(t *testing.T) {
	for _, scenario := range []struct {
		name        string
		code        string
		status      int
		stoppedCode string
		stoppedHTTP int
		wantKey     string
		temporary   bool
		ansible     bool
		stopDelay   time.Duration
		unproven    bool
	}{
		{name: "canceled while stopping", stoppedCode: "job-terminal", stoppedHTTP: http.StatusForbidden, wantKey: "runner-token"},
		{name: "deleted while stopping", stoppedCode: "job-deleted", stoppedHTTP: http.StatusNotFound, wantKey: "runner-token", ansible: true},
		{name: "scope lost while stopping", stoppedHTTP: http.StatusForbidden},
		{name: "policy allows again", stoppedHTTP: http.StatusOK, wantKey: "replacement-token"},
		{name: "long stop", stoppedHTTP: http.StatusOK, wantKey: "replacement-token", stopDelay: 3 * time.Minute},
		{name: "unproven apply stop", unproven: true},
		{name: "stale after reassignment", code: "job-claim-stale", status: http.StatusForbidden},
		{name: "stale while stopping", stoppedCode: "job-claim-stale", stoppedHTTP: http.StatusConflict},
		{name: "temporary", code: "job-token-refused", status: http.StatusServiceUnavailable, temporary: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := newReconciliationAPI()
				api.base.jobOffers = []runnercontract.PendingJob{}
				d := &refusedPlacementDriver{
					retryingRemovalDriver: &retryingRemovalDriver{fakeDriver: newFakeDriver("container"), failures: 1},
					stopDelay:             scenario.stopDelay, unproven: scenario.unproven,
				}
				d.reattach = true
				original := restartedDestroyPlacement()
				claim := restartedDestroyClaim()
				if scenario.ansible {
					claim.JobID, claim.JobType, claim.Phase, claim.RunType = "dff805d2-8c99-4c28-9faf-222494afd10e", "ansible_job", "", ""
					original.Labels[driver.LabelJob], original.Labels[driver.LabelKind] = claim.JobID, "ansible"
					delete(original.Labels, driver.LabelRunType)
				}
				api.claims = []runnercontract.ActiveClaim{claim}
				d.listed = []driver.Placement{original}
				probes, reports, completions := 0, 0, 0
				launcher, cancel, done := startReconciliationLauncher(t, api, d, func(l *Launcher) {
					l.client.controlBudget = 2 * time.Second
					if scenario.stopDelay > 0 {
						l.cfg.KillGrace = scenario.stopDelay
					}
					l.client.http.Transport = claimRecoveryRoundTrip(func(request *http.Request) (*http.Response, error) {
						if scenario.status == http.StatusForbidden && strings.HasSuffix(request.URL.Path, "/status") {
							return recoveryResponse(request, http.StatusForbidden, nil)
						}
						if strings.HasSuffix(request.URL.Path, "/complete") {
							completions++
							var report runnercontract.JobCompleteRequest
							if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
								return nil, err
							}
							if scenario.wantKey == "" || request.Header.Get("Authorization") != "Bearer "+scenario.wantKey ||
								request.URL.Path != "/api/v2/runner/jobs/"+claim.JobID+"/complete" ||
								report.Attempt != claim.Attempt || report.Phase != claim.Phase || !report.Stopped ||
								!report.ReportedByLauncher || report.Status != "failed" || len(d.removals) != 0 {
								t.Errorf("unexpected completion of the original stopped claim: %+v", report)
							}
							if scenario.wantKey == "runner-token" {
								return recoveryResponse(request, http.StatusConflict, map[string]any{"errors": []map[string]string{{"code": "job-terminal"}}})
							}
							return recoveryResponse(request, http.StatusOK, nil)
						}
						if !strings.HasSuffix(request.URL.Path, "/token") {
							return api.roundTrip(request)
						}
						var body runnercontract.JobTokenRequest
						if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
							return nil, err
						}
						if body.Attempt != claim.Attempt || body.Phase != claim.Phase || body.RunType != claim.RunType || !body.Placed ||
							request.Header.Get("Authorization") != "Bearer runner-token" {
							t.Errorf("recovery request did not bind the original claim with the launcher key: %+v", body)
						}
						if body.Stopped {
							reports++
							if len(d.killed) != 1 {
								t.Error("settlement was requested before the original placement stopped")
							}
							if reports <= 2 {
								return recoveryResponse(request, http.StatusServiceUnavailable, nil)
							}
							if scenario.stoppedHTTP == http.StatusOK {
								return recoveryResponse(request, http.StatusOK, runnercontract.JobToken{
									JobID: claim.JobID, Attempt: claim.Attempt, Phase: claim.Phase, RunType: claim.RunType,
									Token: "replacement-token", ContractVersion: runnercontract.Version,
								})
							}
							return recoveryResponse(request, scenario.stoppedHTTP, map[string]any{"errors": []map[string]string{{"code": scenario.stoppedCode}}})
						}
						probes++
						if scenario.status == 0 {
							return recoveryResponse(request, http.StatusConflict, map[string]any{"errors": []map[string]string{{"code": "job-token-refused"}}})
						}
						return recoveryResponse(request, scenario.status, map[string]any{"errors": []map[string]string{{"code": scenario.code}}})
					})
				})
				defer finishRecoveryLauncher(t, d.fakeDriver, cancel, done)
				time.Sleep(scenario.stopDelay + 30*time.Second)
				synctest.Wait()
				if scenario.temporary {
					if probes < 2 || reports != 0 || len(d.killed) != 0 || len(d.removals) != 0 || launcher.running() != 1 {
						t.Errorf("temporary refusal changed the placement: probes=%d reports=%d kills=%v removals=%v reserved=%d", probes, reports, d.killed, d.removals, launcher.running())
					}
					return
				}
				if scenario.unproven {
					if probes != 1 || reports != 0 || completions != 0 || len(d.killed) != 1 || len(d.removals) != 0 || launcher.running() != 1 {
						t.Errorf("unproven apply: probes=%d reports=%d completions=%d kills=%v removals=%v reserved=%d", probes, reports, completions, d.killed, d.removals, launcher.running())
					}
					return
				}
				wantReports := 0
				if scenario.stoppedHTTP != 0 {
					wantReports = 3
				}
				wantCompletions := 0
				if scenario.wantKey != "" {
					wantCompletions = 1
				}
				if completions != wantCompletions {
					t.Errorf("completion reports = %d, want %d", completions, wantCompletions)
				}
				if probes != 1 || reports != wantReports || len(d.killed) != 1 || len(d.removals) != 2 ||
					len(d.removed) != 1 || d.removed[0].ID != original.ID || launcher.running() != 0 {
					t.Errorf("refusal recovery: probes=%d reports=%d kills=%v removals=%v removed=%v reserved=%d", probes, reports, d.killed, d.removals, d.removed, launcher.running())
				}
			})
		})
	}
}

func TestReconcileRecovery_RetriesRemovalWithoutRepeatingStop(t *testing.T) {
	for _, tt := range []struct {
		name     string
		failures int
		wantGone bool
	}{
		{name: "driver recovers", failures: 1, wantGone: true},
		{name: "driver stays unavailable", failures: 1000},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &retryingRemovalDriver{fakeDriver: newFakeDriver("container"), failures: tt.failures}
				l := New(Config{IdleBeat: time.Second, KillGrace: time.Millisecond}, d)
				start := time.Now()
				l.removeRecovered(t.Context(), restartedDestroyPlacement())
				if len(d.killed) != 1 || len(d.removals) < 2 || (len(d.removed) == 1) != tt.wantGone {
					t.Errorf("cleanup: kills=%v removals=%d removed=%d", d.killed, len(d.removals), len(d.removed))
				}
				if elapsed := time.Since(start); elapsed > 2*time.Minute || (!tt.wantGone && elapsed != 2*time.Minute) {
					t.Errorf("cleanup took %s, want removal to finish within 2m", elapsed)
				}
			})
		})
	}
}

func TestReconcileRecovery_MutationProbeCleansOnlyStalePlacement(t *testing.T) {
	for _, code := range []string{runnercontract.ErrorCodeJobClaimStale, runnercontract.ErrorCodeMutationRecovery} {
		t.Run(code, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := newReconciliationAPI()
				api.base.jobOffers = []runnercontract.PendingJob{}
				api.base.capabilities = append(api.base.capabilities, runnercontract.CapabilityMutationRecovery)
				api.claims[0].Attempt++
				d := newFakeDriver("container")
				d.reattach = true
				p := restartedDestroyPlacement()
				d.listed = []driver.Placement{p}
				staleProbes := 0
				_, cancel, done := startReconciliationLauncher(t, api, d, func(l *Launcher) {
					l.client.http.Transport = claimRecoveryRoundTrip(func(request *http.Request) (*http.Response, error) {
						if strings.HasSuffix(request.URL.Path, "/reattach") {
							var body runnercontract.MutationPlacement
							if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
								return nil, err
							}
							if body.Attempt == restartedDestroyClaim().Attempt {
								staleProbes++
								return recoveryResponse(request, http.StatusConflict, map[string]any{"errors": []map[string]string{{"code": code}}})
							}
							return recoveryResponse(request, http.StatusConflict, map[string]any{"errors": []map[string]string{{"code": runnercontract.ErrorCodeMutationRecovery}}})
						}
						if strings.HasSuffix(request.URL.Path, "/token") || strings.HasSuffix(request.URL.Path, "/complete") {
							t.Errorf("mutation probe unexpectedly reached %s", request.URL.Path)
						}
						return api.roundTrip(request)
					})
				})
				defer finishRecoveryLauncher(t, d, cancel, done)
				time.Sleep(10 * time.Second)
				synctest.Wait()
				_, removed := d.removal(p.Labels[driver.LabelJob])
				wantCleanup := code == runnercontract.ErrorCodeJobClaimStale
				if staleProbes != 1 || (len(d.killed) == 1) != wantCleanup || removed != wantCleanup {
					t.Errorf("mutation probe: probes=%d kills=%v removed=%t, want cleanup=%t", staleProbes, d.killed, removed, wantCleanup)
				}
			})
		})
	}
}

func TestReconcileRecovery_HardDrainSettlesOrRetainsStoppedPlan(t *testing.T) {
	for _, status := range []int{http.StatusConflict, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &slowStopDriver{
					fakeDriver: newFakeDriver("container"), ended: make(chan struct{}), exit: driver.Exit{Confirmed: true},
				}
				l := New(Config{ServerURL: "http://control.example.test", IdleBeat: time.Second, KillGrace: time.Millisecond}, d)
				l.client.controlBudget = time.Second
				p := restartedDestroyPlacement()
				p.Labels[driver.LabelRunType] = "plan-destroy"
				claim, _ := placementClaim(p)
				claim.Placed = true
				jobID := p.Labels[driver.LabelJob]
				reports := 0
				l.client.http.Transport = claimRecoveryRoundTrip(func(request *http.Request) (*http.Response, error) {
					var body runnercontract.JobTokenRequest
					if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
						return nil, err
					}
					if request.URL.Path != "/api/v2/runner/jobs/"+jobID+"/token" || !body.Stopped ||
						!body.Placed || body.Attempt != claim.Attempt || body.RunType != claim.RunType || body.Phase != claim.Phase {
						t.Errorf("unexpected stop report at %s: %+v", request.URL.Path, body)
					}
					reports++
					return recoveryResponse(request, status, map[string]any{"errors": []map[string]string{{"code": runnercontract.ErrorCodeJobClaimStale}}})
				})
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				time.AfterFunc(6*time.Second, func() { close(d.ended) })
				l.recoverRefusedPlacement(ctx, &supervised{jobID: jobID, placement: p, expected: claim}, claim, true)
				_, removed := d.removal(jobID)
				if reports == 0 || removed != (status == http.StatusConflict) {
					t.Errorf("hard drain: stop reports=%d removed=%t (settlement status %d)", reports, removed, status)
				}
			})
		})
	}
}

func TestReconcileRecovery_HardDrainDuringRefusedPlacementStop(t *testing.T) {
	for _, scenario := range []struct {
		name        string
		settle      bool
		phase       string
		wantCleanup bool
	}{
		{name: "stale apply", phase: "apply", wantCleanup: true},
		{name: "refused plan", settle: true, phase: "plan"},
		{name: "refused apply", settle: true, phase: "apply"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &slowStopDriver{fakeDriver: newFakeDriver("container"), ended: make(chan struct{})}
				l := New(Config{IdleBeat: time.Second, KillGrace: time.Millisecond}, d)
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				p := restartedDestroyPlacement()
				if scenario.phase == "plan" {
					p.Labels[driver.LabelRunType] = "plan-destroy"
				}
				request, _ := placementClaim(p)
				l.recoverRefusedPlacement(ctx, &supervised{jobID: p.Labels[driver.LabelJob], placement: p}, request, scenario.settle)
				wantKills := 1
				if scenario.wantCleanup || scenario.phase == "plan" {
					wantKills = 2
				}
				if _, removed := d.removal(p.Labels[driver.LabelJob]); d.kills != wantKills || removed != scenario.wantCleanup {
					t.Errorf("hard drain: stop calls=%d removed=%t, want %d stops and removed=%t", d.kills, removed, wantKills, scenario.wantCleanup)
				}
			})
		})
	}
}
