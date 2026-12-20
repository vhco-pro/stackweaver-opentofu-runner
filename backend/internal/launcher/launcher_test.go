// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// admissionReport is a failed-start report the fake API received and the credential it carried.
type admissionReport struct {
	bearer  string
	message string
}

// admissionAPI wraps the claim-recovery fixture for the run-recovery claim: its token requests and
// failed-start reports are answered by the test's handlers and recorded.
type admissionAPI struct {
	*recoveryAPI
	mu       sync.Mutex
	tokens   []string // bearer of every run-recovery token request
	reports  []admissionReport
	token    func(n int) (int, any)
	complete func(r admissionReport) (int, any)
}

func (api *admissionAPI) roundTrip(request *http.Request) (*http.Response, error) {
	switch {
	case strings.HasSuffix(request.URL.Path, "run-recovery/token"):
		api.mu.Lock()
		api.tokens = append(api.tokens, strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))
		n := len(api.tokens)
		api.mu.Unlock()
		status, body := api.token(n)
		return recoveryResponse(request, status, body)
	case strings.HasSuffix(request.URL.Path, "run-recovery/complete"):
		var report runnercontract.JobCompleteRequest
		if err := json.NewDecoder(request.Body).Decode(&report); err != nil {
			return nil, err
		}
		r := admissionReport{bearer: strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "), message: report.ErrorMessage}
		api.mu.Lock()
		api.reports = append(api.reports, r)
		api.mu.Unlock()
		status, body := api.complete(r)
		return recoveryResponse(request, status, body)
	}
	return api.recoveryAPI.roundTrip(request)
}

func (api *admissionAPI) snapshot() (tokens []string, reports []admissionReport) {
	api.mu.Lock()
	defer api.mu.Unlock()
	return append([]string(nil), api.tokens...), append([]admissionReport(nil), api.reports...)
}

// runAdmissionLauncher starts a launcher against api with its control budget and backoff set
// before it runs.
func runAdmissionLauncher(t *testing.T, api *admissionAPI, budget time.Duration, backoff Backoff) (*fakeDriver, context.CancelFunc, <-chan error) {
	t.Helper()
	d := newFakeDriver("container")
	l := New(Config{
		ServerURL: "http://control.example.test", RegistrationToken: "registration-token", PoolID: "pool-1",
		Engines: []string{"tofu", "ansible"}, Capacity: 2,
		JobImages:     map[string]string{"tofu": "platform:1", "ansible": "platform:1"},
		HeartbeatWait: time.Second, IdleBeat: time.Second, StatusInterval: time.Second,
		DrainGrace: 5 * time.Second, KillGrace: time.Millisecond,
	}, d)
	l.goos = "linux"
	l.client.http.Transport = claimRecoveryRoundTrip(api.roundTrip)
	if budget > 0 {
		l.client.controlBudget = budget
	}
	if backoff.Initial > 0 {
		l.client.backoff = backoff
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx) }()
	return d, cancel, done
}

func admissionFixture() *recoveryAPI {
	return &recoveryAPI{boundRequests: true, capabilities: []string{runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery}}
}

func codedError(status int, code, detail string) map[string]any {
	return map[string]any{"errors": []map[string]any{{"status": status, "code": code, "detail": detail}}}
}

func runRecoveryToken() runnercontract.JobToken {
	return runnercontract.JobToken{ //nolint:gosec // G101: a fixture token
		Token: "job-token-run-recovery", JobID: "run-recovery", Attempt: 3, Phase: "apply", RunType: "apply-destroy",
		ContractVersion: runnercontract.Version, TimeoutSeconds: 600,
	}
}

// A refused first token (403 job-terminal with the pool's message) ends the attempt: the launcher
// places nothing for it and reports no failed start, because the API already settled it (#1276,
// D2, AC-01).
func TestAdmission_RefusedTokenEndsTheAttemptWithoutAFailedStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &admissionAPI{
			recoveryAPI: admissionFixture(),
			token: func(int) (int, any) {
				return http.StatusForbidden, codedError(http.StatusForbidden, runnercontract.ErrorCodeJobTerminal,
					`Agent pool "own" no longer allows workspace "app". Allow the workspace or its project on the pool, or change the workspace's agent pool.`)
			},
			complete: func(admissionReport) (int, any) { return http.StatusOK, nil },
		}
		d, cancel, done := runAdmissionLauncher(t, api, 0, Backoff{})
		defer finishRecoveryLauncher(t, d, cancel, done)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		tokens, reports := api.snapshot()
		if len(tokens) != 1 {
			t.Errorf("token requests = %d, want one", len(tokens))
		}
		if len(reports) != 0 {
			t.Errorf("the launcher reported a failed start for a refused attempt: %+v", reports)
		}
		for _, p := range d.placements() {
			if p.JobID == "run-recovery" {
				t.Error("the refused attempt was placed")
			}
		}
	})
}

// A token request the API answers 500 is retried until the control budget ends; then the launcher
// reports one failed start with its launcher key and no job token (#1276, D2, AC-07).
func TestAdmission_TokenOutageEndsInOneLauncherKeyFailedStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &admissionAPI{
			recoveryAPI: admissionFixture(),
			token: func(int) (int, any) {
				return http.StatusInternalServerError, codedError(http.StatusInternalServerError, "", "settling the refusal failed")
			},
			complete: func(admissionReport) (int, any) { return http.StatusOK, nil },
		}
		d, cancel, done := runAdmissionLauncher(t, api, 2*time.Second, Backoff{Initial: 100 * time.Millisecond, Max: 200 * time.Millisecond})
		defer finishRecoveryLauncher(t, d, cancel, done)
		time.Sleep(20 * time.Second)
		synctest.Wait()
		tokens, reports := api.snapshot()
		if len(tokens) < 3 {
			t.Errorf("token requests = %d, want retries within the 2-second budget", len(tokens))
		}
		if len(tokens) > 30 {
			t.Errorf("token requests = %d, want them to stop once the 2-second budget ends", len(tokens))
		}
		if len(reports) != 1 {
			t.Fatalf("failed-start reports = %+v, want exactly one", reports)
		}
		if reports[0].bearer != "runner-token" {
			t.Errorf("failed start sent with %q, want the launcher key", reports[0].bearer)
		}
	})
}

// A launcher-key failed-start report for an attempt the API already admitted answers 409
// job-admitted: the launcher requests the job token again, whose decision replays, and delivers
// the same failure with it (#1276, D2, AC-07).
func TestAdmission_JobAdmittedReportIsResentWithTheJobToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &admissionAPI{recoveryAPI: admissionFixture()}
		api.token = func(int) (int, any) {
			// The fresh acquisition sees an outage until its budget ends; the reacquisition after
			// the refused report gets the replayed token.
			api.mu.Lock()
			reported := len(api.reports) > 0
			api.mu.Unlock()
			if !reported {
				return http.StatusInternalServerError, codedError(http.StatusInternalServerError, "", "outage")
			}
			return http.StatusOK, runRecoveryToken()
		}
		api.complete = func(r admissionReport) (int, any) {
			if r.bearer == "runner-token" {
				return http.StatusConflict, codedError(http.StatusConflict, runnercontract.ErrorCodeJobAdmitted, "the attempt was admitted; report with its job token")
			}
			return http.StatusOK, nil
		}
		d, cancel, done := runAdmissionLauncher(t, api, 2*time.Second, Backoff{Initial: 100 * time.Millisecond, Max: 200 * time.Millisecond})
		defer finishRecoveryLauncher(t, d, cancel, done)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		_, reports := api.snapshot()
		if len(reports) != 2 {
			t.Fatalf("failed-start reports = %+v, want the launcher-key report and its job-token resend", reports)
		}
		if reports[0].bearer != "runner-token" || reports[1].bearer != "job-token-run-recovery" {
			t.Errorf("report credentials = %q then %q, want the launcher key then the job token", reports[0].bearer, reports[1].bearer)
		}
		if reports[0].message != reports[1].message {
			t.Errorf("the resend changed the failure: %q then %q", reports[0].message, reports[1].message)
		}
		for _, p := range d.placements() {
			if p.JobID == "run-recovery" {
				t.Error("the failed attempt was placed")
			}
		}
	})
}
