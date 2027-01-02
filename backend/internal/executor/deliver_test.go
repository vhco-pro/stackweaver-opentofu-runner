// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// outage is a client whose API gives answer (zero for no answer at all) until d has passed.
func outage(d time.Duration, answer int) (*Client, *int) {
	client, calls, start := NewClient("http://control.example.test", "job-token", "runner-1"), 0, time.Now()
	client.http.Transport = controlRoundTrip(func(request *http.Request) (*http.Response, error) {
		calls++
		switch {
		case time.Since(start) >= d:
			return controlAnswer(request, http.StatusOK, `{}`), nil
		case answer == 0:
			return nil, errors.New("control plane unreachable")
		}
		return controlAnswer(request, answer, "unavailable"), nil
	})
	return client, &calls
}

// The executor alone knows how its job ended, so it delivers that outcome however long the API is
// away, instead of leaving the launcher to report a completed job failed.
func TestDeliver_OutlastsAnOutageLongerThanTheRetryBudget(t *testing.T) {
	for name, answer := range map[string]int{"no answer": 0, "gateway": http.StatusBadGateway} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, _ := outage(20*time.Minute, answer)
				if err := client.Deliver(t.Context(), "run-1", runnercontract.JobCompleteRequest{Status: "completed"}); err != nil {
					t.Fatalf("Deliver through the outage: %v", err)
				}
				if got := client.ExitCode("completed"); got != ExitCompleted {
					t.Errorf("exit = %d, want %d", got, ExitCompleted)
				}
			})
		})
	}
}

// An API that answers but cannot store the completion gets one budget; then the launcher, whose
// report carries none of the job's data, takes over.
func TestDeliver_HandsOverACompletionTheAPICannotStore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, _ := outage(time.Hour, http.StatusInternalServerError)
		start := time.Now()
		if err := client.Deliver(t.Context(), "run-1", runnercontract.JobCompleteRequest{Status: "completed"}); err == nil {
			t.Fatal("Deliver reported a completion the API never stored")
		}
		if took := time.Since(start); took != ControlRetryBudget {
			t.Errorf("gave up after %s, want %s", took, ControlRetryBudget)
		}
		if got := client.ExitCode("completed"); got != ExitUnreported {
			t.Errorf("exit = %d, want %d so the launcher reports", got, ExitUnreported)
		}
	})
}

// Stopping the placement ends the wait shortly after, for both the outcome and the state.
func TestDeliverAndSaveState_EndAfterTheJobIsStopped(t *testing.T) {
	for name, call := range map[string]func(context.Context, *Client) error{
		"outcome": func(ctx context.Context, c *Client) error {
			return c.Deliver(ctx, "run-1", runnercontract.JobCompleteRequest{Status: "completed"})
		},
		"state": func(ctx context.Context, c *Client) error {
			return c.SaveState(ctx, "run-1", []byte(`{"version":4}`), true, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, _ := outage(24*time.Hour, 0)
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
				defer cancel()
				start := time.Now()
				if err := call(ctx, client); err == nil {
					t.Fatal("reported a delivery that never happened")
				}
				if took := time.Since(start); took < 10*time.Minute || took >= 11*time.Minute {
					t.Errorf("ended after %s, want it to go on briefly after the stop at 10m", took)
				}
			})
		})
	}
}

// The executor holds the only copy of the state, so an outage of the API or its storage delays the
// upload and only a refusal ends it.
func TestSaveState_KeepsTryingUntilStoredOrRefused(t *testing.T) {
	for name, answer := range map[string]int{"no answer": 0, "storage down": http.StatusInternalServerError} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, _ := outage(30*time.Minute, answer)
				warned := 0
				if err := client.SaveState(t.Context(), "run-1", []byte(`{"version":4}`), true, func(error) { warned++ }); err != nil {
					t.Fatalf("SaveState through the outage: %v", err)
				}
				if warned != 1 {
					t.Errorf("warned %d times, want once", warned)
				}
			})
		})
	}
	t.Run("refused", func(t *testing.T) {
		client, calls := outage(time.Hour, http.StatusRequestEntityTooLarge)
		// The upload is refused for good, and so is the request to keep the state: one of each.
		if err := client.SaveState(t.Context(), "run-1", []byte(`{"version":4}`), true, nil); err == nil || *calls != 2 {
			t.Errorf("SaveState = %v after %d calls, want the upload's and the keep's refusal once each", err, *calls)
		}
	})
}

// Another operation on the workspace's state ends on its own, so its refusal is not final. Every
// other conflict is.
func TestSaveState_WaitsWhileTheWorkspaceStateIsBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, calls := NewClient("http://control.example.test", "job-token", "runner-1"), 0
		client.http.Transport = controlRoundTrip(func(request *http.Request) (*http.Response, error) {
			if calls++; calls <= 3 {
				return controlAnswer(request, http.StatusConflict, `{"errors":[{"code":"workspace_state_busy"}]}`), nil
			}
			return controlAnswer(request, http.StatusOK, `{}`), nil
		})
		if err := client.SaveState(t.Context(), "run-1", []byte(`{"version":4}`), true, nil); err != nil || calls != 4 {
			t.Errorf("SaveState = %v after %d calls, want it stored by the fourth", err, calls)
		}
	})
}

// An apply that prints a lot can spend its job's own request budget just before it stores its state. The
// limiter's answer passes, so neither the state nor the outcome is given up over it.
func TestDeliverAndSaveState_WaitOutTheRateLimit(t *testing.T) {
	for name, call := range map[string]func(context.Context, *Client) error{
		"outcome": func(ctx context.Context, c *Client) error {
			return c.Deliver(ctx, "run-1", runnercontract.JobCompleteRequest{Status: "completed"})
		},
		"state": func(ctx context.Context, c *Client) error {
			return c.SaveState(ctx, "run-1", []byte(`{"version":4}`), true, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, calls := outage(3*time.Second, http.StatusTooManyRequests)
				if err := call(t.Context(), client); err != nil || *calls < 2 {
					t.Errorf("gave up with %v after %d calls, want it delivered once the limit passed", err, *calls)
				}
			})
		})
	}
}

// A stopped placement is killed after StopGrace, and OpenTofu can use all of EngineStopGrace. What the
// executor still waits for and sends after that has to fit in the rest, also when a request never gets an
// answer: a state that is not delivered by then is lost.
func TestDeliverAndSaveState_FitTheKillGraceAfterAStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := NewClient("http://control.example.test", "job-token", "runner-1")
		client.http.Transport = controlRoundTrip(func(request *http.Request) (*http.Response, error) {
			<-request.Context().Done()
			return nil, request.Context().Err()
		})
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()
		start, left := time.Now(), runnercontract.StopGrace-runnercontract.EngineStopGrace-orphanPipeWait
		if err := client.SaveState(ctx, "run-1", []byte(`{"version":4}`), true, nil); err == nil {
			t.Error("reported a state stored that never was")
		}
		if err := client.Deliver(ctx, "run-1", runnercontract.JobCompleteRequest{Status: "canceled"}); err == nil {
			t.Error("reported a delivery that never happened")
		}
		if took := time.Since(start) - 90*time.Second; took <= 0 || took >= left {
			t.Errorf("went on for %s after OpenTofu had to be killed, want less than the %s that are left", took, left)
		}
	})
}

// The API answers 200 once the state is stored, so a cut-off body is no reason to store it again.
func TestSaveState_StoredDespiteALostBody(t *testing.T) {
	client, calls := NewClient("http://control.example.test", "job-token", "runner-1"), 0
	client.http.Transport = controlRoundTrip(func(request *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(brokenCompletionBody{}), Request: request}, nil
	})
	if err := client.SaveState(t.Context(), "run-1", []byte(`{"version":4}`), true, nil); err != nil || calls != 1 {
		t.Errorf("SaveState = %v after %d calls, want it stored by the first", err, calls)
	}
}
