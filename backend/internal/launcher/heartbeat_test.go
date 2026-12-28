// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestHeartbeatDefaultsMatchTheMonitorRecoveryBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		if DefaultHeartbeatWait != runnercontract.DefaultHeartbeatWait || defaultBackoff.Max != runnercontract.LauncherBackoffMax {
			t.Fatal("launcher defaults differ from the shared recovery-bound inputs")
		}
		client := NewClient("http://control.example.test", "registration")
		called := false
		client.http.Transport = claimRecoveryRoundTrip(func(request *http.Request) (*http.Response, error) {
			called = true
			deadline, bounded := request.Context().Deadline()
			want := time.Now().Add(runnercontract.DefaultHeartbeatWait + runnercontract.HeartbeatRequestOverhead)
			if !bounded || !deadline.Equal(want) {
				t.Errorf("heartbeat deadline = %s, want %s", deadline, want)
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}"))}, nil
		})
		if _, err := client.Heartbeat(t.Context(), runnercontract.HeartbeatRequest{}, DefaultHeartbeatWait, nil); err != nil {
			t.Fatal(err)
		}
		if !called {
			t.Fatal("normal heartbeat entry point did not make a request")
		}
	})
}

// A heartbeat a proxy cuts is polled again at once, with nothing logged, and the offer it would
// have carried arrives on the next one (#933, D3, AC70).
func TestPollRepollsACutConnection(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req runnercontract.HeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.WaitSeconds != 20 {
			t.Errorf("heartbeat wait = %d, want 20", req.WaitSeconds)
		}
		if calls.Add(1) == 1 {
			// The proxy's idle timeout: the connection is closed with no answer.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		_ = json.NewEncoder(w).Encode(runnercontract.HeartbeatResponse{PendingJobs: []runnercontract.PendingJob{{JobID: "run-1"}}})
	}))
	defer srv.Close()

	var logged atomic.Int32
	p := &Poller{Client: NewClient(srv.URL, "registration"), Wait: 20 * time.Second}
	p.Client.Log = func(string, ...any) { logged.Add(1) }
	start := time.Now()
	resp, err := p.Poll(t.Context(), runnercontract.HeartbeatRequest{Status: "online"}, nil)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(resp.PendingJobs) != 1 || resp.PendingJobs[0].JobID != "run-1" {
		t.Fatalf("offers = %+v", resp.PendingJobs)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the re-poll after a cut connection took %s, want it at once", took)
	}
	if logged.Load() != 0 {
		t.Errorf("a single cut connection was logged %d time(s), want none", logged.Load())
	}
}

// An API that keeps failing is polled with backoff and logged, until the launcher stops.
func TestPollBacksOffAFailingAPI(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer srv.Close()
	var logged atomic.Int32
	p := &Poller{Client: NewClient(srv.URL, "registration"), Wait: time.Second}
	p.Client.Log = func(string, ...any) { logged.Add(1) }
	p.Client.backoff = Backoff{Initial: 20 * time.Millisecond, Max: 50 * time.Millisecond}
	ctx, cancel := contextWithTimeout(t, 400*time.Millisecond)
	defer cancel()
	if _, err := p.Poll(ctx, runnercontract.HeartbeatRequest{}, nil); err == nil {
		t.Fatal("Poll returned no error once its context ended")
	}
	if n := calls.Load(); n < 3 || n > 40 {
		t.Errorf("a failing API was polled %d times in 400ms, want a backed-off handful", n)
	}
	if logged.Load() == 0 {
		t.Error("repeated heartbeat failures were never logged")
	}
}
