// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
)

func TestGuardedApplyHandsPreflightOutputToSupervisor(t *testing.T) {
	t.Setenv(executor.EnvUserGuard, "")
	t.Setenv(executor.EnvNetworkGuard, "")
	var mu sync.Mutex
	var outputCount int
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/output") {
			t.Errorf("unexpected API request %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		outputCount++
		mu.Unlock()
	}))
	t.Cleanup(api.Close)
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	socket := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if outputCount != 0 {
			t.Error("the launcher posted preflight output before handing the job to the supervisor")
		}
		mu.Unlock()
		var call struct {
			Notices struct {
				LimitsReport string `json:"limits_report"`
			} `json:"notices"`
		}
		if err := json.NewDecoder(r.Body).Decode(&call); err != nil || call.Notices.LimitsReport != "fixture limits" {
			t.Errorf("the supervisor received notices %+v, %v, want the launcher's limits notice", call.Notices, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(recoveryReply{ExitCode: 0})
	}))
	t.Cleanup(socket.Close)

	saved := installedMutationExecutor
	installedMutationExecutor = &recoverySocket{client: &http.Client{Transport: rewritePreflightSocketURL{target: socket.URL, next: transport}}}
	t.Cleanup(func() { installedMutationExecutor = saved })
	code := execute(t.Context(), driver.Invocation{
		JobID: "run-1234567890123456", RunType: "apply", Token: "reporter", RunnerID: "runner",
		ServerURL: api.URL, LimitsReport: "fixture limits",
	})
	if code != 0 {
		t.Errorf("guarded apply exit = %d, want 0", code)
	}
}

type rewritePreflightSocketURL struct {
	target string
	next   http.RoundTripper
}

func (r rewritePreflightSocketURL) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req.Clone(req.Context())
	out.URL.Scheme = "http"
	out.URL.Host = strings.TrimPrefix(r.target, "http://")
	return r.next.RoundTrip(out)
}
