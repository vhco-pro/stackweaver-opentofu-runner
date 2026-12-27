// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// With the guard on, an answering metadata endpoint refuses the job; nothing answering lets it run
// (#933, D5, AC21 on a rootless engine).
func TestGuardRefusesAReachableMetadataEndpoint(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if err := guardAgainst(t.Context(), []string{ln.Addr().String()}); err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Errorf("guard = %v, want the reachable endpoint refused", err)
	}
	closed, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := closed.Addr().String()
	_ = closed.Close()
	if err := guardAgainst(t.Context(), []string{addr}); err != nil {
		t.Errorf("guard = %v, want nothing refused when no endpoint answers", err)
	}
	t.Setenv(EnvNetworkGuard, "")
	if err := GuardNetwork(t.Context()); err != nil {
		t.Errorf("GuardNetwork with the guard off = %v", err)
	}
}

// With the guard on, an executor that runs as root refuses its job.
func TestGuardRefusesRoot(t *testing.T) {
	if err := guardUser(0); err != nil {
		t.Errorf("without the guard: %v", err)
	}
	t.Setenv(EnvUserGuard, "1")
	if err := guardUser(0); err == nil || !strings.Contains(err.Error(), "root") {
		t.Errorf("uid 0 = %v, want it refused", err)
	}
	if err := guardUser(1001); err != nil {
		t.Errorf("uid 1001 = %v, want it to run", err)
	}
}

// Preflight refuses a job that runs as root and reports it failed with the reason.
func TestPreflightRefusesRoot(t *testing.T) {
	t.Setenv(EnvUserGuard, "1")
	geteuid = func() int { return 0 }
	t.Cleanup(func() { geteuid = os.Geteuid })
	var completed runnercontract.JobCompleteRequest
	var output runnercontract.JobOutputRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/complete") {
			_ = json.NewDecoder(r.Body).Decode(&completed)
		}
		if strings.HasSuffix(r.URL.Path, "/output") {
			_ = json.NewDecoder(r.Body).Decode(&output)
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(srv.Close)
	if NewClient(srv.URL, "token", "runner-1").Preflight(t.Context(), "run-1", "apply") {
		t.Error("Preflight let a job run as root")
	}
	if completed.Status != "failed" || !strings.Contains(completed.ErrorMessage, "root") {
		t.Errorf("reported %q %q, want it failed because it runs as root", completed.Status, completed.ErrorMessage)
	}
	lines := strings.SplitN(output.Output, "\n", 4)
	if output.Stream != "apply" || len(lines) != 4 || lines[3] != "Stackweaver: refusing this job: "+completed.ErrorMessage+"\n" {
		t.Errorf("apply log = %q, want the refusal after three header lines", output.Output)
	}
}
