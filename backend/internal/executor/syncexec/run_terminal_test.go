// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The sync executor's answer to a refused artifact handout (#1262, AC-04): a coded refusal ends the
// work item as stopped, without a completion report, so the launcher sends no failed-start report.

package syncexec

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestExecute_RefusedHandoutStopsWithoutReporting(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		code   string
	}{
		{"settled refusal", http.StatusForbidden, runnercontract.ErrorCodeJobTerminal},
		{"token no longer authorizes", http.StatusForbidden, runnercontract.ErrorCodeJobTokenRevoked},
		{"organization deleted", http.StatusNotFound, runnercontract.ErrorCodeJobDeleted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var completions atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/artifacts"):
					w.Header().Set("Content-Type", "application/vnd.api+json")
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(`{"errors":[{"status":"` + http.StatusText(tc.status) + `","code":"` + tc.code + `","detail":"refused"}]}`))
				case strings.HasSuffix(r.URL.Path, "/complete"):
					completions.Add(1)
					w.WriteHeader(http.StatusOK)
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			c := executor.NewClient(srv.URL, "job-token", "runner")
			res := Execute(t.Context(), c, "wi-refused", Options{WorkRoot: t.TempDir()})
			if completions.Load() != 0 {
				t.Errorf("the executor reported a completion after a %d %s refusal", tc.status, tc.code)
			}
			if got := c.ExitCode(res.Status); got != executor.ExitStopped {
				t.Errorf("exit code after a %d %s refusal = %d, want ExitStopped (%d)", tc.status, tc.code, got, executor.ExitStopped)
			}
		})
	}
}
