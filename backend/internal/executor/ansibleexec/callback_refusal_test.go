// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// AC-03: a provisioning callback's job whose host changed gets no artifacts, and nothing is started
// for it (#1647).
func TestExecute_ACallbackWhoseHostChangedStartsNoPlay(t *testing.T) {
	stubs := newJobStubs(t)
	var completed runnercontract.JobCompleteRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/artifacts"):
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"status": "409", "title": "Conflict", "detail": ansible.CallbackHostChanged}}})
		case strings.HasSuffix(r.URL.Path, "/complete"):
			_ = json.NewDecoder(r.Body).Decode(&completed)
		}
	}))
	defer srv.Close()

	res := Execute(t.Context(), executor.NewClient(srv.URL, "token", "runner-1"), Job{ID: testJobID}, Options{WorkRoot: t.TempDir()})
	if res.Status != "failed" || completed.Status != "failed" || !strings.Contains(completed.ErrorMessage, ansible.CallbackHostChanged) {
		t.Errorf("the job ended %q and was reported %q: %q; want failed with %q", res.Status, completed.Status, completed.ErrorMessage, ansible.CallbackHostChanged)
	}
	if ran := stubs.read(t, "cwd"); ran != "" {
		t.Errorf("ansible-playbook ran in %q", ran)
	}
}
