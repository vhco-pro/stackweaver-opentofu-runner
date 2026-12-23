// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// applyStub is an engine whose apply runs the shell script in $STUB_RECORD/apply.sh, so a test
// decides what state it leaves and how it exits.
var applyStub = strings.Replace(stubTofu, "apply)\n", "apply)\n  . \"$rec/apply.sh\"\n  exit $?\n", 1)

const priorState = `{"version":4,"serial":1}`

// stateAPI counts the state uploads and records the order the state and the completion arrive in.
type stateAPI struct {
	*fakeTofuAPI
	mu      sync.Mutex
	uploads int
	order   []string
}

func (a *stateAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/state") && r.Method == http.MethodPost:
		a.mu.Lock()
		a.uploads++
		a.order = append(a.order, "state")
		a.mu.Unlock()
	case strings.HasSuffix(r.URL.Path, "/complete"):
		a.mu.Lock()
		a.order = append(a.order, "complete")
		a.mu.Unlock()
	}
	a.fakeTofuAPI.ServeHTTP(w, r)
}

// executeApply runs the apply phase with an engine that runs script, from priorState when prior.
func executeApply(t *testing.T, runID, script string, prior bool) (Result, *stateAPI) {
	t.Helper()
	h := newTofuHarness(t, runID)
	versioned := filepath.Join(os.Getenv("HOME"), ".tofu-versions", "tofu-"+stubTofuVersion)
	if err := os.WriteFile(versioned, []byte(applyStub), 0o700); err != nil { //nolint:gosec // G306: the stand-in must be executable
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.record, "apply.sh"), []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	h.api.plan = []byte("saved plan")
	sum := sha256.Sum256(h.api.plan)
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{
		Path: "/api/v2/runner/jobs/" + runID + "/plan", SizeBytes: int64(len(h.api.plan)), SHA256: hex.EncodeToString(sum[:]),
	}
	if prior {
		h.api.artifacts.StateJSON = base64.StdEncoding.EncodeToString([]byte(priorState))
	}
	h.prepare(t)
	api := &stateAPI{fakeTofuAPI: h.api}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	client := executor.NewClient(srv.URL, "placeholder-job-token", "runner-1")
	return Execute(t.Context(), client, Job{ID: runID, RunType: "apply"}, Options{Console: io.Discard}), api
}

// An apply that fails part way has already changed infrastructure, and the state it left is the only
// record of that: it is stored before the failure is reported.
func TestExecute_FailedApplyStoresTheStateItLeft(t *testing.T) {
	const left = `{"version":4,"serial":2,"lineage":"l","resources":["three of four"]}`
	res, api := executeApply(t, "run-partial", "echo '"+left+"' > terraform.tfstate\necho 'Error: creating the fourth' >&2\nreturn 1\n", true)
	if res.Status != "failed" || api.completed == nil || api.completed.Status != "failed" {
		t.Fatalf("result %+v, completion %+v, want a reported failure", res, api.completed)
	}
	if got := strings.TrimSpace(string(api.state)); got != left {
		t.Errorf("stored state = %q, want the state the failed apply left", got)
	}
	if len(api.order) != 2 || api.order[0] != "state" {
		t.Errorf("order = %v, want the state before the completion", api.order)
	}
	if !strings.Contains(api.completed.ErrorMessage, "creating the fourth") {
		t.Errorf("error message = %q, want the engine's own failure", api.completed.ErrorMessage)
	}
}

// An apply that fails before it changes anything leaves the restored state, or none, and stores no
// new version of it.
func TestExecute_FailedApplyThatChangedNothingStoresNoState(t *testing.T) {
	for name, tc := range map[string]struct {
		script string
		prior  bool
	}{
		"restored state untouched": {"return 1\n", true},
		"no state":                 {"return 1\n", false},
		"locked, never written":    {": > terraform.tfstate\nreturn 1\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			res, api := executeApply(t, "run-unchanged", tc.script, tc.prior)
			if res.Status != "failed" || api.uploads != 0 {
				t.Errorf("status %q, %d state uploads, want a failure without one", res.Status, api.uploads)
			}
		})
	}
}

// The two files an apply can leave its state in, as shell for executeApply.
const (
	olderState = `{"version":4,"serial":2,"lineage":"l","resources":["older"]}`
	newerState = `{"version":4,"serial":3,"lineage":"l","resources":["newer"]}`
)

func TestExecute_FailedApplyStoresTheNewestCompleteState(t *testing.T) {
	normal := func(state string) string { return "echo '" + state + "' > terraform.tfstate\n" }
	emergency := func(state string) string { return "echo '" + state + "' > errored.tfstate\n" }
	for name, tc := range map[string]struct {
		script string
		want   string
	}{
		// When OpenTofu cannot save its state it writes the new one to errored.tfstate.
		"only the emergency file":               {emergency(newerState), newerState},
		"the emergency file is newer":           {normal(olderState) + emergency(newerState), newerState},
		"the emergency file is older":           {normal(newerState) + emergency(olderState), newerState},
		"the same serial, written last":         {normal(olderState) + emergency(strings.Replace(newerState, `"serial":3`, `"serial":2`, 1)), strings.Replace(newerState, `"serial":3`, `"serial":2`, 1)},
		"the emergency file is empty":           {normal(newerState) + ": > errored.tfstate\n", newerState},
		"the emergency file is cut off":         {normal(newerState) + "printf '{\"version\":4,\"serial\":9,\"line' > errored.tfstate\n", newerState},
		"the emergency file names no serial":    {normal(newerState) + emergency(`{"version":4,"lineage":"l"}`), newerState},
		"the emergency file is a link out":      {normal(olderState) + "echo '" + newerState + "' > \"$rec/outside\"\nln -s \"$rec/outside\" errored.tfstate\n", olderState},
		"the emergency file is a pipe":          {normal(newerState) + "mkfifo errored.tfstate\n", newerState},
		"the emergency file is a directory":     {normal(newerState) + "mkdir errored.tfstate\n", newerState},
		"the state is a link in the directory":  {"echo '" + newerState + "' > other\nrm terraform.tfstate\nln -s other terraform.tfstate\n", newerState},
		"the state is a link out of it":         {"echo '" + newerState + "' > \"$rec/outside\"\nrm terraform.tfstate\nln -s \"$rec/outside\" terraform.tfstate\n", ""},
		"only an emergency file without serial": {emergency(`{"version":4,"lineage":"l"}`), ""},
		"a serial that is not a number":         {normal(strings.Replace(newerState, `"serial":3`, `"serial":"3"`, 1)), strings.Replace(newerState, `"serial":3`, `"serial":"3"`, 1)},
		"the state is cut off, emergency good":  {"printf '{\"version\":4' > terraform.tfstate\n" + emergency(newerState), newerState},
		"both are cut off":                      {"printf '{\"ver' > terraform.tfstate\nprintf '{' > errored.tfstate\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			res, api := executeApply(t, "run-files", tc.script+"return 1\n", true)
			if res.Status != "failed" {
				t.Errorf("status = %q, want failed", res.Status)
			}
			if got := strings.TrimSpace(string(api.state)); got != tc.want {
				t.Errorf("stored state = %q, want %q", got, tc.want)
			}
		})
	}
}

// The API accepts a state without a lineage, and OpenTofu then keeps writing an empty one. Such a
// workspace stores its states like any other, whatever the apply's outcome.
func TestExecute_StoresAStateWithoutALineage(t *testing.T) {
	for name, state := range map[string]string{
		"empty lineage": `{"version":4,"serial":2,"lineage":"","resources":["new"]}`,
		"no lineage":    `{"version":4,"serial":2,"resources":["new"]}`,
	} {
		for _, exit := range []string{"0", "1"} {
			t.Run(name+", exit "+exit, func(t *testing.T) {
				_, api := executeApply(t, "run-no-lineage", "echo '"+state+"' > terraform.tfstate\nreturn "+exit+"\n", true)
				if got := strings.TrimSpace(string(api.state)); got != state {
					t.Errorf("stored state = %q, want %q", got, state)
				}
				if _, api := executeApply(t, "run-no-lineage", "echo '"+state+"' > errored.tfstate\nreturn 1\n", true); strings.TrimSpace(string(api.state)) != state {
					t.Errorf("stored state = %q, want the emergency state %q", api.state, state)
				}
			})
		}
	}
}

// A successful apply stores its normal state as it is, whatever else it left beside it, and leaves the
// API to judge it.
func TestExecute_SuccessfulApplyStoresItsStateAsItIs(t *testing.T) {
	for name, tc := range map[string]struct{ script, want string }{
		"a newer emergency file beside it": {"echo '" + olderState + "' > terraform.tfstate\necho '" + newerState + "' > errored.tfstate\n", olderState},
		"a serial that is not a number":    {`echo '{"version":4,"serial":"7"}' > terraform.tfstate` + "\n", `{"version":4,"serial":"7"}`},
		"not JSON":                         {"echo 'not a state' > terraform.tfstate\n", "not a state"},
		"unchanged":                        {"\n", priorState},
		"only an emergency file":           {"rm terraform.tfstate\necho '" + newerState + "' > errored.tfstate\n", newerState},
	} {
		t.Run(name, func(t *testing.T) {
			res, api := executeApply(t, "run-success", tc.script, true)
			if got := strings.TrimSpace(string(api.state)); res.Status != "completed" || got != tc.want {
				t.Errorf("status %q, stored state = %q, want %q", res.Status, got, tc.want)
			}
		})
	}
}

// A restored state that cannot be read does not stop the apply. Nothing counts as unchanged then, so a
// failed apply stores what it left.
func TestLeftState_AfterAnUnreadableRestoredState(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, managedStateFile), 0o750); err != nil {
		t.Fatal(err)
	}
	restored := readRestoredState(dir)
	if restored.known {
		t.Fatal("an unreadable state was taken for a missing one")
	}
	if data, err := leftState(dir, restored, false); err == nil || data != nil {
		t.Errorf("left state = %q, %v, want the unreadable file reported", data, err)
	}
	if err := os.Remove(filepath.Join(dir, managedStateFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, managedStateFile), []byte(olderState), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := leftState(dir, restored, false); err != nil || string(data) != olderState {
		t.Errorf("left state = %q, %v, want what the apply left", data, err)
	}
}
