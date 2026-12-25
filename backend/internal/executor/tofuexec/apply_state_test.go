// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// applyStub is an engine whose apply runs the shell script in $STUB_RECORD/apply.sh, so a test
// decides what state it leaves and how it exits.
var applyStub = strings.Replace(stubTofu, "apply)\n", "apply)\n  . \"$rec/apply.sh\"\n  exit $?\n", 1)

const priorState = `{"version":4,"serial":1,"lineage":"l"}`

// stateAPI refuses the first uploads it is told to, counts them all and records the order the state and the completion arrive in.
type stateAPI struct {
	*fakeTofuAPI
	mu       sync.Mutex
	refusals []int // answered to the first uploads
	uploads  int
	order    []string
}

func (a *stateAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/state") && r.Method == http.MethodPost:
		a.mu.Lock()
		a.uploads++
		if len(a.refusals) > 0 {
			code := a.refusals[0]
			a.refusals = a.refusals[1:]
			a.mu.Unlock()
			w.WriteHeader(code)
			return
		}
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
func executeApply(t *testing.T, runID, script string, prior bool, refusals ...int) (Result, *stateAPI) {
	t.Helper()
	return executeApplyUntil(t, func(ctx context.Context, _ string) { <-ctx.Done() }, runID, script, prior, refusals...)
}

// executeApplyUntil is executeApply with a job whose placement is stopped, as a driver does, when
// watch returns. watch gets the directory the engine records in.
func executeApplyUntil(t *testing.T, watch func(ctx context.Context, record string), runID, script string, prior bool, refusals ...int) (Result, *stateAPI) {
	t.Helper()
	h := newTofuHarness(t, runID)
	installStub(t, stubTofuVersion, applyStub)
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
	api := &stateAPI{fakeTofuAPI: h.api, refusals: refusals}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	client := executor.NewClient(srv.URL, "placeholder-job-token", "runner-1")
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go func() {
		watch(ctx, h.record)
		stop()
	}()
	return Execute(ctx, client, Job{ID: runID, RunType: "apply"}, Options{Console: io.Discard}), api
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
		"only the emergency file":                    {emergency(newerState), newerState},
		"the emergency file is newer":                {normal(olderState) + emergency(newerState), newerState},
		"the emergency file is older":                {normal(newerState) + emergency(olderState), newerState},
		"the same serial, written last":              {normal(olderState) + emergency(strings.Replace(newerState, `"serial":3`, `"serial":2`, 1)), strings.Replace(newerState, `"serial":3`, `"serial":2`, 1)},
		"the emergency file is empty":                {normal(newerState) + ": > errored.tfstate\n", newerState},
		"the emergency file is cut off":              {normal(newerState) + "printf '{\"version\":4,\"serial\":9,\"line' > errored.tfstate\n", newerState},
		"the emergency file names no serial":         {normal(newerState) + emergency(`{"version":4,"lineage":"l"}`), newerState},
		"the emergency file is a link inside":        {normal(olderState) + "echo '" + strings.Replace(newerState, `"serial":3`, `"serial":2`, 1) + "' > other\nln -s other errored.tfstate\n", olderState},
		"the emergency file is a link out":           {normal(olderState) + "echo '" + newerState + "' > \"$rec/outside\"\nln -s \"$rec/outside\" errored.tfstate\n", olderState},
		"the emergency file is a pipe":               {normal(newerState) + "mkfifo errored.tfstate\n", newerState},
		"the emergency file is a directory":          {normal(newerState) + "mkdir errored.tfstate\n", newerState},
		"the state is a link in the directory":       {"echo '" + newerState + "' > other\nrm terraform.tfstate\nln -s other terraform.tfstate\n", newerState},
		"the state is a link out of it":              {"echo '" + newerState + "' > \"$rec/outside\"\nrm terraform.tfstate\nln -s \"$rec/outside\" terraform.tfstate\n", ""},
		"only an emergency file without serial":      {emergency(`{"version":4,"lineage":"l"}`), ""},
		"a serial that is not a number":              {normal(strings.Replace(newerState, `"serial":3`, `"serial":"3"`, 1)), strings.Replace(newerState, `"serial":3`, `"serial":"3"`, 1)},
		"the state is cut off, emergency good":       {"printf '{\"version\":4' > terraform.tfstate\n" + emergency(newerState), newerState},
		"the emergency file is of another lineage":   {normal(olderState) + emergency(strings.Replace(newerState, `"l"`, `"other"`, 1)), olderState},
		"the state is of another lineage":            {normal(strings.Replace(newerState, `"l"`, `"other"`, 1)), strings.Replace(newerState, `"l"`, `"other"`, 1)},
		"the emergency file is older than the start": {emergency(strings.Replace(newerState, `"serial":3`, `"serial":0`, 1)), ""},
		"both are cut off":                           {"printf '{\"ver' > terraform.tfstate\nprintf '{' > errored.tfstate\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			res, api := executeApply(t, "run-files", tc.script+"return 1\n", true)
			if res.Status != "failed" {
				t.Errorf("status = %q, want failed", res.Status)
			}
			if got := strings.TrimSpace(string(api.state)); got != tc.want {
				t.Errorf("stored state = %q, want %q", got, tc.want)
			}
			if lost := strings.Contains(api.completed.ErrorMessage, "state could not be stored"); lost != (tc.want == "") {
				t.Errorf("error message = %q, want the lost state named exactly when none was stored", api.completed.ErrorMessage)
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
				_, api := executeApply(t, "run-no-lineage", "echo '"+state+"' > terraform.tfstate\nreturn "+exit+"\n", false)
				if got := strings.TrimSpace(string(api.state)); got != state {
					t.Errorf("stored state = %q, want %q", got, state)
				}
				if _, api := executeApply(t, "run-no-lineage", "echo '"+state+"' > errored.tfstate\nreturn 1\n", false); strings.TrimSpace(string(api.state)) != state {
					t.Errorf("stored state = %q, want the emergency state %q", api.state, state)
				}
			})
		}
	}
}

// Serials of two lineages do not compare. On a first apply neither file has a state to continue, and
// the normal one is what OpenTofu saved.
func TestExecute_FirstApplyPrefersTheNormalStateOfTwoLineages(t *testing.T) {
	_, api := executeApply(t, "run-first", "echo '"+olderState+"' > terraform.tfstate\necho '"+strings.Replace(newerState, `"l"`, `"other"`, 1)+"' > errored.tfstate\nreturn 1\n", false)
	if got := strings.TrimSpace(string(api.state)); got != olderState {
		t.Errorf("stored state = %q, want the normal one", got)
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

// Storage that fails for a while delays the end of the apply; it never loses the state.
func TestExecute_StateUploadIsRetriedUntilStored(t *testing.T) {
	res, api := executeApply(t, "run-storage-blip", "echo '{\"version\":4,\"serial\":2,\"lineage\":\"l\"}' > terraform.tfstate\n", true,
		http.StatusInternalServerError, http.StatusServiceUnavailable, http.StatusInternalServerError)
	if res.Status != "completed" || len(api.state) == 0 || api.uploads != 4 {
		t.Errorf("status %q after %d uploads, state %q, want completed once the fourth stored it", res.Status, api.uploads, api.state)
	}
}

// An apply whose container or pod is stopped while storage is failing still stores the state it left,
// before it asks whether it was canceled and before it reports: only the executor has that state.
func TestExecute_ApplyStoppedFromOutsideStoresItsStateFirst(t *testing.T) {
	script := "echo '{\"version\":4,\"serial\":2,\"lineage\":\"l\"}' > terraform.tfstate\ntouch \"$rec/hanging\"\nexec sleep 60\n"
	stopped := func(ctx context.Context, record string) {
		for ctx.Err() == nil {
			if _, err := os.Stat(filepath.Join(record, "hanging")); err == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	res, api := executeApplyUntil(t, stopped, "run-stopped-outside", script, true,
		http.StatusInternalServerError, http.StatusServiceUnavailable)
	if !strings.Contains(string(api.state), `"serial":2`) {
		t.Fatalf("stored state %q after %d uploads, want the one the apply left", api.state, api.uploads)
	}
	if got := strings.Join(api.order, ","); got != "state,complete" {
		t.Errorf("order %q, want the state before the completion", got)
	}
	if res.Status != "failed" || !errors.Is(res.Err, executor.ErrInterrupted) {
		t.Errorf("status %q, error %v, want failed as interrupted", res.Status, res.Err)
	}
}

// An apply whose state the API refuses for good is not a completed apply, and says so.
func TestExecute_ApplyWhoseStateIsRefusedIsNotCompleted(t *testing.T) {
	for name, code := range map[string]int{"too large": http.StatusRequestEntityTooLarge, "stale": http.StatusConflict} {
		t.Run(name, func(t *testing.T) {
			res, api := executeApply(t, "run-refused", "echo '{\"version\":4,\"serial\":2,\"lineage\":\"l\"}' > terraform.tfstate\n", true, code)
			if res.Status != "failed" || api.completed.Status != "failed" || !strings.Contains(api.completed.ErrorMessage, "state could not be stored") {
				t.Errorf("completion = %+v, want a failure naming the state that was not stored", api.completed)
			}
			var log strings.Builder
			for _, o := range api.outputs {
				log.WriteString(o.Output)
			}
			if !strings.Contains(log.String(), "state could not be stored") {
				t.Errorf("run log = %q, want it to name the state that was not stored", log.String())
			}
		})
	}
}

// A successful apply always leaves a state file, so one that left none, or an empty one, is not
// reported completed on state nobody stored.
func TestExecute_SuccessfulApplyWithoutAStateIsNotCompleted(t *testing.T) {
	for name, script := range map[string]string{"missing": "rm -f terraform.tfstate\n", "empty": ": > terraform.tfstate\n"} {
		t.Run(name, func(t *testing.T) {
			if res, api := executeApply(t, "run-no-state", script, true); res.Status != "failed" || api.uploads != 0 {
				t.Errorf("status %q with %d uploads, want failed", res.Status, api.uploads)
			}
		})
	}
}

// A plan whose details cannot be read is not a plan with no changes, which is what the API records
// for a completion without them (#1456).
func TestExecute_PlanWhoseDetailsCannotBeReadFails(t *testing.T) {
	const secret = "sensitive-plan-value"
	for name, tc := range map[string]struct{ runType, show, message string }{
		"plan":         {"plan", "echo 'Error: Failed to read plan' >&2\n  exit 1", "Failed to read plan"},
		"plan-only":    {"plan-only", "echo 'Error: Failed to read plan' >&2\n  exit 1", "Failed to read plan"},
		"plan-destroy": {"plan-destroy", "echo 'Error: Failed to read plan' >&2\n  exit 1", "Failed to read plan"},
		// What it wrote before it failed can hold the plan's sensitive values.
		"fails half way": {"plan", "printf '{\"secret\":\"" + secret + "\"'\n  echo 'Error: interrupted' >&2\n  exit 1", "interrupted"},
		"cut off":        {"plan", "printf '{\"secret\":\"" + secret + "\"'\n  exit 0", "not valid JSON"},
	} {
		t.Run(name, func(t *testing.T) {
			res, api := executePlan(t, "run-unreadable-plan", tc.runType, tc.show)
			if res.Status != "failed" || api.completed == nil || api.completed.Status != "failed" {
				t.Fatalf("result %+v, completion %+v, want a failed plan", res, api.completed)
			}
			if !strings.Contains(api.completed.ErrorMessage, tc.message) {
				t.Errorf("error message = %q, want it to say %q", api.completed.ErrorMessage, tc.message)
			}
			reported := api.completed.ErrorMessage + api.completed.Output + api.completed.PlanJSON
			for _, o := range api.outputs {
				reported += o.Output
			}
			if strings.Contains(reported, secret) {
				t.Error("the plan's content reached the run's error or log")
			}
			if api.plan != nil {
				t.Error("the unreadable plan was uploaded for an apply")
			}
		})
	}
}

// A warning beside the details is not part of them.
func TestExecute_PlanDetailsIgnoreAWarning(t *testing.T) {
	res, api := executePlan(t, "run-plan-warning", "plan", `echo 'Warning: something is deprecated' >&2
  echo '{"resource_changes":[{"address":"null_resource.a","change":{"actions":["create"]}}]}'
  exit 0`)
	if res.Status != "completed" || !api.completed.HasChanges || api.completed.ResourceAdditions != 1 {
		t.Errorf("status %q, completion %+v, want a plan with one addition", res.Status, api.completed)
	}
}

// executePlan runs a plan phase with an engine whose show runs the given shell.
func executePlan(t *testing.T, runID, runType, show string) (Result, *fakeTofuAPI) {
	t.Helper()
	h := newTofuHarness(t, runID)
	installStub(t, stubTofuVersion, strings.Replace(stubTofu, "show)\n", "show)\n  "+show+"\n", 1))
	return h.execute(t, runType), h.api
}
