// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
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

// keptFile is one state the API kept.
type keptFile struct{ body, reason, final string }

// stateUpload is one upload of a state as the current one.
type stateUpload struct{ body, final string }

// stateAPI refuses the first uploads it is told to, counts them all and records the order the state and the completion arrive in.
type stateAPI struct {
	*fakeTofuAPI
	mu       sync.Mutex
	refusals []int // answered to the first uploads
	uploads  int
	sent     []stateUpload
	order    []string
	// refusalCode is the error code the refused uploads are answered with, none when empty.
	refusalCode string
	// keepStatus answers the requests to keep a state; 0 refuses them for good.
	keepStatus int
	kept       []byte
	keptHeader http.Header
	keeps      []keptFile // every state it kept, in order
	onUpload   func()     // called for each upload of a state
}

func (a *stateAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/state") && r.Method == http.MethodPost:
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if a.onUpload != nil {
			a.onUpload()
		}
		a.mu.Lock()
		a.uploads++
		a.sent = append(a.sent, stateUpload{strings.TrimSpace(string(body)), r.Header.Get(runnercontract.StateFinalHeader)})
		if len(a.refusals) > 0 {
			code := a.refusals[0]
			a.refusals = a.refusals[1:]
			refusalCode := a.refusalCode
			a.mu.Unlock()
			w.WriteHeader(code)
			if refusalCode != "" {
				_, _ = w.Write([]byte(`{"errors":[{"status":"` + strconv.Itoa(code) + `","code":"` + refusalCode + `","title":"refused"}]}`))
			}
			return
		}
		a.order = append(a.order, "state")
		a.mu.Unlock()
	case strings.HasSuffix(r.URL.Path, "/kept-state") && r.Method == http.MethodPost:
		body, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		status := cmp.Or(a.keepStatus, http.StatusRequestEntityTooLarge)
		if status == http.StatusOK {
			a.kept, a.keptHeader = body, r.Header.Clone()
			a.keeps = append(a.keeps, keptFile{strings.TrimSpace(string(body)), r.Header.Get(runnercontract.KeptStateReasonHeader), r.Header.Get(runnercontract.StateFinalHeader)})
			a.order = append(a.order, "kept")
		}
		a.mu.Unlock()
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(`{"meta":{"id":"kept-1"}}`))
		}
		return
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

// executeRefusedApply is executeApply against an API that refuses the state upload for good with
// code and answers the request to keep the state with keepStatus.
func executeRefusedApply(t *testing.T, runID, script, code string, keepStatus int) (Result, *stateAPI, string) {
	t.Helper()
	return executeApplyAgainst(t, runID, script, &stateAPI{refusals: []int{http.StatusConflict}, refusalCode: code, keepStatus: keepStatus})
}

// executeApplyAgainst runs the apply phase from priorState against api, and returns the run's log too.
func executeApplyAgainst(t *testing.T, runID, script string, api *stateAPI) (Result, *stateAPI, string) {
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
	h.api.artifacts.StateJSON = base64.StdEncoding.EncodeToString([]byte(priorState))
	h.prepare(t)
	api.fakeTofuAPI = h.api
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	client := executor.NewClient(srv.URL, "placeholder-job-token", "runner-1")
	res := Execute(t.Context(), client, Job{ID: runID, RunType: "apply"}, Options{Console: io.Discard})
	var log strings.Builder
	for _, o := range api.outputs {
		log.WriteString(o.Output)
	}
	return res, api, log.String()
}

// A state the API will not make current is kept before the executor reports and before its work
// directory goes, whether the apply failed or succeeded, and the run is reported failed either way:
// the workspace does not show what the apply did. The run's log names the reason.
func TestExecute_ApplyWhoseStateIsRefusedKeepsIt(t *testing.T) {
	const left = `{"version":4,"serial":2,"lineage":"l","resources":["three of four"]}`
	scripts := map[string]string{
		"a failed apply":     "echo '" + left + "' > terraform.tfstate\necho 'Error: creating the fourth' >&2\nreturn 1\n",
		"a successful apply": "echo '" + left + "' > terraform.tfstate\n",
	}
	for name, script := range scripts {
		t.Run(name, func(t *testing.T) {
			res, api, log := executeRefusedApply(t, "run-kept", script, runnercontract.ErrorCodeStateSuperseded, http.StatusOK)
			if res.Status != "failed" || api.completed == nil || api.completed.Status != "failed" {
				t.Fatalf("result %+v, completion %+v, want a reported failure", res, api.completed)
			}
			if got := strings.TrimSpace(string(api.kept)); got != left {
				t.Fatalf("kept state = %q, want the state the apply left", got)
			}
			if api.keptHeader.Get(runnercontract.KeptStateReasonHeader) != runnercontract.ErrorCodeStateSuperseded ||
				api.keptHeader.Get(runnercontract.StateFinalHeader) != "true" {
				t.Errorf("the keep request's headers are %v, want the refusal's code and the final marker", api.keptHeader)
			}
			if len(api.order) != 2 || api.order[0] != "kept" || api.order[1] != "complete" {
				t.Errorf("order = %v, want the state kept before the completion", api.order)
			}
			for _, want := range []string{"kept", runnercontract.ErrorCodeStateSuperseded, "States tab"} {
				if !strings.Contains(log, want) {
					t.Errorf("run log = %q, want it to contain %q", log, want)
				}
				if !strings.Contains(api.completed.ErrorMessage, want) {
					t.Errorf("error message = %q, want it to contain %q", api.completed.ErrorMessage, want)
				}
			}
			if strings.Contains(log, "could not be stored") {
				t.Errorf("run log = %q, want no word of a state that was lost", log)
			}
		})
	}
}

// A state the API takes on neither route is lost with the executor: the run says so and names where
// the only copy was.
func TestExecute_ApplyWhoseStateIsNeitherStoredNorKeptSaysWhereItWas(t *testing.T) {
	res, api, log := executeRefusedApply(t, "run-lost", "echo '{\"version\":4,\"serial\":2,\"lineage\":\"l\"}' > terraform.tfstate\n",
		runnercontract.ErrorCodeStateSuperseded, http.StatusRequestEntityTooLarge)
	if res.Status != "failed" || api.completed == nil || api.completed.Status != "failed" {
		t.Fatalf("result %+v, completion %+v, want a reported failure", res, api.completed)
	}
	for _, want := range []string{"could not be stored or kept", "terraform.tfstate", "work directory"} {
		if !strings.Contains(log, want) {
			t.Errorf("run log = %q, want it to contain %q", log, want)
		}
	}
}

func TestExecute_APICancelKeepsLateOutputAndStateWarning(t *testing.T) {
	const runID = "run-api-cancel"
	const left = `{"version":4,"serial":2,"lineage":"l"}`
	drain, finalReport := logDrainAfterStop, logFinalAfterStop
	logDrainAfterStop, logFinalAfterStop = 200*time.Millisecond, 250*time.Millisecond
	t.Cleanup(func() { logDrainAfterStop, logFinalAfterStop = drain, finalReport })

	h := newTofuHarness(t, runID)
	installStub(t, stubTofuVersion, applyStub)
	// Arm the trap before allowing the API to answer canceled. The last lines and
	// state arrive after both shortened log budgets would have expired.
	script := `finish() {
  sleep 0.5
  echo "null_resource.a: Creation complete after 0s [id=1]"
  printf 'Apply complete! Resources: 1 added, 0 changed, 0 destroyed.\nLast provider line'
  echo '` + left + `' > terraform.tfstate
  exit 1
}
trap finish INT
touch "$rec/hanging"
while :; do sleep 0.1; done
`
	if err := os.WriteFile(filepath.Join(h.record, "apply.sh"), []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	h.api.plan = []byte("saved plan")
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{
		Path: "/api/v2/runner/jobs/" + runID + "/plan", SizeBytes: int64(len(h.api.plan)),
	}
	h.api.artifacts.StateJSON = base64.StdEncoding.EncodeToString([]byte(priorState))
	h.prepare(t)
	api := &stateAPI{
		fakeTofuAPI: h.api, refusals: []int{http.StatusConflict},
		refusalCode: runnercontract.ErrorCodeStateSuperseded, keepStatus: http.StatusOK,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/status") {
			if _, err := os.Stat(filepath.Join(h.record, "hanging")); err == nil {
				_, _ = io.WriteString(w, `{"status":"canceled"}`)
				return
			}
		}
		api.ServeHTTP(w, r)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client := executor.NewClient(srv.URL, "placeholder-job-token", "runner-1")
	res := Execute(ctx, client, Job{ID: runID, RunType: "apply"}, Options{Console: io.Discard, StatusInterval: 100 * time.Millisecond})
	api.mu.Lock()
	defer api.mu.Unlock()
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	if ctx.Err() != nil || res.Status != "canceled" || api.completed == nil || api.completed.Status != "canceled" {
		t.Fatalf("apply status = %q, reported %+v, placement context = %v, want API cancellation", res.Status, api.completed, ctx.Err())
	}
	if got := strings.TrimSpace(string(api.kept)); got != left {
		t.Fatalf("kept state = %q, want %q", got, left)
	}
	var log strings.Builder
	for _, out := range api.outputs {
		log.WriteString(out.Output)
	}
	for _, want := range []string{"Last provider line\nStackweaver:", "Stackweaver kept the state", "States tab"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("run log = %q, want it to contain %q", log.String(), want)
		}
	}
	var final *runnercontract.PhaseState
	if len(api.outputs) != 0 {
		final = api.outputs[len(api.outputs)-1].PhaseState
	}
	if final == nil || final.Summary.Additions != 1 {
		t.Errorf("last output request carried phase state %+v, want one added resource", final)
	}
}

// What an apply left that cannot become the workspace's current state is still the only record of what
// it did: the files are kept before the work directory goes, never read into memory as a whole when
// they are too large, and the run says that they were.
func TestExecute_KeepsTheStateFilesItCannotStore(t *testing.T) {
	size, kept := maxStateBytes, maxKeptBytes
	maxStateBytes, maxKeptBytes = 200, 400
	t.Cleanup(func() { maxStateBytes, maxKeptBytes = size, kept })
	const cutOff = `{"version":4,"serial":9,"line`
	large := `{"version":4,"serial":5,"lineage":"l","resources":["` + strings.Repeat("x", 200) + `"]}`
	other := strings.Replace(newerState, `"l"`, `"other"`, 1)
	write := func(file, state string) string { return "printf '%s' '" + state + "' > " + file + "\n" }
	invalid, superseded, tooLarge := runnercontract.ErrorCodeStateInvalid, runnercontract.ErrorCodeStateSuperseded, runnercontract.ErrorCodeStatePublicationSize
	for name, tc := range map[string]struct {
		script string
		exit   string
		want   []keptFile
		lost   bool
	}{
		"a successful apply whose state is too large": {write("terraform.tfstate", large), "0", []keptFile{{large, tooLarge, "true"}}, false},
		"a failed apply whose state is too large":     {write("terraform.tfstate", large), "1", []keptFile{{large, tooLarge, "true"}}, false},
		"a cut-off emergency state":                   {write("errored.tfstate", cutOff), "1", []keptFile{{cutOff, invalid, "true"}}, false},
		"both files, the emergency state last":        {write("terraform.tfstate", cutOff) + write("errored.tfstate", large), "1", []keptFile{{cutOff, invalid, ""}, {large, tooLarge, "true"}}, false},
		"an emergency state of another lineage":       {write("errored.tfstate", other), "1", []keptFile{{other, superseded, "true"}}, false},
		"a state too large to keep":                   {write("terraform.tfstate", large+large), "1", nil, true},
		"one kept and one that is no file":            {write("terraform.tfstate", cutOff) + "mkfifo errored.tfstate\n", "1", []keptFile{{cutOff, invalid, ""}}, true},
		"one kept and one too large to keep":          {write("terraform.tfstate", large+large) + write("errored.tfstate", cutOff), "1", []keptFile{{cutOff, invalid, ""}}, true},
		"one too large to read":                       {"truncate -s 1T terraform.tfstate\n" + write("errored.tfstate", cutOff), "1", []keptFile{{cutOff, invalid, ""}}, true},
		"a state that was not changed":                {"\n", "1", nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			res, api, log := executeRefusedApply(t, "run-files-kept", tc.script+"return "+tc.exit+"\n", "", http.StatusOK)
			if res.Status != "failed" || api.uploads != 0 {
				t.Errorf("status %q after %d uploads, want a failure without one", res.Status, api.uploads)
			}
			if !slices.Equal(api.keeps, tc.want) {
				t.Errorf("kept %+v, want %+v", api.keeps, tc.want)
			}
			if lost := strings.Contains(log, "could not be stored"); lost != tc.lost {
				t.Errorf("run log = %q, want a lost state named: %t", log, tc.lost)
			}
			if api.completed.StateLost != tc.lost {
				t.Errorf("the completion says a state was lost: %t, want %t", api.completed.StateLost, tc.lost)
			}
			if said := strings.Contains(log, "Stackweaver kept the state"); said != (len(tc.want) > 0 && !tc.lost) {
				t.Errorf("run log = %q, want it to say that the state was kept exactly when all of it was", log)
			}
		})
	}
}

// An apply can leave a state that is stored and beside it a file that cannot be, which may hold what the
// stored one lacks. That file is kept too, and only the last delivery is final, when nothing is missing:
// the API takes no other state of the apply after it.
func TestExecute_KeepsTheFileBesideTheStateItStores(t *testing.T) {
	size, kept := maxStateBytes, maxKeptBytes
	maxStateBytes, maxKeptBytes = 200, 400
	t.Cleanup(func() { maxStateBytes, maxKeptBytes = size, kept })
	const cutOff = `{"version":4,"serial":9,"line`
	large := `{"version":4,"serial":5,"lineage":"l","resources":["` + strings.Repeat("x", 200) + `"]}`
	write := func(file, state string) string { return "printf '%s' '" + state + "' > " + file + "\n" }
	normal := write("terraform.tfstate", newerState)
	invalid, tooLarge := runnercontract.ErrorCodeStateInvalid, runnercontract.ErrorCodeStatePublicationSize
	for name, tc := range map[string]struct {
		script     string
		uploads    []stateUpload // refused with state-superseded, when refuse
		refuse     bool
		keepStatus int
		want       []keptFile
		lost       bool
		says       string
	}{
		"only the state":                     {normal, []stateUpload{{newerState, "true"}}, false, 200, nil, false, ""},
		"a cut-off emergency file":           {normal + write("errored.tfstate", cutOff), []stateUpload{{newerState, ""}}, false, 200, []keptFile{{cutOff, invalid, "true"}}, false, "Stackweaver kept it"},
		"a too large state":                  {write("terraform.tfstate", large) + write("errored.tfstate", newerState), []stateUpload{{newerState, ""}}, false, 200, []keptFile{{large, tooLarge, "true"}}, false, "Stackweaver kept it"},
		"a cut-off file that cannot be kept": {normal + write("errored.tfstate", cutOff), []stateUpload{{newerState, ""}}, false, 413, nil, true, "could not be kept"},
		"a pipe":                             {normal + "mkfifo errored.tfstate\n", []stateUpload{{newerState, ""}}, false, 200, nil, true, "could not be kept"},
		"both have to be kept":               {normal + write("errored.tfstate", cutOff), []stateUpload{{newerState, ""}}, true, 200, []keptFile{{newerState, runnercontract.ErrorCodeStateSuperseded, ""}, {cutOff, invalid, "true"}}, false, "Stackweaver kept the state"},
	} {
		t.Run(name, func(t *testing.T) {
			var refusals []int
			if tc.refuse {
				refusals = []int{http.StatusConflict}
			}
			res, api, log := executeApplyAgainst(t, "run-mixed", tc.script+"return 1\n", &stateAPI{refusals: refusals, refusalCode: runnercontract.ErrorCodeStateSuperseded, keepStatus: tc.keepStatus})
			if res.Status != "failed" || !slices.Equal(api.sent, tc.uploads) {
				t.Errorf("status %q after the uploads %+v, want a failure after %+v", res.Status, api.sent, tc.uploads)
			}
			if !slices.Equal(api.keeps, tc.want) {
				t.Errorf("kept %+v, want %+v", api.keeps, tc.want)
			}
			if api.completed.StateLost != tc.lost {
				t.Errorf("the completion says a state was lost: %t, want %t", api.completed.StateLost, tc.lost)
			}
			if !strings.Contains(log, tc.says) || strings.Contains(log, "state could not be stored") {
				t.Errorf("run log = %q, want %q and no word of the state that was stored", log, tc.says)
			}
		})
	}
}

// The state that can become current does not wait for the file beside it to be read, which can take
// longer than a stopped executor has.
func TestExecute_StoresTheStateBeforeItReadsTheFileBesideIt(t *testing.T) {
	const early, late = `{"version":4,"early`, `{"version":4,"changed during the upload`
	path := filepath.Join(t.TempDir(), "work-directory")
	api := &stateAPI{keepStatus: http.StatusOK, onUpload: func() {
		dir, err := os.ReadFile(path) //nolint:gosec // G304: inside the test's own directory
		if err == nil {
			err = os.WriteFile(filepath.Join(strings.TrimSpace(string(dir)), "errored.tfstate"), []byte(late), 0o600) //nolint:gosec // G703: the run's own work directory
		}
		if err != nil {
			t.Error(err)
		}
	}}
	script := "pwd > '" + path + "'\nprintf '%s' '" + newerState + "' > terraform.tfstate\nprintf '%s' '" + early + "' > errored.tfstate\nreturn 1\n"
	if _, _, log := executeApplyAgainst(t, "run-order", script, api); len(api.keeps) != 1 || api.keeps[0].body != late {
		t.Errorf("kept %+v, want the file as it was after the upload; log %q", api.keeps, log)
	}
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
	if ownLimitSlack == 0 {
		h.api.artifacts.TimeLimitSeconds = 1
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

// An apply whose launcher is gone ends at its run timeout on its own, the way a cancel ends it: OpenTofu is
// asked to stop, and the state it leaves is stored before the end is reported.
func TestExecute_ApplyStopsItselfAtItsTimeLimit(t *testing.T) {
	slack := ownLimitSlack
	ownLimitSlack = 0
	t.Cleanup(func() { ownLimitSlack = slack })
	const left = `{"version":4,"serial":2,"lineage":"l"}`
	script := "trap 'echo '\"'\"'" + left + "'\"'\"' > terraform.tfstate; exit 1' INT\nwhile :; do sleep 0.1; done\n"
	res, api := executeApplyUntil(t, func(ctx context.Context, _ string) { <-ctx.Done() }, "run-own-limit", script, true, http.StatusServiceUnavailable)
	if got := strings.TrimSpace(string(api.state)); got != left {
		t.Errorf("stored state = %q, want the one the apply left", got)
	}
	if got := strings.Join(api.order, ","); got != "state,complete" {
		t.Errorf("order %q, want the state before the completion", got)
	}
	if res.Status != "failed" || !errors.Is(res.Err, errTimeLimit) || !strings.Contains(api.completed.ErrorMessage, errTimeLimit.Error()) {
		t.Errorf("status %q, error %v, want failed by the time limit", res.Status, res.Err)
	}
}

// An OpenTofu that was killed had no chance to write down the resource it was creating. Whatever state it left
// can miss that resource, so the report says so and no delivery is marked final, also when its state arrived.
func TestExecute_KilledApplyMayMissAResource(t *testing.T) {
	grace, slack := stopGrace, ownLimitSlack
	t.Cleanup(func() { stopGrace, ownLimitSlack = grace, slack })
	stopGrace = 200 * time.Millisecond
	const left = `{"version":4,"serial":2,"lineage":"l"}`
	write, ignore := "echo '"+left+"' > terraform.tfstate\n", "trap '' INT\nwhile :; do sleep 0.1; done\n"
	for name, tc := range map[string]struct {
		script  string
		limited bool
		state   string // the state that is delivered
		final   string
		lost    bool
	}{
		"killed at once, state unchanged":             {"kill -KILL $$\n", false, "", "", true},
		"killed at once, some resources in the state": {write + "kill -KILL $$\n", false, left, "", true},
		"ignores the interrupt, state unchanged":      {ignore, true, "", "", true},
		"ignores the interrupt, some in the state":    {write + ignore, true, left, "", true},
		"ends by itself, state unchanged":             {"exit 1\n", false, "", "", false},
		"ends by itself, some in the state":           {write + "exit 1\n", false, left, "true", false},
	} {
		t.Run(name, func(t *testing.T) {
			ownLimitSlack = slack
			if tc.limited {
				ownLimitSlack = 0
			}
			res, api := executeApply(t, "run-killed", tc.script, true)
			if res.Status != "failed" || api.completed == nil || api.completed.StateLost != tc.lost {
				t.Fatalf("status %q, completion %+v; want failed with state_lost %t", res.Status, api.completed, tc.lost)
			}
			var got stateUpload
			if len(api.sent) > 0 {
				got = api.sent[len(api.sent)-1]
			}
			if want := (stateUpload{tc.state, tc.final}); got != want {
				t.Errorf("delivered %+v, want %+v", got, want)
			}
			var log strings.Builder
			for _, o := range api.outputs {
				log.WriteString(o.Output)
			}
			if strings.Contains(log.String(), "OpenTofu was killed") != tc.lost {
				t.Errorf("the log says %q; want it to name the kill: %t", log.String(), tc.lost)
			}
		})
	}
}

// The same with a real OpenTofu that is killed while it creates its first resource.
func TestExecute_RealOpenTofuKilledDuringItsFirstCreate(t *testing.T) {
	tofu, err := exec.LookPath("tofu")
	if err != nil {
		t.Skip("needs OpenTofu on PATH")
	}
	const config = `resource "terraform_data" "first" {
  provisioner "local-exec" { command = "kill -KILL $PPID" }
}`
	script := "mkdir real && cd real || exit 9\ncat > main.tf <<'TF'\n" + config + "\nTF\nunset TF_DATA_DIR\n" + tofu + " init -input=false >/dev/null || exit 9\n" +
		"cp ../terraform.tfstate . 2>/dev/null\nexec " + tofu + " apply -auto-approve -no-color -input=false -state-out=../terraform.tfstate\n"
	for name, prior := range map[string]bool{"on a prior state": true, "on no state": false} {
		t.Run(name, func(t *testing.T) {
			res, api := executeApply(t, "run-real-kill", script, prior)
			if res.Status != "failed" || api.completed == nil || !api.completed.StateLost {
				t.Fatalf("status %q, completion %+v; want failed with the state lost", res.Status, api.completed)
			}
			for _, sent := range api.sent {
				if sent.final != "" {
					t.Errorf("a state was delivered as final: %+v", sent)
				}
			}
			t.Logf("delivered %+v, reported %q", api.sent, api.completed.ErrorMessage)
		})
	}
}
