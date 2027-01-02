// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The OpenTofu executor against a fake control plane (#933, D2): the saved plan travels from the
// plan phase to the apply phase through the API and is applied as it is (AC6), the apply streams
// per-resource phase state (AC8), the job's registry token and the deployment's mirror block reach
// tofu, and an unknown contract version is refused before anything runs (AC72).
//
// The tofu binary is a shell script installed where core/tofu looks for a versioned binary. It
// writes a plan file whose content names the run, applies only a plan file it is given and records
// what it was handed.

package tofuexec

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/tofu"
)

const stubTofuVersion = "0.0.0-executetest"

// stubTofu is the stand-in engine. $STUB_RECORD is where it records; a file named "stale" there
// makes apply refuse the saved plan the way OpenTofu does when the state moved.
const stubTofu = `#!/bin/sh
rec="$STUB_RECORD"
sub="$1"
echo "$@" >> "$rec/calls"
env > "$rec/$sub.env"
[ -f "$rec/$sub-stderr" ] && cat "$rec/$sub-stderr" >&2
[ -f "$rec/$sub-stdout" ] && cat "$rec/$sub-stdout"
[ -f "$rec/$sub-fails" ] && exit 1
case "$sub" in
version)
  echo '{"terraform_version":"0.0.0-executetest"}' ;;
init)
  printf '%s\n' '{"backend":{"type":"local","config":{"path":null,"workspace_dir":null}}}' > "$TF_DATA_DIR/terraform.tfstate"
  if [ -f "$rec/large-module" ]; then
    mkdir -p "$TF_DATA_DIR/modules/m"
    truncate -s 65M "$TF_DATA_DIR/modules/m/unused-a" "$TF_DATA_DIR/modules/m/unused-b" || exit 1
  fi
  if [ -f "$rec/module-links" ]; then
    mkdir -p "$TF_DATA_DIR/modules/m"
    touch "$TF_DATA_DIR/modules/m/main.tf"
    i=10
    while [ "$i" -lt 55 ]; do
      ln -s main.tf "$TF_DATA_DIR/modules/m/shared-$i.tf"
      i=$((i + 1))
    done
  fi
  if [ -n "$TF_CLI_CONFIG_FILE" ]; then
    cp "$TF_CLI_CONFIG_FILE" "$rec/tofurc"
    p=$(sed -n 's/^ *path *= *"\(.*\)"$/\1/p' "$TF_CLI_CONFIG_FILE")
    [ -n "$p" ] && (cd "$p" && find . -type f | sort > "$rec/fsmirror")
  fi
  [ -f .terraform.lock.hcl ] && cp .terraform.lock.hcl "$rec/init_lock"
  if [ -f "$rec/initfails" ]; then
    echo "Error: Error accessing remote module registry" >&2
    echo "error looking up module versions: 401 Unauthorized." >&2
    exit 1
  fi
  echo "OpenTofu has been successfully initialized!" ;;
plan)
  if [ -f "$rec/quiet-output" ]; then
    printf 'Waiting for a resource\nUnterminated output'
    touch "$rec/printed"
    exec sleep 60
  fi
  if [ -f "$rec/killed-output" ]; then
    printf 'Creating a resource\nInterrupted resource output'
    kill -KILL "$$"
  fi
  if [ -f "$rec/burst-output" ]; then
    i=0
    while [ "$i" -lt 4096 ]; do
      printf 'Engine output while the log API is stalled, line %04d\n' "$i"
      i=$((i + 1))
      if [ "$i" -eq 100 ]; then
        while [ ! -f "$rec/sending" ]; do sleep 0.01; done
      fi
    done
    touch "$rec/printed"
    exit 1
  fi
  [ -f "$rec/hang" ] && { touch "$rec/hanging"; exec sleep 60; }
  [ -f "$rec/leave" ] && sleep "$(cat "$rec/leave")" >/dev/null 2>&1 &
  for a in "$@"; do case "$a" in -out=*) out="${a#-out=}" ;; -var-file=*) cp "${a#-var-file=}" "$rec/varfile" ;; esac; done
  echo "saved-plan-for-$STUB_RUN" > "$out"
  echo "  # null_resource.a will be created"
  echo "Plan: 1 to add, 0 to change, 0 to destroy."
  ;;
show)
  [ -f "$rec/show-stdout" ] && exit 0
  echo '{"resource_changes":[{"address":"null_resource.a","change":{"actions":["create"]}}]}'
  ;;
apply)
  for a in "$@"; do last="$a"; done
  if [ -f "$rec/stale" ]; then
    echo "Error: Saved plan is stale" >&2
    echo "The given plan file can no longer be applied because the state was changed by another operation after the plan was created." >&2
    exit 1
  fi
  cat "$last" > "$rec/applied_plan" 2>/dev/null
  echo "null_resource.a: Creating..."
  echo "null_resource.a: Creation complete after 0s [id=1]"
  echo ""
  echo "Apply complete! Resources: 1 added, 0 changed, 0 destroyed."
  if [ -f "$rec/state" ]; then cat "$rec/state" > terraform.tfstate; else echo '{"version":4,"serial":2}' > terraform.tfstate; fi
  ;;
esac
exit 0
`

// fakeTofuAPI is the slice of the runner control plane an OpenTofu job touches.
type fakeTofuAPI struct {
	admissionInputs       *runnercontract.MutationAdmissionReceipt
	checkpointUploaded    bool
	checkpointKey         ed25519.PublicKey
	checkpointHold        string
	checkpointPreparation string
	mu                    sync.Mutex
	artifacts             runnercontract.TofuArtifacts
	plan                  []byte // stored by POST /plan, served by GET /plan
	planInvocation        string
	planEngine            string
	planModules           []byte
	outputs               []runnercontract.JobOutputRequest
	state                 []byte
	completed             *runnercontract.JobCompleteRequest
	planGets              int
}

func (f *fakeTofuAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.HasSuffix(r.URL.Path, "/artifacts"):
		if err := json.NewEncoder(w).Encode(f.artifacts); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	case strings.HasSuffix(r.URL.Path, "/plan") && r.Method == http.MethodPost:
		f.plan, _ = io.ReadAll(r.Body)
		f.planInvocation = r.Header.Get(runnercontract.PlanInvocationHeader)
		f.planEngine = r.Header.Get(runnercontract.PlanEngineHeader)
		_, _ = w.Write([]byte(`{"status":"stored"}`))
	case strings.HasSuffix(r.URL.Path, "/plan"):
		f.planGets++
		if f.plan == nil {
			http.Error(w, `{"errors":[{"status":"404","title":"No saved plan for this run"}]}`, http.StatusNotFound)
			return
		}
		_, _ = w.Write(f.plan)
	case strings.HasSuffix(r.URL.Path, "/plan-modules") && r.Method == http.MethodPost:
		f.planModules, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"status":"stored"}`))
	case strings.HasSuffix(r.URL.Path, "/plan-modules"):
		_, _ = w.Write(f.planModules)
	case strings.HasSuffix(r.URL.Path, "/admit-mutation"):
		var request runnercontract.MutationAdmissionRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		proof, ok := request.Verify(f.checkpointKey)
		if !ok || (f.admissionInputs == nil && !slices.Equal(proof.EphemeralVariables, []string{"credential"})) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		f.checkpointHold = proof.HoldID
		f.checkpointPreparation = sum(request.Preparation)
		receipt := runnercontract.MutationAdmissionReceipt{Variables: map[string]string{"credential": "current"}}
		if f.admissionInputs != nil {
			receipt = *f.admissionInputs
		}
		receipt.HoldID, receipt.PreparationSHA256 = proof.HoldID, sum(request.Preparation)
		receipt.ExecutionDeadline, receipt.ReportDeadline = proof.ExecutionDeadline, proof.ReportDeadline
		//nolint:errchkjson // a test fake's answer
		_ = json.NewEncoder(w).Encode(runnercontract.MutationAdmissionResponse{Meta: receipt})
	case strings.HasSuffix(r.URL.Path, "/output"):
		var req runnercontract.JobOutputRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.outputs = append(f.outputs, req)
	case strings.HasSuffix(r.URL.Path, "/empty-state") && r.Method == http.MethodGet:
		w.WriteHeader(http.StatusOK)
	case strings.HasSuffix(r.URL.Path, "/state") && r.Method == http.MethodGet:
		http.Error(w, "state blob is unavailable", http.StatusNotFound)
	case strings.HasSuffix(r.URL.Path, "/state"):
		f.state, _ = io.ReadAll(r.Body)
		if f.checkpointKey != nil {
			proof, ok := runnercontract.VerifyStateCheckpoint(r.Header.Get(runnercontract.StateCheckpointHeader), f.checkpointKey)
			if !ok || proof.HoldID != f.checkpointHold || proof.PreparationSHA256 != f.checkpointPreparation ||
				proof.SHA256 != sum(f.state) || proof.SizeBytes != int64(len(f.state)) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f.checkpointUploaded = true
			//nolint:errchkjson // a test fake's answer
			_ = json.NewEncoder(w).Encode(map[string]runnercontract.StatePublicationReceipt{"meta": {
				PublicationID: uuid.NewString(), VersionID: "sv-engine", Version: 1, SHA256: proof.SHA256, SizeBytes: proof.SizeBytes,
			}})
		}
	case strings.HasSuffix(r.URL.Path, "/complete"):
		var req runnercontract.JobCompleteRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.completed = &req
	case strings.HasSuffix(r.URL.Path, "/status"):
		_, _ = w.Write([]byte(`{"status":"running"}`))
	}
}

// configTarball is a one-file configuration, base64-encoded as the artifacts carry it.
func configTarball(t *testing.T) string {
	t.Helper()
	return configFileTarball(t, "main.tf", "resource \"null_resource\" \"a\" {}\n")
}

func configFileTarball(t *testing.T, name, content string, links ...tar.Header) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte(content)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	for _, link := range links {
		if err := tw.WriteHeader(&link); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// tofuHarness installs the stand-in engine and a fake API for one test.
type tofuHarness struct {
	api    *fakeTofuAPI
	client *executor.Client
	record string
}

func newTofuHarness(t *testing.T, runID string) *tofuHarness {
	t.Helper()
	home, record := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("STUB_RECORD", record)
	t.Setenv("STUB_RUN", runID)
	installStub(t, stubTofuVersion, stubTofu)
	h := startTofuHarness(t, runnercontract.TofuArtifacts{
		JobID: runID, ContractVersion: runnercontract.Version, TofuVersion: stubTofuVersion, ConfigTarball: configTarball(t),
	})
	h.record = record
	return h
}

func startTofuHarness(t *testing.T, artifacts runnercontract.TofuArtifacts) *tofuHarness {
	t.Helper()
	api := &fakeTofuAPI{artifacts: artifacts}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	return &tofuHarness{api: api, client: executor.NewClient(srv.URL, "placeholder-job-token", "runner-1")}
}

// prepare passes the stand-in its recording environment and bounds installed stubs to the test.
func (h *tofuHarness) prepare(t *testing.T) {
	t.Helper()
	if h.api.artifacts.EnvironmentVars == nil {
		h.api.artifacts.EnvironmentVars = map[string]string{}
	}
	h.api.artifacts.EnvironmentVars["STUB_RECORD"] = os.Getenv("STUB_RECORD")
	h.api.artifacts.EnvironmentVars["STUB_RUN"] = os.Getenv("STUB_RUN")
	// The real installer prefers its global path when CI can write there. Keep
	// a downloaded test stub within this test's lifetime, just like its HOME.
	path := tofu.VersionedPath(h.api.artifacts.TofuVersion)
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		t.Cleanup(func() {
			info, err := os.Lstat(path)
			if os.IsNotExist(err) {
				return
			}
			if err != nil {
				t.Errorf("inspect installed test stub: %v", err)
				return
			}
			data, err := os.ReadFile(path) //nolint:gosec // G304: the known versioned test installation
			if err != nil || !info.Mode().IsRegular() || !bytes.Equal(data, []byte(stubTofu)) {
				t.Errorf("preserving unexpected file at test installation %s", path)
				return
			}
			if err := os.Remove(path); err != nil {
				t.Errorf("remove installed test stub: %v", err)
			}
		})
	} else if err != nil {
		t.Fatalf("inspect existing engine installation: %v", err)
	}
}

func (h *tofuHarness) execute(t *testing.T, runType string) Result {
	t.Helper()
	h.prepare(t)
	return Execute(t.Context(), h.client, Job{ID: h.api.artifacts.JobID, RunType: runType}, Options{Console: io.Discard})
}

func (h *tofuHarness) read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.record, name)) //nolint:gosec // G304: a file this test's stand-in wrote
	if err != nil {
		return ""
	}
	return string(data)
}

// The plan phase uploads its saved plan and the apply phase applies exactly those bytes, with no
// second plan (AC6).
func TestExecute_AppliesTheSavedPlanOfThePlanPhase(t *testing.T) {
	h := newTofuHarness(t, "run-saved-plan")

	if res := h.execute(t, "plan"); res.Status != "completed" {
		t.Fatalf("plan = %+v", res)
	}
	if want := "saved-plan-for-run-saved-plan\n"; string(h.api.plan) != want {
		t.Fatalf("uploaded plan = %q, want the plan phase's tfplan %q", h.api.plan, want)
	}

	if got, want := h.api.planEngine, sum([]byte(stubTofu)); got != want {
		t.Errorf("plan engine digest = %q, want %q", got, want)
	}
	if got, want := h.api.planInvocation, managedInvocationFingerprint(stubTofuVersion); got != want {
		t.Errorf("plan invocation digest = %q, want %q", got, want)
	}

	// The API now serves the apply phase with the plan descriptor.
	sum := sha256.Sum256(h.api.plan)
	h.api.artifacts.StateInput = &runnercontract.PlanStateDescriptor{}
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{
		Path: "/api/v2/runner/jobs/run-saved-plan/plan", SizeBytes: int64(len(h.api.plan)), SHA256: hex.EncodeToString(sum[:]),
		StateInput: h.api.artifacts.StateInput, InvocationSHA256: h.api.planInvocation, EngineSHA256: h.api.planEngine,
	}
	if err := os.WriteFile(filepath.Join(h.record, "calls"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res := h.execute(t, "apply")
	if res.Status != "completed" {
		t.Fatalf("apply = %+v", res)
	}
	if got := h.read(t, "applied_plan"); got != "saved-plan-for-run-saved-plan\n" {
		t.Errorf("applied plan = %q, want the plan phase's bytes", got)
	}
	calls := h.read(t, "calls")
	if strings.Contains(calls, "plan ") {
		t.Errorf("the apply phase planned again: %q", calls)
	}
	var applyLine string
	for line := range strings.SplitSeq(calls, "\n") {
		if strings.HasPrefix(line, "apply") {
			applyLine = line
		}
	}
	if !strings.HasSuffix(applyLine, "/tfplan") || strings.Contains(applyLine, "-auto-approve") {
		t.Errorf("apply invocation = %q, want `apply ... <secret dir>/tfplan`", applyLine)
	}
	if string(h.api.state) == "" {
		t.Error("the apply phase uploaded no state")
	}
}

func TestExecute_PlanSummarizesSkippedModuleLinks(t *testing.T) {
	h := newTofuHarness(t, "run-module-links")
	writeTree(t, h.record, map[string]string{"module-links": ""})
	if res := h.execute(t, "plan"); res.Status != "completed" {
		t.Fatalf("plan = %+v", res)
	}
	var warnings []string
	for _, req := range h.api.outputs {
		if req.Stream == "plan" && strings.Contains(req.Output, "symbolic link") {
			warnings = append(warnings, req.Output)
		}
	}
	if len(warnings) != 1 {
		t.Fatalf("got %d plan output requests about skipped links, want 1", len(warnings))
	}
	warning := warnings[0]
	if !strings.Contains(warning, "45 total") || !strings.Contains(warning, `"modules/m/shared-10.tf"`) ||
		strings.Count(warning, `"modules/m/shared-`) != 5 || strings.Count(warning, "\n") != 1 {
		t.Errorf("warning = %q, want the total of 45 and five quoted paths on one line", warning)
	}
}

// A plan-only run is never applied, so it uploads no saved plan.
func TestExecute_PlanOnlyUploadsNoSavedPlan(t *testing.T) {
	h := newTofuHarness(t, "run-plan-only")
	if res := h.execute(t, "plan-only"); res.Status != "completed" {
		t.Fatalf("plan-only = %+v", res)
	}
	if h.api.plan != nil {
		t.Errorf("a plan-only run uploaded a saved plan (%q)", h.api.plan)
	}
}

func TestExecute_NonApplyablePlanSkipsLargeModules(t *testing.T) {
	for _, tc := range []struct {
		name      string
		operation models.RunOperation
	}{
		{"plan only", models.RunOperationPlanOnly},
		{"speculative destroy", models.RunOperationDestroy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTofuHarness(t, "run-large-module-preview")
			h.api.artifacts.PlanOnly = true
			writeTree(t, h.record, map[string]string{"large-module": ""})
			runType := runnercontract.ExecutableRunType(tc.operation, "plan")
			if res := h.execute(t, runType); res.Status != "completed" {
				t.Fatalf("%s = %s: %v", runType, res.Status, res.Err)
			}
			if tc.operation == models.RunOperationDestroy && !strings.Contains(h.read(t, "calls"), "plan -destroy") {
				t.Error("the destroy preview did not plan a destroy")
			}
			if h.api.plan != nil || h.api.planModules != nil {
				t.Error("the preview uploaded apply artifacts")
			}
			if h.api.completed == nil || h.api.completed.ResourceAdditions != 1 {
				t.Error("the preview did not publish its plan result")
			}
		})
	}
}

func TestExecute_PlanRunsInAutomation(t *testing.T) {
	t.Setenv("TF_IN_AUTOMATION", "operator-value")
	h := newTofuHarness(t, "run-automation")
	h.api.artifacts.EnvironmentVars = map[string]string{"TF_IN_AUTOMATION": ""}
	if res := h.execute(t, "plan-only"); res.Status != "completed" {
		t.Fatalf("plan-only = %+v", res)
	}
	_, rest, _ := strings.Cut("\n"+h.read(t, "plan.env"), "\nTF_IN_AUTOMATION=")
	got, _, _ := strings.Cut(rest, "\n")
	if got != "1" {
		t.Errorf("plan TF_IN_AUTOMATION = %q, want %q", got, "1")
	}
}

func TestExecute_RefusesUnreadableDeclaredState(t *testing.T) {
	tests := []struct {
		name  string
		state string
		blob  *runnercontract.BlobRef
	}{
		{name: "invalid inline state", state: "invalid base64!"},
		{name: "missing state blob", blob: &runnercontract.BlobRef{Path: "/state"}},
		{name: "empty inline state", state: "\n"},
		{name: "empty state blob", blob: &runnercontract.BlobRef{Path: "/empty-state"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTofuHarness(t, "run-unreadable-state")
			h.api.artifacts.StateJSON = tt.state
			h.api.artifacts.StateBlob = tt.blob
			res := h.execute(t, "plan-only")
			if res.Status != "failed" || !strings.Contains(errString(res.Err), "restoring the workspace state") {
				t.Errorf("unreadable state: status %q, error %v", res.Status, res.Err)
			}
			if calls := h.read(t, "calls"); calls != "" {
				t.Errorf("OpenTofu ran %q without the declared state", calls)
			}
		})
	}
}

// An apply phase without a saved plan fails instead of planning again: a re-plan would apply
// something nobody reviewed (AC6).
func TestExecute_ApplyWithoutASavedPlanFails(t *testing.T) {
	h := newTofuHarness(t, "run-no-plan")
	res := h.execute(t, "apply")
	if res.Status != "failed" || !strings.Contains(res.Output+errString(res.Err), "saved plan") {
		t.Errorf("apply without a plan = %+v, want failed naming the missing saved plan", res)
	}
	if calls := h.read(t, "calls"); strings.Contains(calls, "apply") || strings.Contains(calls, "plan") {
		t.Errorf("tofu ran %q, want neither a plan nor an apply", calls)
	}
}

// The command line shows a run's phase log and nothing else, so a run that ends before its plan or
// apply starts says why there, once.
func TestExecute_AFailureBeforeTheOperationIsInTheLog(t *testing.T) {
	tests := []struct {
		name, runType, want string
		opening             string // what the log starts with
		arrange             func(t *testing.T, h *tofuHarness)
	}{
		{
			name: "init of a plan", runType: "plan-only", want: "error looking up module versions: 401 Unauthorized.",
			arrange: func(t *testing.T, h *tofuHarness) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(h.record, "initfails"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "unreadable state", runType: "plan-only", want: "Error: restoring the workspace state",
			arrange: func(_ *testing.T, h *tofuHarness) { h.api.artifacts.StateJSON = "invalid base64!" },
		},
		{
			// Command lines skip the first three lines of an apply log.
			name: "apply without a saved plan", runType: "apply", want: "Error: the run has no saved plan", opening: "Stackweaver apply\n\n",
			arrange: func(*testing.T, *tofuHarness) {},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTofuHarness(t, "run-early-failure")
			tt.arrange(t, h)
			res := h.execute(t, tt.runType)
			phase := "plan"
			if tt.runType == "apply" {
				phase = "apply"
			}
			var log strings.Builder
			for _, o := range h.api.outputs {
				if o.Stream != phase {
					t.Errorf("output went to the %q log, want %q", o.Stream, phase)
				}
				log.WriteString(o.Output)
			}
			if res.Status != "failed" || strings.Count(log.String(), tt.want) != 1 {
				t.Errorf("status %q, log %q, want failed and %q once", res.Status, log.String(), tt.want)
			}
			if _, rest, found := strings.Cut(log.String(), tt.opening); !found || !strings.Contains(rest, tt.want) {
				t.Errorf("log %q does not name the failure after its opening %q", log.String(), tt.opening)
			}
			if strings.Contains(log.String(), "exit status") {
				t.Errorf("log %q adds the exit status to OpenTofu's own error", log.String())
			}
		})
	}
}

// A saved plan the state moved past is refused by tofu, and the run fails with tofu's message
// (AC6), never a silent re-plan.
func TestExecute_StaleSavedPlanFailsTheApply(t *testing.T) {
	for _, kind := range []string{"apply", "apply-destroy"} {
		t.Run(kind, func(t *testing.T) {
			checkStaleSavedPlan(t, kind, "")
		})
	}
	t.Run("with limits notice", func(t *testing.T) {
		checkStaleSavedPlan(t, "apply", "resource limits not enforced by this driver or engine: memory=1Gi")
	})
}

func checkStaleSavedPlan(t *testing.T, kind, notice string) {
	t.Helper()
	h := newTofuHarness(t, "run-stale")
	h.api.plan = []byte("saved-plan-for-run-stale\n")
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{Path: "/api/v2/runner/jobs/run-stale/plan", SizeBytes: int64(len(h.api.plan))}
	if err := os.WriteFile(filepath.Join(h.record, "stale"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if notice != "" {
		t.Setenv(executor.EnvNetworkGuard, "")
		t.Setenv(executor.EnvUserGuard, "")
		t.Setenv(executor.EnvPlaced, "")
		h.client.SetLimitsReport(notice)
		if !h.client.Preflight(t.Context(), "run-stale", "apply") {
			t.Fatal("preflight refused the apply")
		}
	}
	res := h.execute(t, kind)
	if res.Status != "failed" {
		t.Fatalf("stale apply = %+v, want failed", res)
	}
	// Terraform and OpenTofu skip three lines before displaying the apply log.
	log := runLog(h)
	lines := strings.SplitN(log, "\n", 4)
	if notice != "" {
		if len(lines) != 4 || !strings.HasPrefix(lines[3], "Stackweaver: "+notice+"\n") ||
			strings.Count(log, "Stackweaver apply\n") != 1 || !strings.Contains(lines[3], "Error: Saved plan is stale\n") {
			t.Errorf("apply log = %q, want one header followed by the limits notice and stale-plan error", log)
		}
	} else if len(lines) != 4 || !strings.HasPrefix(lines[0], "OpenTofu "+stubTofuVersion+" from ") || !strings.HasPrefix(lines[3], "Error: Saved plan is stale\n") {
		t.Errorf("apply log = %q, want the stale-plan error immediately after the three-line header", log)
	}
	for _, output := range h.api.outputs {
		if output.Stream != "apply" {
			t.Errorf("output stream = %q, want apply", output.Stream)
		}
	}
	if h.api.completed == nil || !strings.Contains(h.api.completed.ErrorMessage+h.api.completed.Output, "Saved plan is stale") {
		t.Errorf("completion = %+v, want tofu's stale-plan message", h.api.completed)
	}
	if strings.Contains(h.read(t, "calls"), "plan ") {
		t.Error("a stale saved plan was answered with a re-plan")
	}
}

func TestExecute_RefusesChangedSavedPlanOrStateBeforeApply(t *testing.T) {
	for _, change := range []string{"plan", "state", "invocation"} {
		t.Run(change, func(t *testing.T) {
			h := newTofuHarness(t, "run-bound-plan")
			plannedState := []byte(`{"version":4,"serial":1,"lineage":"same","outputs":{}}`)
			stateDigest := sha256.Sum256(plannedState)
			input := &runnercontract.PlanStateDescriptor{Generation: 1, VersionID: "sv-test", SHA256: hex.EncodeToString(stateDigest[:])}
			h.api.artifacts.StateInput = input
			h.api.artifacts.StateJSON = base64.StdEncoding.EncodeToString(plannedState)
			if res := h.execute(t, "plan"); res.Status != "completed" {
				t.Fatalf("planning bound state: %+v", res)
			}
			planDigest := sha256.Sum256(h.api.plan)
			h.api.artifacts.Plan = &runnercontract.PlanDescriptor{
				Path: "/api/v2/runner/jobs/run-bound-plan/plan", SizeBytes: int64(len(h.api.plan)), SHA256: hex.EncodeToString(planDigest[:]),
				StateInput: input, InvocationSHA256: h.api.planInvocation, EngineSHA256: h.api.planEngine,
			}
			switch change {
			case "plan":
				h.api.plan[0] ^= 1
			case "state":
				h.api.artifacts.StateJSON = base64.StdEncoding.EncodeToString(
					[]byte(`{"version":4,"serial":1,"lineage":"same","outputs":{"x":{"value":"different"}}}`),
				)
			case "invocation":
				h.api.artifacts.Plan.InvocationSHA256 = strings.Repeat("f", sha256.Size*2)
			}
			if res := h.execute(t, "apply"); res.Status != "failed" {
				t.Fatalf("applying with different %s bytes: %+v", change, res)
			}
			if calls := h.read(t, "calls"); strings.Contains(calls, "apply") {
				t.Fatalf("the executor started apply with different %s bytes: %q", change, calls)
			}
		})
	}
}

func TestExecute_RefusesConflictingEngineSettings(t *testing.T) {
	tests := []struct {
		name        string
		file        string
		config      string
		environment map[string]string
	}{
		{
			name:        "workspace CLI argument override",
			environment: map[string]string{"TF_CLI_ARGS_plan": "-state=another.tfstate"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTofuHarness(t, "run-managed-invocation")
			if tt.file != "" {
				h.api.artifacts.ConfigTarball = configFileTarball(t, tt.file, tt.config)
			}
			if tt.environment != nil {
				h.api.artifacts.EnvironmentVars = tt.environment
			}
			if res := h.execute(t, "plan"); res.Status != "failed" {
				t.Fatalf("planning with conflicting engine settings: %+v", res)
			}
			calls, err := os.ReadFile(filepath.Join(h.record, "calls"))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if strings.Contains(string(calls), "init") || strings.Contains(string(calls), "plan") {
				t.Fatalf("the executor used conflicting engine settings: %q", calls)
			}
		})
	}
}

// The apply streams per-resource phase state the API stores as RunPhaseState (AC8): the planned
// resources from the saved plan, completed as the engine reports them.
func TestExecute_StreamsPhaseState(t *testing.T) {
	h := newTofuHarness(t, "run-phase-state")
	h.api.plan = []byte("saved-plan-for-run-phase-state\n")
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{Path: "/api/v2/runner/jobs/run-phase-state/plan", SizeBytes: int64(len(h.api.plan))}
	if res := h.execute(t, "apply"); res.Status != "completed" {
		t.Fatalf("apply = %+v", res)
	}
	var last *runnercontract.PhaseState
	for _, o := range h.api.outputs {
		if o.PhaseState != nil {
			last = o.PhaseState
		}
	}
	if last == nil {
		t.Fatal("no output carried phase state")
	}
	if last.Phase != "apply" || len(last.Resources) != 1 || last.Resources[0].Address != "null_resource.a" {
		t.Fatalf("final phase state = %+v, want the apply of null_resource.a", last)
	}
	if last.Summary.Additions != 1 {
		t.Errorf("summary = %+v, want one added", last.Summary)
	}
}

func TestExecute_ApplyPublishesStateWhileLogRequestWaits(t *testing.T) {
	const runID = "run-state-before-log"
	h := newTofuHarness(t, runID)
	h.prepare(t)
	h.api.plan = []byte("saved-plan-for-" + runID + "\n")
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{
		Path: "/api/v2/runner/jobs/" + runID + "/plan", SizeBytes: int64(len(h.api.plan)),
	}

	release := make(chan struct{})
	stateStored := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/output") {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			if bytes.Contains(body, []byte("Apply complete!")) {
				<-release
			}
		}
		h.api.ServeHTTP(w, r)
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/state") {
			close(stateStored)
		}
	}))
	defer srv.Close()
	client := executor.NewClient(srv.URL, "placeholder-job-token", "runner-1")
	done := make(chan Result, 1)
	go func() {
		done <- Execute(t.Context(), client, Job{ID: runID, RunType: "apply"}, Options{Console: io.Discard})
	}()

	select {
	case <-stateStored:
	case <-time.After(2 * time.Second):
		t.Error("workspace state upload waited for the apply log request")
	}
	close(release)
	if res := <-done; res.Status != "completed" {
		t.Fatalf("apply = %+v, want completed", res)
	}
}

func TestExecute_ApplyCompletesWhenStoppedDuringStateUpload(t *testing.T) {
	const runID = "run-stop-during-state"
	h := newTofuHarness(t, runID)
	h.prepare(t)
	h.api.plan = []byte("saved-plan-for-" + runID + "\n")
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{
		Path: "/api/v2/runner/jobs/" + runID + "/plan", SizeBytes: int64(len(h.api.plan)),
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	stopped := make(chan time.Time, 1)
	stopPlacement := sync.OnceFunc(func() {
		stopped <- time.Now()
		stop()
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/state") {
			// Receiving the state body means the engine has already returned.
			defer stopPlacement()
		}
		h.api.ServeHTTP(w, r)
	}))
	defer srv.Close()
	client := executor.NewClient(srv.URL, "placeholder-job-token", "runner-1")

	res := Execute(ctx, client, Job{ID: runID, RunType: "apply"}, Options{Console: io.Discard})
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	if ctx.Err() == nil || !bytes.Contains(h.api.state, []byte(`"serial":2`)) {
		t.Fatal("the test did not stop the executor during the new state's upload")
	}
	if elapsed := time.Since(<-stopped); elapsed >= runnercontract.StopGrace {
		t.Errorf("placement stopped after %s, want it to end within the stop grace of %s", elapsed, runnercontract.StopGrace)
	}
	if res.Status != "completed" || h.api.completed == nil || h.api.completed.Status != "completed" {
		t.Fatalf("apply status = %q, reported %+v, want completed", res.Status, h.api.completed)
	}
}

// The job's registry token reaches tofu as TF_TOKEN_<host>, and the deployment's provider mirror
// as a CLI configuration file tofu is pointed at.
func TestExecute_RegistryTokenAndMirrorReachTofu(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	h := newTofuHarness(t, "run-registry")
	h.api.artifacts.Registry = &runnercontract.RegistryBlock{Hosts: []runnercontract.RegistryHostToken{{Host: "stackweaver.example-corp.test", Token: "swj-registry"}}}
	h.api.artifacts.Mirror = &runnercontract.Mirror{ProviderNetworkMirror: "https://mirror.internal/providers", HTTPSProxy: "http://proxy.internal:3128"}
	if res := h.execute(t, "plan-only"); res.Status != "completed" {
		t.Fatalf("plan = %+v", res)
	}
	env := h.read(t, "init.env")
	if !strings.Contains(env, "TF_TOKEN_stackweaver_example__corp_test=swj-registry\n") {
		t.Error("tofu init was not handed the job's registry token")
	}
	if !strings.Contains(env, "HTTPS_PROXY=http://proxy.internal:3128\n") {
		t.Error("tofu init was not handed the deployment's proxy")
	}
	var cliConfig string
	for line := range strings.SplitSeq(env, "\n") {
		if v, ok := strings.CutPrefix(line, "TF_CLI_CONFIG_FILE="); ok {
			cliConfig = v
		}
	}
	if cliConfig == "" {
		t.Fatal("tofu was not pointed at a CLI configuration")
	}
	// The file lived in the job's work directory; its content is what the executor wrote.
	if _, err := os.Stat(cliConfig); !os.IsNotExist(err) {
		t.Errorf("the CLI configuration outlived the job (stat error: %v)", err)
	}
}

// A run variable that names a token for the platform's own host wins over the job's registry token,
// in every spelling OpenTofu reads for that host, so a run can read another workspace's state with
// it. A variable for another host, or an empty one, leaves the registry token in place.
func TestExecute_RunVariableTokenWinsOverRegistryToken(t *testing.T) {
	const registryName = "TF_TOKEN_stackweaver_example__corp_test"
	for _, tc := range []struct {
		name, variable, value string
		wantRegistry          bool
	}{
		{name: "same name", variable: registryName, value: "tfe-own"},
		{name: "capitals", variable: "TF_TOKEN_Stackweaver_Example__Corp_test", value: "tfe-own"},
		{name: "another host", variable: "TF_TOKEN_registry_example_test", value: "tfe-own", wantRegistry: true},
		{name: "empty", variable: registryName, value: "", wantRegistry: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTofuHarness(t, "run-own-token")
			h.api.artifacts.Registry = &runnercontract.RegistryBlock{Hosts: []runnercontract.RegistryHostToken{{Host: "stackweaver.example-corp.test", Token: "swj-registry"}}}
			h.api.artifacts.EnvironmentVars = map[string]string{tc.variable: tc.value}
			if res := h.execute(t, "plan-only"); res.Status != "completed" {
				t.Fatalf("plan = %+v", res)
			}
			env := h.read(t, "init.env")
			if got := strings.Contains(env, registryName+"=swj-registry\n"); got != tc.wantRegistry {
				t.Errorf("tofu init has the registry token = %v, want %v", got, tc.wantRegistry)
			}
			if tc.value != "" && !strings.Contains(env, tc.variable+"="+tc.value+"\n") {
				t.Errorf("tofu init lost the run variable %s", tc.variable)
			}
		})
	}
}

// The fake tofu is a shell script, and sh drops a variable whose name holds a hyphen, so the spelling
// OpenTofu also accepts is checked here.
func TestSetsHostToken_LiteralHyphen(t *testing.T) {
	if !setsHostToken(map[string]string{"TF_TOKEN_stackweaver_example-corp_test": "tfe-own"}, "stackweaver.example-corp.test") {
		t.Error("a literal hyphen in the variable name was not read as the host's")
	}
}

func TestCLIConfig(t *testing.T) {
	got := executor.NetworkMirrorCLIConfig("https://mirror.internal/providers")
	if !strings.Contains(got, "network_mirror") || !strings.Contains(got, `url = "https://mirror.internal/providers/"`) {
		t.Errorf("cliConfig = %q, want a network_mirror block with a slash-terminated URL", got)
	}
}

// An artifacts document of a contract major this executor does not speak is refused with an output
// line saying so, before anything runs (AC72).
func TestExecute_RefusesAnUnknownContractVersion(t *testing.T) {
	h := newTofuHarness(t, "run-contract")
	h.api.artifacts.ContractVersion = runnercontract.Version + 1
	res := h.execute(t, "plan")
	if res.Status != "failed" {
		t.Fatalf("result = %+v, want failed", res)
	}
	if calls := h.read(t, "calls"); calls != "" {
		t.Errorf("tofu ran %q, want nothing run", calls)
	}
	var said bool
	for _, o := range h.api.outputs {
		if strings.Contains(o.Output, "job contract") {
			said = true
		}
	}
	if !said {
		t.Error("the refusal was not written to the job's output")
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// The run's variables, its saved plan and every other credential it materialises live in one
// secret directory outside the working tree, which is gone when the phase ends (#933, D2, AC25).
func TestExecute_CredentialsLiveInTheShreddedSecretDir(t *testing.T) {
	h := newTofuHarness(t, "run-secrets")
	h.api.artifacts.Variables = map[string]string{"db_password": "placeholder-db-password"}
	if res := h.execute(t, "plan"); res.Status != "completed" {
		t.Fatalf("plan = %+v", res)
	}
	if got := h.read(t, "varfile"); !strings.Contains(got, `db_password = "placeholder-db-password"`) {
		t.Errorf("the plan read no variables file holding the run's variables (%q)", got)
	}
	var varFile, planOut string
	for _, arg := range strings.Fields(h.read(t, "calls")) {
		if v, ok := strings.CutPrefix(arg, "-var-file="); ok {
			varFile = v
		}
		if v, ok := strings.CutPrefix(arg, "-out="); ok {
			planOut = v
		}
	}
	if varFile == "" || filepath.Dir(varFile) != filepath.Dir(planOut) || !strings.Contains(filepath.Dir(varFile), "stackweaver-secrets-") {
		t.Fatalf("var file %q and saved plan %q, want both in the secret directory", varFile, planOut)
	}
	if _, err := os.Stat(filepath.Dir(varFile)); !os.IsNotExist(err) {
		t.Errorf("the secret directory outlived the phase (stat error %v)", err)
	}
}

// A plan whose container or pod is told to stop, which nobody canceled, fails with that reason.
func TestExecute_AnInterruptedPlanIsNotCanceled(t *testing.T) {
	h := newTofuHarness(t, "run-interrupted")
	h.prepare(t)
	if err := os.WriteFile(filepath.Join(h.record, "hang"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(filepath.Join(h.record, "hanging")); err == nil {
				stop()
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	res := Execute(ctx, h.client, Job{ID: "run-interrupted", RunType: "plan"}, Options{Console: io.Discard})
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	if res.Status != "failed" || h.api.completed == nil || h.api.completed.Status != "failed" || !strings.Contains(h.api.completed.ErrorMessage, "interrupted") {
		t.Errorf("result %q, completion %+v; want a failure that says it was interrupted", res.Status, h.api.completed)
	}
}

func TestExecute_StreamsOutputWhileEngineIsSilent(t *testing.T) {
	h := newTofuHarness(t, "run-quiet")
	h.prepare(t)
	if err := os.WriteFile(filepath.Join(h.record, "quiet-output"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Execute(ctx, h.client, Job{ID: "run-quiet", RunType: "plan-only"}, Options{Console: io.Discard})
	}()
	defer func() {
		stop()
		<-done
	}()

	if !waitForOutputTest(t, func() bool {
		_, err := os.Stat(filepath.Join(h.record, "printed"))
		return err == nil
	}) {
		t.Fatal("the fake engine did not print its line")
	}
	if !waitForOutputTest(t, func() bool {
		return strings.Contains(h.api.planOutput(), "Waiting for a resource\n")
	}) {
		t.Fatal("the API did not receive the line within two seconds of the engine going silent")
	}
	select {
	case <-done:
		t.Fatal("the engine ended before its live output was checked")
	default:
	}
	if got := h.api.planOutput(); strings.Contains(got, "Unterminated output") {
		t.Errorf("the API received an unfinished line while the engine was running")
	}
	stop()
	<-done
	if got := h.api.planOutput(); !strings.HasSuffix(got, "Waiting for a resource\nUnterminated output") {
		t.Errorf("the API did not receive the remainder on cancellation. Got %q", got)
	}
}

func TestExecute_FlushesOutputFromKilledEngine(t *testing.T) {
	h := newTofuHarness(t, "run-killed")
	if err := os.WriteFile(filepath.Join(h.record, "killed-output"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if res := h.execute(t, "plan-only"); res.Status != "failed" {
		t.Fatalf("the killed engine returned %q, want failed", res.Status)
	}
	const want = "Creating a resource\nInterrupted resource output"
	if got := h.api.planOutput(); !strings.HasSuffix(got, want) {
		t.Fatalf("API received %q, want it to end with %q", got, want)
	}
}

func TestExecute_EngineDoesNotWaitForLogAPI(t *testing.T) {
	h := newTofuHarness(t, "run-stalled-output")
	h.prepare(t)
	if err := os.WriteFile(filepath.Join(h.record, "burst-output"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	const prefix = "Engine output while the log API is stalled, line "
	var stalled atomic.Bool
	printedAll := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/output") && !stalled.Load() {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			if bytes.Contains(body, []byte(prefix)) && stalled.CompareAndSwap(false, true) {
				if err := os.WriteFile(filepath.Join(h.record, "sending"), nil, 0o600); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				// Model an API that takes two seconds to accept the first batch.
				timer := time.NewTimer(2 * time.Second)
				defer timer.Stop()
				select {
				case <-r.Context().Done():
					return
				case <-printedAll:
				}
				select {
				case <-r.Context().Done():
					return
				case <-timer.C:
				}
			}
		}
		h.api.ServeHTTP(w, r)
	}))
	defer srv.Close()
	client := executor.NewClient(srv.URL, "placeholder-job-token", "runner-1")
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan Result, 1)
	go func() {
		done <- Execute(ctx, client, Job{ID: "run-stalled-output", RunType: "plan-only"}, Options{Console: io.Discard})
	}()
	if !waitForOutputTest(t, func() bool {
		_, err := os.Stat(filepath.Join(h.record, "sending"))
		return err == nil
	}) {
		close(printedAll)
		stop()
		<-done
		t.Fatal("the log API did not receive the first engine batch")
	}
	printed := waitForOutputTest(t, func() bool {
		_, err := os.Stat(filepath.Join(h.record, "printed"))
		return err == nil
	})
	close(printedAll)
	if !printed {
		stop()
	}
	if res := <-done; res.Status != "failed" {
		t.Errorf("the fake engine returned %q, want failed", res.Status)
	}
	if !printed {
		t.Fatal("the fake engine could not finish writing while the log API withheld its response")
	}
	var want strings.Builder
	for i := range 4096 {
		fmt.Fprintf(&want, "%s%04d\n", prefix, i)
	}
	got := h.api.planOutput()
	_, engineOutput, _ := strings.Cut(got, prefix)
	if prefix+engineOutput != want.String() {
		t.Errorf("the API received %d engine lines, want all 4096 exactly once and in order", strings.Count(got, prefix))
	}
}

func (f *fakeTofuAPI) planOutput() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var output strings.Builder
	for _, req := range f.outputs {
		if req.Stream == "plan" {
			output.WriteString(req.Output)
		}
	}
	return output.String()
}

func waitForOutputTest(t *testing.T, ready func() bool) bool {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for !ready() {
		select {
		case <-timer.C:
			return false
		case <-ticker.C:
		}
	}
	return true
}
