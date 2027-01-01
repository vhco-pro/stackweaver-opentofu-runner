// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

type admissionSupervisor struct {
	request  runnercontract.MutationAdmissionRequest
	started  bool
	warning  string
	retained *RetainedMutationState
}

func (s *admissionSupervisor) Prepare(context.Context, Job, *runnercontract.TofuArtifacts, FetchMutationArtifact) (PreparedMutation, error) {
	return s, nil
}

func (s *admissionSupervisor) AdmissionRequest() runnercontract.MutationAdmissionRequest {
	return s.request
}

func (s *admissionSupervisor) Execute(_ context.Context, _ runnercontract.MutationAdmissionReceipt) (Result, *RetainedMutationState) {
	s.started = true
	if s.retained != nil {
		return Result{Status: "completed"}, s.retained
	}
	return Result{Status: "failed", warning: s.warning}, nil
}

func TestGuardedMutationStartsOnlyAfterExactAcknowledgement(t *testing.T) {
	job := Job{ID: "run-test", RunType: "apply-destroy"}
	for _, mode := range []string{"exact", "refused", "truncated", "wrong preparation", "changed deadline", "changed qualification", "old API", "unrequested variable", "log outage"} {
		t.Run(mode, func(t *testing.T) {
			deadline := time.Now().UTC().Truncate(time.Microsecond).Add(time.Minute)
			reportDeadline := deadline.Add(time.Minute)
			if mode == "log outage" {
				deadline = time.Now().Add(2 * time.Second)
				reportDeadline = deadline.Add(time.Second)
			}
			state := runnercontract.PlanStateDescriptor{Generation: 3}
			profile := runnercontract.PublicationProfile{Name: runnercontract.PublicationStandard, Qualification: "fixture"}
			proof := runnercontract.MutationPreparation{
				RunID: job.ID, RunType: job.RunType, Attempt: 2, State: state,
				PlanSHA256: strings.Repeat("a", 64), InvocationSHA256: strings.Repeat("b", 64),
				ExecutionDeadline: deadline, ReportDeadline: reportDeadline,
				PublicationProfile: profile.Name, PublicationQualification: profile.Qualification,
			}
			raw, err := json.Marshal(proof)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(raw)
			guard := &admissionSupervisor{request: runnercontract.MutationAdmissionRequest{Preparation: raw}}
			var attempts atomic.Int32
			var headers atomic.Int32
			var completeInTime, stateStored atomic.Bool
			if mode == "log outage" {
				guard.retained = &RetainedMutationState{
					Bytes: []byte(newerState),
					Checkpoint: runnercontract.SignedStateCheckpoint{
						Evidence: []byte("fixture checkpoint"), Signature: []byte("fixture signature"),
					},
				}
			}
			const refusal = `Variable "CLOUD_TOKEN" cannot be opened. Ask your administrator to check ENCRYPTION_KEY.`
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/artifacts"):
					if r.Header.Get(runnercontract.MutationPreparationHeader) != "1" {
						t.Error("guarded worker did not ask for preparation artifacts")
					}
					artifacts := runnercontract.TofuArtifacts{
						ContractVersion: runnercontract.Version,
						Plan:            &runnercontract.PlanDescriptor{SHA256: proof.PlanSHA256, InvocationSHA256: proof.InvocationSHA256, StateInput: &state}, StateInput: &state,
						MutationClaim: &runnercontract.MutationClaim{
							RunID: job.ID, RunType: job.RunType, Attempt: 2, ExecutionDeadline: proof.ExecutionDeadline,
							ReportDeadline: proof.ReportDeadline, PublicationProfile: profile,
						},
					}
					if mode == "old API" {
						artifacts.MutationClaim = nil
					}
					if mode == "changed qualification" {
						artifacts.MutationClaim.PublicationProfile.Qualification = "changed"
					}
					_ = json.NewEncoder(w).Encode(artifacts)
				case strings.HasSuffix(r.URL.Path, "/admit-mutation"):
					attempts.Add(1)
					switch mode {
					case "refused":
						w.WriteHeader(http.StatusConflict)
						_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"status": "409", "title": "Conflict", "detail": refusal}}})
					case "truncated":
						_, _ = w.Write([]byte(`{"hold_id":`))
					default:
						receipt := runnercontract.MutationAdmissionReceipt{
							HoldID: uuid.NewString(), PreparationSHA256: hex.EncodeToString(digest[:]),
							ExecutionDeadline: deadline, ReportDeadline: proof.ReportDeadline,
						}
						if mode == "wrong preparation" {
							receipt.PreparationSHA256 = strings.Repeat("0", 64)
						}
						if mode == "changed deadline" {
							receipt.ExecutionDeadline = deadline.Add(time.Second)
						}
						if mode == "unrequested variable" {
							receipt.Variables = map[string]string{"ordinary": "value"}
						}
						_ = json.NewEncoder(w).Encode(runnercontract.MutationAdmissionResponse{Meta: receipt})
					}
				case strings.HasSuffix(r.URL.Path, "/state"):
					state, err := io.ReadAll(r.Body)
					if mode != "log outage" || err != nil || string(state) != newerState || r.Header.Get(runnercontract.StateCheckpointHeader) == "" {
						t.Errorf("checkpointed state = %q (%v)", state, err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					stateStored.Store(true)
					digest := sha256.Sum256(state)
					_ = json.NewEncoder(w).Encode(map[string]any{"meta": runnercontract.StatePublicationReceipt{
						PublicationID: uuid.NewString(), VersionID: "state-1", Version: 1,
						SizeBytes: int64(len(state)), SHA256: hex.EncodeToString(digest[:]),
					}})
				case strings.HasSuffix(r.URL.Path, "/complete"):
					if mode == "log outage" {
						var report runnercontract.JobCompleteRequest
						if err := json.NewDecoder(r.Body).Decode(&report); err != nil || report.Status != "completed" || !stateStored.Load() {
							t.Errorf("completion = %q, checkpoint uploaded = %v (%v)", report.Status, stateStored.Load(), err)
						}
					}
					completeInTime.Store(time.Now().Before(reportDeadline))
					if mode == "refused" {
						var report runnercontract.JobCompleteRequest
						if err := json.NewDecoder(r.Body).Decode(&report); err != nil || report.Status != "failed" || !strings.Contains(report.ErrorMessage, refusal) {
							t.Errorf("guarded refusal report = %+v (%v), want failure with %q", report, err, refusal)
						}
					}
					w.WriteHeader(http.StatusOK)
				case strings.HasSuffix(r.URL.Path, "/output"):
					var req runnercontract.JobOutputRequest
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Stream != "apply" || req.Output != "OpenTofu\nStackweaver apply\n\n" {
						t.Errorf("unexpected apply output for %s: %+v (%v)", mode, req, err)
					}
					headers.Add(1)
					if mode == "log outage" {
						if !stateStored.Load() {
							t.Error("public output preceded state upload")
						}
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					w.WriteHeader(http.StatusOK)
				default:
					t.Errorf("unexpected request %q", r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			result := Execute(t.Context(), executor.NewClient(server.URL, "test-reporter", ""), job, Options{MutationSupervisor: guard})
			if guard.started != (mode == "exact" || mode == "log outage") {
				t.Fatalf("provider mutation start = %v, result %s (%v)", guard.started, result.Status, result.Err)
			}
			if mode == "log outage" {
				if result.Status != "completed" || headers.Load() == 0 || !stateStored.Load() || !completeInTime.Load() {
					t.Errorf("guarded apply did not report completion within its deadline after %d refused output requests", headers.Load())
				}
			} else if got := headers.Load(); got > 1 || (got == 1) != guard.started {
				t.Errorf("got %d apply headers with mutation started = %v", got, guard.started)
			}
			want := int32(1)
			if mode == "old API" || mode == "changed qualification" {
				want = 0
			}
			if got := attempts.Load(); got != want {
				t.Fatalf("got %d admission requests, want %d", got, want)
			}
		})
	}
}

// guardedOutput runs an acknowledged guarded apply whose supervisor returns warning, and returns what
// reached the run's apply log.
func guardedOutput(t *testing.T, warning string) string {
	t.Helper()
	deadline := time.Now().UTC().Truncate(time.Microsecond).Add(time.Minute)
	state := runnercontract.PlanStateDescriptor{Generation: 3}
	profile := runnercontract.PublicationProfile{Name: runnercontract.PublicationStandard, Qualification: "fixture"}
	proof := runnercontract.MutationPreparation{
		RunID: "run-test", RunType: "apply", Attempt: 1, State: state, PlanSHA256: strings.Repeat("a", 64), InvocationSHA256: strings.Repeat("b", 64),
		ExecutionDeadline: deadline, ReportDeadline: deadline, PublicationProfile: profile.Name, PublicationQualification: profile.Qualification,
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/admit-mutation"):
			_ = json.NewEncoder(w).Encode(runnercontract.MutationAdmissionResponse{Meta: runnercontract.MutationAdmissionReceipt{
				HoldID: uuid.NewString(), PreparationSHA256: hex.EncodeToString(func() []byte { d := sha256.Sum256(raw); return d[:] }()), ExecutionDeadline: deadline, ReportDeadline: deadline,
				SensitiveValues: []string{"hidden-in-warning"},
			}})
		case strings.HasSuffix(r.URL.Path, "/output"):
			var req runnercontract.JobOutputRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Stream == "apply" {
				output.WriteString(req.Output)
			}
		}
	}))
	defer server.Close()
	runPreparedMutation(t.Context(), executor.NewClient(server.URL, "test-reporter", ""), Job{ID: "run-test", RunType: "apply", mask: &outputmask.Mask{}}, &runnercontract.TofuArtifacts{
		Plan: &runnercontract.PlanDescriptor{SHA256: proof.PlanSHA256, InvocationSHA256: proof.InvocationSHA256, StateInput: &state}, StateInput: &state,
		MutationClaim: &runnercontract.MutationClaim{RunID: "run-test", RunType: "apply", Attempt: 1, ExecutionDeadline: deadline, ReportDeadline: deadline, PublicationProfile: profile},
	}, &admissionSupervisor{request: runnercontract.MutationAdmissionRequest{Preparation: raw}, warning: warning})
	return output.String()
}

func TestGuardedWarningIsMasked(t *testing.T) {
	got := guardedOutput(t, "Warning: Vault answered hidden-in-warning.")
	if strings.Contains(got, "hidden-in-warning") || !strings.Contains(got, "Vault answered ***.") {
		t.Errorf("the apply log = %q", got)
	}
}
