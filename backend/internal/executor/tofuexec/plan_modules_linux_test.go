// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// preparingSupervisor prepares the files of a guarded apply and starts no engine.
type preparingSupervisor struct {
	*linuxMutation
}

func (s preparingSupervisor) Prepare(ctx context.Context, job Job, artifacts *runnercontract.TofuArtifacts, fetch FetchMutationArtifact) (PreparedMutation, error) {
	s.artifacts = *artifacts
	if err := s.prepareFiles(ctx, job, fetch, uuid.New(), uint32(os.Getuid()), uint32(os.Getgid())); err != nil { //nolint:gosec // G115: ids of this process
		return nil, err
	}
	return nil, errors.New("the files were prepared without the saved plan's modules")
}

// A guarded apply whose bound modules archive is gone asks for it once and reports the API's reason.
func TestGuardedApplyReportsMissingPlanModules(t *testing.T) {
	const detail = "The saved plan modules archive is missing. Ask your administrator to restore it from the object storage backup."
	backing := lockBacking{retention.Backing{Handle: "fixture", KeyID: "test"}}
	root, err := os.MkdirTemp(t.TempDir(), "guarded-")
	if err != nil {
		t.Fatal(err)
	}
	store, err := retention.Open(root, backing, backing, retention.Budget{Scopes: 1, Bytes: 5 * retention.MaxSnapshotBytes})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	job := Job{ID: "run-modules", RunType: "apply"}
	plan := []byte("PK\x03\x04 saved plan")
	state := runnercontract.PlanStateDescriptor{Generation: 1}
	deadline := time.Now().Add(time.Minute)
	path := "/api/v2/runner/jobs/" + job.ID
	api := &fakeTofuAPI{plan: plan, artifacts: runnercontract.TofuArtifacts{
		JobID: job.ID, ContractVersion: runnercontract.Version, TofuVersion: stubTofuVersion, ConfigTarball: configTarball(t),
		StateInput: &state, GeneratedTFCEnvironment: map[string]string{},
		Plan: &runnercontract.PlanDescriptor{
			Path: path + "/plan", SHA256: sum(plan), SizeBytes: int64(len(plan)), StateInput: &state,
			Modules: &runnercontract.BlobRef{Path: path + "/plan-modules", SHA256: sum([]byte("modules")), SizeBytes: 7},
		},
		MutationClaim: &runnercontract.MutationClaim{
			RunID: job.ID, RunType: job.RunType, Attempt: 1, ExecutionDeadline: deadline, ReportDeadline: deadline,
			PublicationProfile: runnercontract.PublicationProfile{Name: runnercontract.PublicationStandard, Qualification: "fixture"},
		},
	}}
	var fetches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path+"/plan-modules" {
			fetches.Add(1)
			http.Error(w, `{"errors":[{"status":"404","title":"Not Found","detail":"`+detail+`"}]}`, http.StatusNotFound)
			return
		}
		api.ServeHTTP(w, r)
	}))
	defer server.Close()
	p := &linuxMutation{
		supervisor: &LinuxSupervisor{config: LinuxSupervisorConfig{WorkRoot: t.TempDir()}, store: store},
		reserve:    retention.Reservation{Backing: backing.Backing},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	result := Execute(ctx, executor.NewClient(server.URL, "test-reporter", ""), job, Options{MutationSupervisor: preparingSupervisor{p}})
	var refusal *executor.StatusError
	if fetches.Load() != 1 || !errors.As(result.Err, &refusal) || refusal.Code != http.StatusNotFound {
		t.Errorf("missing modules: %d fetches, error %v, want one 404", fetches.Load(), result.Err)
	}
	if api.completed == nil || api.completed.Status != "failed" || !strings.Contains(api.completed.ErrorMessage, detail) {
		t.Errorf("completion = %+v, want a failure with %q", api.completed, detail)
	}
}
