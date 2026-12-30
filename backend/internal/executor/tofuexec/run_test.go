// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestPlanUploads_CanUseTheApiUploadBudget(t *testing.T) {
	dir := t.TempDir()
	plan := filepath.Join(dir, "tfplan")
	if err := os.WriteFile(plan, []byte("saved plan"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTree(t, filepath.Join(dir, "modules"), map[string]string{"module/main.tf": "variable \"value\" {}"})
	transport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = transport })
	t.Run("saved plan", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := planUploadClient(3 * time.Minute)
			if err := uploadPlan(t.Context(), client, plan, "run-1", "invocation", "engine", ""); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("plan modules", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := planUploadClient(6*time.Minute + 5*time.Second)
			digest, err := uploadPlanModules(t.Context(), client, dir, "run-1", nil)
			if err != nil || digest == "" {
				t.Fatalf("uploading plan modules: digest %q, error %v", digest, err)
			}
		})
	})
}

func planUploadClient(replyAfter time.Duration) *executor.Client {
	http.DefaultTransport = outputRoundTrip(func(req *http.Request) (*http.Response, error) {
		defer func() { _ = req.Body.Close() }()
		time.Sleep(replyAfter)
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		return httptest.NewRecorder().Result(), nil
	})
	return executor.NewClient("http://upload.example.test", "job-token", "runner-1")
}

func TestPhaseArgs_UsesOptionsOnlyForPlans(t *testing.T) {
	target := `module.group["a b"].terraform_data.item[0]`
	replacement := `terraform_data.item["a b"]`
	tests := []struct {
		name    string
		runType string
		options *runnercontract.TofuPlanOptions
		want    []string
		isPlan  bool
	}{
		{"target", "plan", &runnercontract.TofuPlanOptions{TargetAddrs: []string{target, "module.other"}}, []string{"-target=" + target, "-target=module.other"}, true},
		{"replace", "plan", &runnercontract.TofuPlanOptions{ReplaceAddrs: []string{replacement, "terraform_data.other"}}, []string{"-replace=" + replacement, "-replace=terraform_data.other"}, true},
		{"refresh only", "plan-only", &runnercontract.TofuPlanOptions{RefreshOnly: true}, []string{"-refresh-only"}, true},
		{"refresh off", "plan", &runnercontract.TofuPlanOptions{SkipRefresh: true}, []string{"-refresh=false"}, true},
		{"combined", "plan", &runnercontract.TofuPlanOptions{TargetAddrs: []string{target}, ReplaceAddrs: []string{replacement}, SkipRefresh: true}, []string{"-target=" + target, "-replace=" + replacement, "-refresh=false"}, true},
		{"destroy plan", "plan-destroy", &runnercontract.TofuPlanOptions{TargetAddrs: []string{target}, SkipRefresh: true}, []string{"-destroy", "-target=" + target, "-refresh=false"}, true},
		{"apply", "apply", &runnercontract.TofuPlanOptions{TargetAddrs: []string{target}, RefreshOnly: true}, nil, false},
		{"destroy apply", "apply-destroy", &runnercontract.TofuPlanOptions{SkipRefresh: true}, nil, false},
		{"default plan", "plan", nil, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := []string{"apply", "-no-color", "-input=false", "-var-file=vars", "saved"}
			phase := "apply"
			if tt.isPlan {
				want = append([]string{"plan"}, tt.want...)
				want = append(want, "-no-color", "-input=false", "-out=saved", "-var-file=vars")
				phase = "plan"
			}
			args, isPlan, logPhase := phaseArgs(tt.runType, "saved", "vars", tt.options)
			if !slices.Equal(args, want) || isPlan != tt.isPlan || logPhase != phase {
				t.Errorf("phaseArgs = (%q, %t, %q), want (%q, %t, %q)", args, isPlan, logPhase, want, tt.isPlan, phase)
			}
		})
	}
}
