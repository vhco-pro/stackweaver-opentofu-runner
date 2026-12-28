// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"slices"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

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
