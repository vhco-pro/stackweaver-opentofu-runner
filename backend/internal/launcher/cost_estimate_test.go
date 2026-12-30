// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestValidOfferOfACostEstimate(t *testing.T) {
	for _, tt := range []struct {
		name  string
		offer runnercontract.PendingJob
		want  bool
	}{
		{"a cost estimate", runnercontract.PendingJob{JobID: "wi-1", Attempt: 1, JobType: runnercontract.JobTypeWorkItem, RunType: runnercontract.RunTypeCostEstimate}, true},
		{"a work item without a run type", runnercontract.PendingJob{JobID: "wi-1", Attempt: 1, JobType: runnercontract.JobTypeWorkItem}, true},
		{"a work item with another run type", runnercontract.PendingJob{JobID: "wi-1", Attempt: 1, JobType: runnercontract.JobTypeWorkItem, RunType: "plan"}, false},
		{"a cost estimate with a phase", runnercontract.PendingJob{JobID: "wi-1", Attempt: 1, JobType: runnercontract.JobTypeWorkItem, RunType: runnercontract.RunTypeCostEstimate, Phase: "plan"}, false},
		{"an Ansible job with the run type", runnercontract.PendingJob{JobID: "j-1", Attempt: 1, JobType: "ansible_job", RunType: runnercontract.RunTypeCostEstimate}, false},
		{"an OpenTofu run with the run type", runnercontract.PendingJob{JobID: "run-1", Attempt: 1, JobType: "tofu_run", Phase: "plan", RunType: runnercontract.RunTypeCostEstimate}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := validOffer(tt.offer); got != tt.want {
				t.Errorf("validOffer = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestEngineOfACostEstimate(t *testing.T) {
	for _, tt := range []struct {
		engines []string
		runType string
		want    string
	}{
		{[]string{"tofu", "ansible"}, runnercontract.RunTypeCostEstimate, "tofu"},
		{[]string{"ansible", "tofu"}, runnercontract.RunTypeCostEstimate, "tofu"},
		{[]string{"tofu"}, runnercontract.RunTypeCostEstimate, "tofu"},
		{nil, runnercontract.RunTypeCostEstimate, "tofu"},
		{[]string{"tofu", "ansible"}, "", "ansible"}, // any other work item keeps the Ansible image
		{[]string{"tofu"}, "", "tofu"},
		{[]string{"ansible"}, runnercontract.RunTypeCostEstimate, "ansible"}, // no OpenTofu image: the step names what is missing
	} {
		l := &Launcher{cfg: Config{Engines: tt.engines}}
		if got := l.engineOf(runnercontract.PendingJob{JobType: runnercontract.JobTypeWorkItem, RunType: tt.runType}); got != tt.want {
			t.Errorf("engines %v, run type %q: engine %q, want %q", tt.engines, tt.runType, got, tt.want)
		}
	}
}

func TestACostEstimateIsPlacedInTheOpenTofuImageWithEveryDriver(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"inprocess", "container", "kubernetes"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
			d := newFakeDriver(name)
			cfg := testConfig(api)
			cfg.JobImages = map[string]string{"tofu": "opentofu-image:1", "ansible": "ansible-image:1"}
			l := New(cfg, d)
			l.goos = "linux"
			api.offer(runnercontract.PendingJob{JobID: "wi-cost", Attempt: 1, JobType: runnercontract.JobTypeWorkItem, RunType: runnercontract.RunTypeCostEstimate})
			runLauncher(t, l)
			eventually(t, "the estimate was placed", func() bool { return len(d.placements()) > 0 })

			req := d.placements()[0]
			if req.Kind != "tofu" || req.Image != "opentofu-image:1" {
				t.Errorf("placed as kind %q in image %q, want the OpenTofu one", req.Kind, req.Image)
			}
			if req.RunType != runnercontract.RunTypeCostEstimate {
				t.Errorf("run type %q, want %q: the chart's policy selects the pod by it", req.RunType, runnercontract.RunTypeCostEstimate)
			}
			if got := req.Labels["sh.stackweaver.run-type"]; got != runnercontract.RunTypeCostEstimate {
				t.Errorf("run-type label %q", got)
			}
		})
	}
}
