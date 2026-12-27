// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration && linux

package tofuexec

import (
	"strings"
	"testing"
)

func TestPlanLogEngine(t *testing.T) {
	t.Setenv("TF_IN_AUTOMATION", "")
	for _, phase := range []string{"plan-only", "plan"} {
		t.Run(phase, func(t *testing.T) {
			h := engineHarness(t, `resource "terraform_data" "sample" { input = "saved" }`)
			if res := executeEngine(t, h, phase); res.Status != "completed" {
				t.Fatalf("%s: %+v %s", phase, res, runLog(h))
			}
			log := runLog(h)
			if !strings.Contains(log, "Plan: 1 to add, 0 to change, 0 to destroy.") {
				t.Fatalf("plan summary missing from streamed log: %s", log)
			}
			for _, hint := range []string{"Saved the plan to:", "To perform exactly these actions", "tofu apply"} {
				if strings.Contains(log, hint) {
					t.Errorf("streamed plan log contains %q:\n%s", hint, log)
				}
			}
		})
	}
}
