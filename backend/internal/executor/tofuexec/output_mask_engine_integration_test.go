// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration && linux

package tofuexec

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The engine prints each value in a way of its own, and the plan, its JSON and the state keep them all.
func TestOutputMaskEngine(t *testing.T) {
	// What the configuration does with a value takes its marking away, so the engine shows it.
	h := engineHarness(t, `
variable "password" {}
variable "phrase" {}
variable "key" {}
variable "object" {}
resource "terraform_data" "a" {
  input = { password = var.password, phrase = var.phrase, key = var.key, object = var.object, region = "eu-west-1" }
}
output "password" { value = var.password }
check "phrase" {
  assert {
    condition     = var.phrase == ""
    error_message = "The service refused this value because it does not accept it: ${var.phrase}."
  }
}
`)
	h.api.artifacts.Variables = map[string]string{"password": hiddenPassword, "phrase": hiddenPhrase, "key": hiddenKey, "object": hiddenObject}
	h.api.artifacts.SensitiveValues = []string{hiddenPassword, hiddenPhrase, hiddenKey, hiddenObject}
	if res := executeEngine(t, h, "plan"); res.Status != "completed" {
		t.Fatalf("plan: %+v", res)
	}
	log := h.reported(t)
	requireHidden(t, log)
	if !strings.Contains(log, `"eu-west-1"`) || !strings.Contains(log, "Plan: 1 to add, 0 to change, 0 to destroy.") || !strings.Contains(log, "***") {
		t.Errorf("the plan's log is damaged:\n%s", log)
	}
	if h.api.completed.ResourceAdditions != 1 || !strings.Contains(h.api.completed.PlanJSON, "hidden-key-line-one") {
		t.Errorf("the plan's details are damaged: %+v", h.api.completed)
	}
	if !bytes.HasPrefix(h.api.plan, []byte("PK")) {
		t.Fatal("the saved plan is no archive")
	}
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{
		Path: "/api/v2/runner/jobs/" + h.api.artifacts.JobID + "/plan", SHA256: sum(h.api.plan), SizeBytes: int64(len(h.api.plan)), InvocationSHA256: h.api.planInvocation,
	}
	h.api.outputs, h.api.completed = nil, nil
	if res := executeEngine(t, h, "apply"); res.Status != "completed" {
		t.Fatalf("apply: %+v", res)
	}
	log = h.reported(t)
	requireHidden(t, log)
	if !strings.Contains(log, "Apply complete! Resources: 1 added") {
		t.Errorf("the apply's log is damaged:\n%s", log)
	}
	for _, value := range []string{hiddenPassword, hiddenPhrase} {
		if !bytes.Contains(h.api.state, []byte(strconv.Quote(value))) {
			t.Errorf("the state lost %q", value)
		}
	}
}

// The engine breaks a long line at white space and drops all of it, whether a space, several or a tab.
func TestOutputMaskEngineWrapsAtWhiteSpace(t *testing.T) {
	h := engineHarness(t, `
variable "wide" {}
check "wide" {
  assert {
    condition     = var.wide == ""
    error_message = join("\n", [for n in range(20, 80) : "${join("", [for i in range(n) : "x"])} ${var.wide} end."])
  }
}
`)
	const wide = "hidden-one  hidden-two\thidden-three hidden-four"
	h.api.artifacts.Variables = map[string]string{"wide": wide}
	h.api.artifacts.SensitiveValues = []string{wide}
	if res := executeEngine(t, h, "plan"); res.Status != "completed" {
		t.Fatalf("plan: %+v", res)
	}
	log := h.reported(t)
	requireHidden(t, log)
	if strings.Count(log, "***") < 60 || !strings.Contains(log, "*** end.") {
		t.Errorf("the plan's log is damaged:\n%s", log)
	}
}
