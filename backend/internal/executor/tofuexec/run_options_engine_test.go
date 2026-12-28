// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration && linux

package tofuexec

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestRunOptionsEngine(t *testing.T) {
	t.Run("target and its dependency", func(t *testing.T) {
		config := func(value string) string {
			return fmt.Sprintf(`
resource "terraform_data" "a" { input = %q }
resource "terraform_data" "b" { input = terraform_data.a.output }
resource "terraform_data" "c" { input = %q }
`, value, value)
		}
		h := engineHarness(t, config("before"))
		enginePlan(t, h, "plan")
		applyRunOptionsPlan(t, h)

		h.api.artifacts.ConfigTarball = configFileTarball(t, "main.tf", config("after"))
		h.api.artifacts.PlanOptions = &runnercontract.TofuPlanOptions{TargetAddrs: []string{"terraform_data.b"}}
		enginePlan(t, h, "plan")
		changes := runOptionsPlan(t, h).ResourceChanges
		for i, name := range []string{"terraform_data.a", "terraform_data.b"} {
			if len(changes) != 2 || changes[i].Address != name || !slices.Equal(changes[i].Change.Actions, []string{"update"}) {
				t.Fatalf("targeted resource changes = %+v, want updates to a and b", changes)
			}
		}
		applyRunOptionsPlan(t, h)
		var state struct {
			Resources []struct {
				Name      string
				Instances []struct {
					Attributes struct {
						Input struct{ Value string }
					}
				}
			}
		}
		if err := json.Unmarshal(h.api.state, &state); err != nil {
			t.Fatal(err)
		}
		if len(state.Resources) != 3 {
			t.Fatalf("state has %d resources, want three", len(state.Resources))
		}
		for _, resource := range state.Resources {
			want := "after"
			if resource.Name == "c" {
				want = "before"
			}
			if len(resource.Instances) != 1 || resource.Instances[0].Attributes.Input.Value != want {
				t.Errorf("state for %s does not hold %q: %+v", resource.Name, want, resource.Instances)
			}
		}
	})

	t.Run("indexed replacement", func(t *testing.T) {
		h := engineHarness(t, `
resource "terraform_data" "item" {
  count = 2
  input = count.index
}
`)
		enginePlan(t, h, "plan")
		applyRunOptionsPlan(t, h)
		h.api.artifacts.PlanOptions = &runnercontract.TofuPlanOptions{ReplaceAddrs: []string{"terraform_data.item[1]"}}
		enginePlan(t, h, "plan")
		changes := runOptionsPlan(t, h).ResourceChanges
		if len(changes) != 2 ||
			changes[0].Address != "terraform_data.item[0]" || !slices.Equal(changes[0].Change.Actions, []string{"no-op"}) ||
			changes[1].Address != "terraform_data.item[1]" || !slices.Equal(changes[1].Change.Actions, []string{"delete", "create"}) {
			t.Fatalf("replacement resource changes = %+v, want only instance 1 replaced", changes)
		}
	})

	t.Run("structured input", func(t *testing.T) {
		h := engineHarness(t, `
variable "payload" { type = object({ answer = number }) }
resource "terraform_data" "item" { input = var.payload }
`)
		h.api.artifacts.Variables = map[string]string{"payload": "{ answer = 42 }" + strings.Repeat(" ", 70<<10)}
		h.api.artifacts.VariablesHCL = []string{"payload"}
		h.api.artifacts.RunVariableKeys = []string{"payload"}
		enginePlan(t, h, "plan")
		changes := runOptionsPlan(t, h).ResourceChanges
		var payload struct{ Answer int }
		if len(changes) != 1 || json.Unmarshal(changes[0].Change.After.Input, &payload) != nil || payload.Answer != 42 {
			t.Fatalf("planned resource changes = %+v, want the structured run input", changes)
		}
	})

	for _, guarded := range []bool{false, true} {
		name := "ordinary"
		if guarded {
			name = "guarded"
		}
		t.Run(name+" apply receives the ephemeral run input", func(t *testing.T) {
			config := strings.Replace(ephemeralConfig, "= current", "= run-override", 1)
			h := engineHarness(t, config)
			h.api.artifacts.Variables = map[string]string{"credential": `"run-override"`, "ordinary": "saved"}
			h.api.artifacts.VariablesHCL = []string{"credential"}
			h.api.artifacts.RunVariableKeys = []string{"credential"}
			enginePlan(t, h, "plan")
			if guarded {
				h.api.admissionInputs = &runnercontract.MutationAdmissionReceipt{
					Variables:    map[string]string{"credential": h.api.artifacts.Variables["credential"]},
					VariablesHCL: []string{"credential"}, RunVariableKeys: []string{"credential"},
				}
				guardedEngineApply(t, h, "apply")
			} else {
				applyRunOptionsPlan(t, h)
			}
			checkEngineState(t, h.api.state, true)
		})
	}
}

type runOptionPlan struct {
	ResourceChanges []struct {
		Address string
		Change  struct {
			Actions []string
			After   struct {
				Input json.RawMessage
			}
		}
	} `json:"resource_changes"`
}

func runOptionsPlan(t *testing.T, h *tofuHarness) runOptionPlan {
	t.Helper()
	var plan runOptionPlan
	if h.api.completed == nil {
		t.Fatal("run did not report completion")
	}
	if err := json.Unmarshal([]byte(h.api.completed.PlanJSON), &plan); err != nil {
		t.Fatal(err)
	}
	return plan
}

func applyRunOptionsPlan(t *testing.T, h *tofuHarness) {
	t.Helper()
	h.api.artifacts.PlanOptions = nil
	if res := executeEngine(t, h, "apply"); res.Status != "completed" {
		t.Fatalf("apply: %+v %s", res, runLog(h))
	}
}
