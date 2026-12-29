// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration && linux

package tofuexec

import (
	"archive/tar"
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

func TestTFCRunEnvironmentEngine(t *testing.T) {
	const key = "TFC_RUN_ID"
	const config = `
variable "TFC_RUN_ID" {}

output "run_id" {
  value = var.TFC_RUN_ID
}

resource "terraform_data" "run" {
  provisioner "local-exec" {
    command = %q
  }
}
`
	for _, tt := range []struct {
		name, input string
		guarded     bool
	}{
		{name: "declared input"},
		{name: "configured Terraform input", input: "configured-value"},
		{name: "guarded apply", guarded: true},
		{name: "guarded apply with configured Terraform input", input: "configured-value", guarded: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			command := `test "$TFC_RUN_ID" = run-engine`
			source := fmt.Sprintf(config, command)
			if tt.guarded {
				// The guarded test harness requests this ephemeral input.
				source += `
variable "credential" {
  ephemeral = true
}
`
			}
			h := engineHarness(t, source)
			id := h.api.artifacts.JobID
			env := map[string]string{key: id}
			inputs := make(map[string]string)
			h.api.artifacts.GeneratedTFCEnvironment = env
			h.api.artifacts.Variables = inputs
			want := id
			if tt.input == "" {
				env["TF_VAR_"+key] = id
			} else {
				inputs[key] = tt.input
				want = tt.input
			}
			if tt.guarded {
				inputs["credential"] = "planned"
			}
			enginePlan(t, h, "plan")
			if tt.guarded {
				h.api.admissionInputs = &runnercontract.MutationAdmissionReceipt{
					Variables: map[string]string{"credential": "current"},
				}
				guardedEngineApply(t, h, "apply")
			} else {
				applyRunOptionsPlan(t, h)
			}
			var state struct {
				Outputs map[string]struct{ Value string }
			}
			if err := json.Unmarshal(h.api.state, &state); err != nil {
				t.Fatal(err)
			}
			if got := state.Outputs["run_id"].Value; got != want {
				t.Errorf("run_id output = %q, want %q", got, want)
			}
		})
	}

	t.Run("undeclared input plans without warnings", func(t *testing.T) {
		h := engineHarness(t, `resource "terraform_data" "run" {}`)
		h.api.artifacts.EnvironmentVars = make(map[string]string)
		for _, name := range []string{
			"TFC_RUN_ID", "TFC_WORKSPACE_ID", "TFC_WORKSPACE_NAME", "TFC_WORKSPACE_SLUG",
			"TFC_PROJECT_ID", "TFC_PROJECT_NAME", "TFC_CONFIGURATION_VERSION_GIT_BRANCH",
			"TFC_CONFIGURATION_VERSION_GIT_COMMIT_SHA", "TFC_CONFIGURATION_VERSION_GIT_TAG",
		} {
			h.api.artifacts.EnvironmentVars[name] = "metadata"
			h.api.artifacts.EnvironmentVars["TF_VAR_"+name] = "metadata"
		}
		enginePlan(t, h, "plan")
		if log := runLog(h); strings.Contains(strings.ToLower(log), "warning") {
			t.Errorf("planning with an undeclared TFC input emitted a warning:\n%s", log)
		}
	})
}

func TestTFCRunEnvironmentModuleSource(t *testing.T) {
	const module = `
module "env" {
  source = "./envs/${var.TFC_WORKSPACE_NAME}"
}
`
	for _, tc := range []struct {
		name, attribute, module string
	}{
		{name: "module source", module: module},
		{name: "constant input in module source", attribute: "const = true", module: module},
		{name: "constant input", attribute: "const = true"},
		{name: "constant input with a convertible value", attribute: `const = "true"`},
	} {
		for _, path := range []string{"ordinary", "guarded"} {
			for _, current := range []string{"original", "renamed"} {
				t.Run(tc.name+"/"+path+"/"+current, func(t *testing.T) {
					testTFCRunEnvironmentApply(t, tc.attribute, tc.module, path, "original", current)
				})
			}
		}
	}
}

func TestTFCRunEnvironmentEncryption(t *testing.T) {
	const encryption = `
terraform {
  encryption {
    key_provider "pbkdf2" "test" {
      passphrase = var.TFC_WORKSPACE_NAME
    }
    method "aes_gcm" "test" {
      keys = key_provider.pbkdf2.test
    }
    plan {
      method = method.aes_gcm.test
    }
  }
}
`
	for _, path := range []string{"ordinary", "guarded"} {
		t.Run(path, func(t *testing.T) {
			testTFCRunEnvironmentApply(t, "", encryption, path, "original-workspace", "renamed-workspace")
		})
	}
}

func testTFCRunEnvironmentApply(t *testing.T, attribute, extra, path, planned, current string) {
	t.Helper()
	const config = `
variable "TFC_WORKSPACE_NAME" {
  type = string
  %s
}

output "workspace" {
  value = var.TFC_WORKSPACE_NAME
}

resource "terraform_data" "run" {}
`
	source := fmt.Sprintf(config, attribute) + extra
	if path == "guarded" {
		source += "variable \"credential\" { ephemeral = true }\n"
	}
	h := engineHarness(t, source)
	art := &h.api.artifacts
	art.ConfigTarball = configFileTarball(t, "main.tf", source, tar.Header{
		Name: "envs/" + planned + "/", Mode: 0o755, Typeflag: tar.TypeDir,
	})
	art.GeneratedTFCEnvironment = map[string]string{
		"TFC_WORKSPACE_NAME": planned, "TF_VAR_TFC_WORKSPACE_NAME": planned,
	}
	if path == "guarded" {
		art.Variables = map[string]string{"credential": "planned"}
	}
	enginePlan(t, h, "plan")
	// Simulate a rename after the plan report. The API returns the metadata saved
	// with that report, as it does when handing out either form of apply artifacts.
	art.EnvironmentVars = map[string]string{"TF_WORKSPACE_NAME": current}
	art.GeneratedTFCEnvironment = *h.api.completed.GeneratedTFCEnvironment
	if path == "guarded" {
		guardedEngineApply(t, h, "apply")
	} else {
		applyRunOptionsPlan(t, h)
	}
	var state struct {
		Outputs map[string]struct{ Value string }
	}
	if err := json.Unmarshal(h.api.state, &state); err != nil {
		t.Fatal(err)
	}
	if got := state.Outputs["workspace"].Value; got != planned {
		t.Errorf("workspace output = %q, want %q", got, planned)
	}
}

func TestTFCRunEnvironmentSavedPlan(t *testing.T) {
	const config = `
variable "TFC_WORKSPACE_NAME" {}
variable "TFC_PROJECT_NAME" {
  ephemeral = true
}

output "workspace" {
  value = var.TFC_WORKSPACE_NAME
}

resource "terraform_data" "run" {
  provisioner "local-exec" {
    command = "test \"$TFC_WORKSPACE_NAME\" = original && test \"$TF_VAR_TFC_RUN_ID\" = configured && test \"$PROJECT\" = planned"
    environment = {
      PROJECT = var.TFC_PROJECT_NAME
    }
  }
}
`
	for _, path := range []string{"ordinary", "guarded"} {
		for _, overridden := range []bool{false, true} {
			name := "generated ephemeral input"
			if overridden {
				name = "Terraform input removed"
			}
			t.Run(path+"/"+name, func(t *testing.T) {
				h := engineHarness(t, config)
				art := &h.api.artifacts
				art.EnvironmentVars = map[string]string{"TF_VAR_TFC_RUN_ID": "configured"}
				art.GeneratedTFCEnvironment = map[string]string{
					"TFC_WORKSPACE_NAME": "original", "TF_VAR_TFC_WORKSPACE_NAME": "original",
					"TF_VAR_TFC_PROJECT_NAME": "planned",
				}
				want := "original"
				if overridden {
					want = "overridden"
					art.Variables = map[string]string{"TFC_WORKSPACE_NAME": want}
					delete(art.GeneratedTFCEnvironment, "TF_VAR_TFC_WORKSPACE_NAME")
				}
				if path == "guarded" {
					h.api.admissionInputs = &runnercontract.MutationAdmissionReceipt{EnvironmentVars: art.EnvironmentVars}
				}
				enginePlan(t, h, "plan")

				art.Variables = nil
				art.GeneratedTFCEnvironment = *h.api.completed.GeneratedTFCEnvironment
				if path == "guarded" {
					guardedEngineApply(t, h, "apply")
				} else {
					applyRunOptionsPlan(t, h)
				}

				var state struct {
					Outputs map[string]struct{ Value string }
				}
				if err := json.Unmarshal(h.api.state, &state); err != nil {
					t.Fatal(err)
				}
				if got := state.Outputs["workspace"].Value; got != want {
					t.Errorf("workspace output = %q, want %q", got, want)
				}
			})
		}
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
