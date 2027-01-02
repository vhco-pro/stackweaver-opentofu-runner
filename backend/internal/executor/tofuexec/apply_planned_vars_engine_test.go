// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration && linux

package tofuexec

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// From 1.11 on OpenTofu compares every input it finds at apply with the saved plan, and it reads the
// committed variable files again. Before 1.11 it refuses a variable file beside a saved plan.
func TestPlannedVariablesEngine(t *testing.T) {
	const config = `
variable "region" { type = string }
variable "zones" { type = any }
variable "nothing" { default = "default" }
variable "from_env" { type = string }
variable "password" {
  type      = string
  sensitive = true
}
resource "terraform_data" "sample" {
  input = [var.region, var.zones, var.nothing, var.from_env]
}
output "sample" { value = terraform_data.sample.input }
`
	const password = "planned-password"
	for _, path := range []string{"ordinary", "guarded"} {
		for _, edited := range []bool{false, true} {
			name := path + "/same inputs"
			if edited {
				name = path + "/inputs edited after the plan"
			}
			t.Run(name, func(t *testing.T) {
				h := engineHarness(t, "")
				a := &h.api.artifacts
				a.ConfigTarball = applyConfig(t, map[string]string{
					"main.tf":          config,
					"terraform.tfvars": "region = \"committed\"\npassword = \"committed\"\n",
					"more.auto.tfvars": "zones = \"committed\"\nnothing = \"committed\"\n",
				})
				a.Variables = map[string]string{
					"region": "${planned}", "zones": `[1, "b", { c = null }]`, "nothing": "null", "password": password,
				}
				a.VariablesHCL = []string{"zones", "nothing"}
				a.EnvironmentVars = map[string]string{"TF_VAR_from_env": "planned"}
				enginePlan(t, h, "plan")
				if edited {
					a.Variables = map[string]string{"region": "edited", "password": "edited-password"}
					a.VariablesHCL = nil
					a.EnvironmentVars = map[string]string{"TF_VAR_from_env": "edited"}
				}
				if path == "guarded" {
					h.api.admissionInputs = &runnercontract.MutationAdmissionReceipt{EnvironmentVars: a.EnvironmentVars}
					guardedEngineApply(t, h, "apply")
				} else {
					applyRunOptionsPlan(t, h)
				}
				var state struct {
					Outputs map[string]struct{ Value json.RawMessage }
				}
				if err := json.Unmarshal(h.api.state, &state); err != nil {
					t.Fatal(err)
				}
				var got any
				if err := json.Unmarshal(state.Outputs["sample"].Value, &got); err != nil {
					t.Fatal(err)
				}
				text, err := json.Marshal(got)
				if err != nil {
					t.Fatal(err)
				}
				if want := `["${planned}",[1,"b",{"c":null}],null,"planned"]`; string(text) != want {
					t.Errorf("applied inputs = %s, want the planned %s", text, want)
				}
				if strings.Contains(runLog(h), password) {
					t.Error("the run's log shows the sensitive value")
				}
			})
		}
	}
}
