// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/zclconf/go-cty/cty"
)

func applyVariableCases() []struct {
	name  string
	files map[string]string
	want  cty.Value
} {
	const token = `variable "token" { ephemeral = true }`
	return []struct {
		name  string
		files map[string]string
		want  cty.Value
	}{
		{"native", map[string]string{
			"main.tf": token + `
variable "missing" { ephemeral = true }
variable "ordinary" {}
variable "shadowed" {}
variable "disabled" { ephemeral = true }`,
			"old.tf":      `variable "shadowed" { ephemeral = true }`,
			"old.tofu":    "",
			".hidden.tf":  `variable "ordinary" { ephemeral = true }`,
			"override.tf": `variable "disabled" { ephemeral = false }`,
		}, cty.StringVal("current")},
		{"JSON", map[string]string{"main.tf.json": `{"variable":{"token":{"ephemeral":true},"missing":{"ephemeral":true},"ordinary":{}}}`}, cty.TupleVal([]cty.Value{cty.NumberIntVal(42)})},
		{"ordinary only", map[string]string{"main.tf": `variable "ordinary" {}`}, cty.NilVal},
		{"missing only", map[string]string{"main.tf": `variable "missing" { ephemeral = true }`}, cty.NilVal},
	}
}

func applyConfig(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestExecute_ApplyVariables(t *testing.T) {
	for _, phase := range []string{"apply", "apply-destroy"} {
		for _, tc := range applyVariableCases() {
			t.Run(phase+"/"+tc.name, func(t *testing.T) {
				h := newTofuHarness(t, "run-variables")
				arts := &h.api.artifacts
				arts.TofuVersion = "0.0.0-applyvars"
				installStub(t, arts.TofuVersion, strings.Replace(stubTofu, "apply)\n", `apply)
  for a in "$@"; do case "$a" in -var-file=*) cp "${a#-var-file=}" "$rec/applyvars" || exit 1 ;; esac; done
`, 1))
				arts.ConfigTarball = applyConfig(t, tc.files)
				arts.Variables = map[string]string{"token": "planned", "ordinary": "one", "disabled": "two", "shadowed": "three"}
				if res := h.execute(t, strings.Replace(phase, "apply", "plan", 1)); res.Status != "completed" {
					t.Fatalf("plan = %+v", res)
				}
				sum := sha256.Sum256(h.api.plan)
				arts.StateInput = &runnercontract.PlanStateDescriptor{}
				arts.Plan = &runnercontract.PlanDescriptor{
					Path: "/api/v2/runner/jobs/run-variables/plan", SizeBytes: int64(len(h.api.plan)), SHA256: hex.EncodeToString(sum[:]),
					StateInput: arts.StateInput, InvocationSHA256: h.api.planInvocation, EngineSHA256: h.api.planEngine,
				}
				arts.Variables["token"] = "current"
				if tc.name == "JSON" {
					arts.Variables["token"] = "[42]"
					arts.VariablesHCL = []string{"token"}
				}
				if res := h.execute(t, phase); res.Status != "completed" {
					t.Fatalf("apply = %+v", res)
				}
				for line := range strings.SplitSeq(h.read(t, "calls"), "\n") {
					if strings.HasPrefix(line, "apply ") {
						args := strings.Fields(line)
						checkApplyVars(t, args, h.read(t, "applyvars"), tc.want, filepath.Dir(args[len(args)-1]))
						return
					}
				}
				t.Fatal("engine did not run apply")
			})
		}
	}
}

func checkApplyVars(t *testing.T, args []string, content string, want cty.Value, secretDir string) {
	t.Helper()
	if want == cty.NilVal {
		if len(args) != 4 || strings.Contains(strings.Join(args, " "), "-var-file") {
			t.Fatalf("unexpected apply arguments %q", args)
		}
		return
	}
	if len(args) != 5 || !strings.HasPrefix(args[3], "-var-file=") || filepath.Dir(strings.TrimPrefix(args[3], "-var-file=")) != secretDir {
		t.Fatalf("apply arguments = %q, want one variable file in the secret directory", args)
	}
	file, diagnostics := hclsyntax.ParseConfig([]byte(content), "apply.tfvars", hcl.InitialPos)
	if diagnostics.HasErrors() {
		t.Fatal(diagnostics)
	}
	attrs, diagnostics := file.Body.JustAttributes()
	if diagnostics.HasErrors() || len(attrs) != 1 || attrs["token"] == nil {
		t.Fatalf("apply variables = %v, want token alone", attrs)
	}
	got, diagnostics := attrs["token"].Expr.Value(nil)
	if diagnostics.HasErrors() || !got.RawEquals(want) {
		t.Fatalf("token = %v, want %v", got, want)
	}
}
