// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/zclconf/go-cty/cty"
)

// writeRefused writes arts' variables and returns the refusal, failing the test when the file is
// written all the same.
func writeRefused(t *testing.T, arts *runnercontract.TofuArtifacts) error {
	t.Helper()
	secrets, err := executor.NewSecretDir(t.TempDir())
	if err != nil {
		t.Fatalf("creating the secret directory: %v", err)
	}
	t.Cleanup(func() { _ = secrets.Shred() })
	path, err := writeTFVars(secrets, arts)
	if err == nil {
		written, _ := os.ReadFile(path) //nolint:gosec // G304: the file this test just wrote
		t.Fatalf("the variable file was written:\n%s", written)
	}
	// Nothing of the run's variables is left behind, the ones before the refused one included.
	left, readErr := os.ReadDir(secrets.Dir())
	if readErr != nil {
		t.Fatalf("reading the secret directory: %v", readErr)
	}
	for _, entry := range left {
		t.Errorf("the refused write left %s in the secret directory", entry.Name())
	}
	return err
}

// A stored key is older than the check the API applies to new ones. One that is no identifier
// fails the run with a reason that says what to do, and nothing of the run's variables is written:
// such a key would be read as other syntax, and dropping it silently would run the plan without a
// variable its author set.
func TestWriteTFVars_RefusesAKeyThatIsNoIdentifier(t *testing.T) {
	const secret = "hunter2-secret"
	for name, key := range map[string]string{
		"a second assignment":  "region = \"eu\"\nadmin",
		"a value in its place": "hunter3 Secret!",
		"an equals sign":       "a=b",
		"a comment":            "a # b",
		"a space":              "a b",
		"a newline":            "a\nb",
		"a leading digit":      "1st",
		"empty":                "",
	} {
		t.Run(name, func(t *testing.T) {
			err := writeRefused(t, &runnercontract.TofuArtifacts{Variables: map[string]string{key: secret, "fine": "x"}})
			message := err.Error()
			if !strings.Contains(message, "identifier") || !strings.Contains(message, "rename") {
				t.Errorf("the refusal %q does not say what is wrong and what to do", message)
			}
			if strings.Contains(message, secret) || strings.ContainsAny(message, "\n\r") {
				t.Errorf("the refusal %q carries the value or a line break of the key", message)
			}
			// The run's readers need not be the variable's, and a key that is refused may be a
			// value typed into the wrong field: nothing of it is shown.
			for _, part := range strings.FieldsFunc(key, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
				if len(part) > 1 && strings.Contains(strings.ReplaceAll(message, "rename", ""), part) {
					t.Errorf("the refusal %q shows %q of the key", message, part)
				}
			}
		})
	}
}

// A value marked HCL is one expression of literal values. A run whose stored value is anything
// else fails, naming the variable, whose key is an identifier, and never its value.
func TestWriteTFVars_RefusesAnHCLValueThatIsNoExpressionOfLiterals(t *testing.T) {
	const secret = "hunter2-secret"
	for name, value := range map[string]string{
		"a second assignment": "1\nadmin = \"" + secret + "\"",
		"unterminated":        `["` + secret,
		"a reference":         "var." + secret,
		"a function call":     `file("` + secret + `")`,
		"nested too deep":     strings.Repeat("[", 5000) + `"` + secret + `"` + strings.Repeat("]", 5000),
	} {
		t.Run(name, func(t *testing.T) {
			err := writeRefused(t, &runnercontract.TofuArtifacts{
				Variables:    map[string]string{"zones": value, "fine": "x"},
				VariablesHCL: []string{"zones"},
			})
			message := err.Error()
			saysWhy := strings.Contains(message, "expression") || strings.Contains(message, "levels deep")
			if !strings.Contains(message, "zones") || !saysWhy {
				t.Errorf("the refusal %q does not name the variable and what is wrong", message)
			}
			if strings.Contains(message, secret) {
				t.Errorf("the refusal %q quotes the value", message)
			}
		})
	}
}

// An expression that spans lines is one value and reaches the engine as that value, beside its
// neighbours: nothing of it is read as another assignment.
func TestWriteTFVars_HCLValuesThatSpanLinesStayOneValue(t *testing.T) {
	arts := &runnercontract.TofuArtifacts{
		Variables: map[string]string{
			"tags":   "{\n  team = \"core\"\n  env  = \"prod\"\n}",
			"zones":  "[\n  \"a\",\n  \"b\",\n]",
			"sum":    "1 +\n2",
			"text":   "<<EOT\nline one\nline two\nEOT\n",
			"ending": "<<EOT\nlast line\nEOT",
			"noted":  "[1, 2] # a comment",
			"padded": "  [1]  \n",
			"after":  "plain",
		},
		VariablesHCL: []string{"tags", "zones", "sum", "text", "ending", "noted", "padded"},
	}
	got := readTFVars(t, arts)
	if len(got) != len(arts.Variables) {
		t.Fatalf("read %d variables, want %d: %v", len(got), len(arts.Variables), got)
	}
	if tags := got["tags"]; !tags.Type().IsObjectType() || tags.GetAttr("env").AsString() != "prod" {
		t.Errorf("tags = %#v, want an object with env prod", tags)
	}
	if zones := got["zones"]; !zones.Type().IsTupleType() || zones.LengthInt() != 2 {
		t.Errorf("zones = %#v, want two elements", zones)
	}
	if sum := got["sum"]; !sum.RawEquals(cty.NumberIntVal(3)) {
		t.Errorf("sum = %#v, want 3", sum)
	}
	if text := got["text"]; text.Type() != cty.String || text.AsString() != "line one\nline two\n" {
		t.Errorf("text = %#v, want the two lines", text)
	}
	if ending := got["ending"]; ending.Type() != cty.String || ending.AsString() != "last line\n" {
		t.Errorf("ending = %#v, want the heredoc whose closing marker ends the value", ending)
	}
	if noted := got["noted"]; !noted.Type().IsTupleType() || noted.LengthInt() != 2 {
		t.Errorf("noted = %#v, want two elements before the comment", noted)
	}
	if padded := got["padded"]; !padded.Type().IsTupleType() || padded.LengthInt() != 1 {
		t.Errorf("padded = %#v, want one element", padded)
	}
	if after := got["after"]; after.Type() != cty.String || after.AsString() != "plain" {
		t.Errorf("after = %#v, want the string that follows the expressions", after)
	}
}

// An environment variable's name is one name: it holds no equals sign and no NUL, and is not
// empty. The refusal shows nothing of the name or the value.
func TestWorkspaceEnvironmentRefusesANameThatIsNotOneName(t *testing.T) {
	for name, variable := range map[string]string{
		"a reserved name behind an equals sign": "TF_CLI_ARGS=x",
		"an equals sign":                        "A=B",
		"a leading equals sign":                 "=PATH",
		"a NUL":                                 "A\x00B",
		"empty":                                 "",
	} {
		t.Run(name, func(t *testing.T) {
			err := validateWorkspaceEngineEnvironment(map[string]string{variable: "hunter2-secret", "FINE": "x"})
			if err == nil {
				t.Fatalf("%q was accepted", variable)
			}
			message := err.Error()
			if !strings.Contains(message, "name") || strings.Contains(message, "hunter2-secret") || strings.ContainsAny(message, "\x00\n") {
				t.Errorf("the refusal %q does not say what is wrong, or carries the value", message)
			}
			if strings.Contains(message, "TF_CLI_ARGS") || strings.Contains(message, "PATH") || strings.Contains(message, "A?B") {
				t.Errorf("the refusal %q shows the name", message)
			}
		})
	}
	if err := validateWorkspaceEngineEnvironment(map[string]string{"AWS_REGION": "eu-west-1", "lower.case-name": "x"}); err != nil {
		t.Errorf("ordinary names refused: %v", err)
	}
}

// Only a plan reads the run's variables. An apply applies the saved plan, so a variable that was
// changed or attached after the plan, to something a plan would refuse, does not fail the apply,
// and no variable file is written for it.
func TestExecute_ApplyDoesNotReadTheRunsVariables(t *testing.T) {
	h := newTofuHarness(t, "run-apply-vars")
	if res := h.execute(t, "plan"); res.Status != "completed" {
		t.Fatalf("plan = %+v", res)
	}
	sum := sha256.Sum256(h.api.plan)
	h.api.artifacts.StateInput = &runnercontract.PlanStateDescriptor{}
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{
		Path: "/api/v2/runner/jobs/run-apply-vars/plan", SizeBytes: int64(len(h.api.plan)), SHA256: hex.EncodeToString(sum[:]),
		StateInput: h.api.artifacts.StateInput, InvocationSHA256: h.api.planInvocation, EngineSHA256: h.api.planEngine,
	}
	if err := os.WriteFile(filepath.Join(h.record, "calls"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.api.artifacts.Variables = map[string]string{"a key": "x", "zones": "[unfinished"}
	h.api.artifacts.VariablesHCL = []string{"zones"}
	if res := h.execute(t, "apply"); res.Status != "completed" {
		t.Fatalf("apply = %+v, want it to apply the saved plan whatever the variables are now", res)
	}
	if calls := h.read(t, "calls"); strings.Contains(calls, "-var-file") {
		t.Errorf("the apply passed a variable file:\n%s", calls)
	}

	// The plan of the same variables is refused, before the engine is started.
	if err := os.WriteFile(filepath.Join(h.record, "calls"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.api.artifacts.Plan, h.api.artifacts.StateInput = nil, nil
	res := h.execute(t, "plan")
	if res.Status != "failed" || res.Err == nil || !strings.Contains(res.Err.Error(), "identifier") {
		t.Fatalf("plan = %+v, want it refused for the key", res)
	}
	if calls := h.read(t, "calls"); strings.Contains(calls, "plan") {
		t.Errorf("the engine planned all the same:\n%s", calls)
	}
}
