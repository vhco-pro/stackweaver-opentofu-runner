// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/zclconf/go-cty/cty"
)

// readTFVars writes arts' variables with writeTFVars and reads the file back the way OpenTofu reads
// a variable file: parsed as HCL and evaluated without any variable or function.
func readTFVars(t *testing.T, arts *runnercontract.TofuArtifacts) map[string]cty.Value {
	t.Helper()
	secrets, err := executor.NewSecretDir(t.TempDir())
	if err != nil {
		t.Fatalf("creating the secret directory: %v", err)
	}
	t.Cleanup(func() { _ = secrets.Shred() })
	path, err := writeTFVars(secrets, arts)
	if err != nil {
		t.Fatalf("writeTFVars: %v", err)
	}
	src, err := os.ReadFile(path) //nolint:gosec // G304: the file this test just wrote
	if err != nil {
		t.Fatalf("reading the variable file: %v", err)
	}
	file, diags := hclsyntax.ParseConfig(src, "stackweaver.tfvars", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatalf("the variable file does not parse: %v", diags)
	}
	attrs, diags := file.Body.JustAttributes()
	if diags.HasErrors() {
		t.Fatalf("reading the variable file's attributes: %v", diags)
	}
	values := make(map[string]cty.Value, len(attrs))
	for name, attr := range attrs {
		value, diags := attr.Expr.Value(nil)
		if diags.HasErrors() {
			t.Fatalf("evaluating %s: %v", name, diags)
		}
		values[name] = value
	}
	return values
}

// A variable that is not marked HCL is a string: the engine receives the stored text, template
// markers and control characters included, and the file parses. Each value is written to a file of
// its own, so one that does not parse cannot hide another that arrives changed.
func TestWriteTFVars_StringValuesReachTheEngineAsText(t *testing.T) {
	for name, want := range map[string]string{
		"interpolation":         "arn:aws:iam::*:user/${aws:username}",
		"open_interpolation":    "abc${def",
		"directive":             "p%{w",
		"arithmetic":            "total ${1 + 1}",
		"escaped_interpolation": "kept $${as} it is",
		"escaped_directive":     "kept %%{as} it is",
		"dollar_before_escape":  "a$$${b}",
		"control_character":     "a\x1bb\a\b\f\v",
		"nul":                   "a\x00b",
		"quotes_and_backslash":  `say "hi" \ there`,
		"newline_and_tab":       "line one\n\tline two\r\n",
		"heredoc_shaped":        "<<EOT\nvalue = ${x}\nEOT\n",
		"unicode":               "na\u00efve \u2603 \U0001F600",
		"line_separator":        "a\u2028b",
		"long":                  strings.Repeat("0123456789abcdef ${x} ", 50_000),
		"empty":                 "",
	} {
		t.Run(name, func(t *testing.T) {
			got := readTFVars(t, &runnercontract.TofuArtifacts{Variables: map[string]string{"value": want}})
			value, ok := got["value"]
			if len(got) != 1 || !ok {
				t.Fatalf("read %d variables, want the one written", len(got))
			}
			if value.Type() != cty.String {
				t.Fatalf("the value has type %s, want string", value.Type().FriendlyName())
			}
			if value.AsString() != want {
				t.Errorf("the value = %.80q, want %.80q", value.AsString(), want)
			}
		})
	}
}

// What the engine reads is Unicode text in composed form, which is where an HCL string differs from
// the stored bytes: a decomposed character arrives composed, and bytes that are no UTF-8 arrive as
// the replacement character. The file still parses, and nothing else of the value changes.
func TestWriteTFVars_StringValuesAreComposedUnicode(t *testing.T) {
	for name, tc := range map[string]struct{ stored, want string }{
		"decomposed_accent": {"cafe\u0301 ${x}", "caf\u00e9 ${x}"},
		"invalid_utf8":      {"a\xffb ${x}", "a\ufffdb ${x}"},
	} {
		t.Run(name, func(t *testing.T) {
			got := readTFVars(t, &runnercontract.TofuArtifacts{Variables: map[string]string{"value": tc.stored}})
			if value, ok := got["value"]; !ok || value.Type() != cty.String || value.AsString() != tc.want {
				t.Errorf("the value = %#v, want the string %q", got["value"], tc.want)
			}
		})
	}
}

// An HCL-typed variable is written as the expression it is (AUD-022).
func TestWriteTFVars_HCLValuesStayExpressions(t *testing.T) {
	arts := &runnercontract.TofuArtifacts{
		Variables:    map[string]string{"zones": `["a", "b"]`, "count": "3", "name": "3"},
		VariablesHCL: []string{"zones", "count"},
	}
	got := readTFVars(t, arts)
	if zones := got["zones"]; !zones.Type().IsTupleType() || zones.LengthInt() != 2 {
		t.Errorf("zones = %#v, want a two-element list", zones)
	}
	if count := got["count"]; count.Type() != cty.Number {
		t.Errorf("count has type %s, want number", count.Type().FriendlyName())
	}
	if name := got["name"]; name.Type() != cty.String || name.AsString() != "3" {
		t.Errorf("name = %#v, want the string 3", name)
	}
}
