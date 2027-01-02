// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"io"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
)

func TestPlannedVariables(t *testing.T) {
	const plan = `{"variables":{"big":{"value":123456789012345678901234567890},"none":{"value":null},"text":{"value":"${a}"}}}`
	const values = `{"big":123456789012345678901234567890,"none":null,"text":"${a}"}`
	for _, tc := range []struct{ name, version, plan, want string }{
		{"before 1.11", "1.10.10", plan, ""},
		{"first version that compares", "1.11.0", plan, values},
		{"later version", "1.13.14", plan, values},
		{"two-digit minor version", "1.100.0", plan, values},
		{"no variables", "1.13.14", `{}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := plannedVariables(tc.version, []byte(tc.plan))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("planned variables = %s, want %s", got, tc.want)
			}
		})
	}
	if _, err := plannedVariables("1.13.14", []byte(`{"variables":[]}`)); err == nil {
		t.Error("an unreadable plan was accepted")
	}
}

// Without the file the apply runs as it would have without this feature, so a plan that does not read
// as expected must not stop it. A file that cannot be written must.
func TestWritePlannedVariables(t *testing.T) {
	secrets, err := executor.NewSecretDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, plan := range []string{`{"variables":[]}`, `{"variables`, ``} {
		if file, err := writePlannedVariables(secrets, "1.13.14", []byte(plan)); err != nil || file != "" {
			t.Errorf("plan %q gave the file %q and error %v, want an apply without the file", plan, file, err)
		}
	}
	if err := secrets.Shred(); err != nil {
		t.Fatal(err)
	}
	if _, err := writePlannedVariables(secrets, "1.13.14", []byte(`{"variables":{"a":{"value":1}}}`)); err == nil {
		t.Error("the apply went on without the file it could not write")
	}
}

func TestPlanJSONBufferKeepsItsLimit(t *testing.T) {
	shown := planJSONBuffer{limit: 4}
	// Through io.Copy from a plain reader, as a command's output arrives.
	if _, err := io.Copy(&shown, struct{ io.Reader }{strings.NewReader("12345")}); err == nil {
		t.Errorf("held %q, want a refusal above the limit", shown.content.String())
	}
}
