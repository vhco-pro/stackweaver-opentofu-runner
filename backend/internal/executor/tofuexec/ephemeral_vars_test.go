// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestEphemeralVariables(t *testing.T) {
	const enabled = `variable "token" { ephemeral = true }`
	const disabled = `variable "token" { ephemeral = false }`
	const jsonEnabled = `{"variable":{"token":{"ephemeral":true}}}`
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"native", map[string]string{"main.tf": enabled}, []string{"token"}},
		{"JSON", map[string]string{"main.tofu.json": jsonEnabled}, []string{"token"}},
		{"shadowed", map[string]string{"main.tf": enabled, "main.tofu": disabled}, nil},
		{"shadowed JSON", map[string]string{"main.tf.json": jsonEnabled, "main.tofu.json": "{}"}, nil},
		{"ignored", map[string]string{".hidden.tf": enabled, "backup.tf~": enabled, "child/main.tf": enabled}, nil},
		{"override off", map[string]string{"z.tf": enabled, "override.tf": disabled}, nil},
		{"ordered overrides", map[string]string{"z.tf": disabled, "a_override.tf": enabled, "b_override.tofu.json": `{"variable":{"token":{"description":"test"}}}`}, []string{"token"}},
		{"expression", map[string]string{"main.tf": `variable "token" { ephemeral = true && true }`}, nil},
		{"JSON string", map[string]string{"main.tf.json": `{"variable":{"token":{"ephemeral":"true"}}}`}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tc.files {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := ephemeralVariables(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ephemeral variables = %v, want %v", got, tc.want)
			}
		})
	}
}
