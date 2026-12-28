// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParsePlanJSON_RefreshOnlyChanges(t *testing.T) {
	for _, tt := range []struct {
		name    string
		refresh bool
		want    bool
		outputs int
	}{
		{"resource-drift", true, true, 0},
		{"output-only", true, true, 1},
		{"no-op", true, false, 0},
		{"ordinary-drift", false, false, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "core", "models", "testdata", "refresh-only", tt.name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			got := parsePlanJSON(string(raw), tt.refresh)
			want := planMetadata{HasChanges: tt.want, OutputChanges: tt.outputs}
			if got != want {
				t.Errorf("plan metadata = %+v, want %+v", got, want)
			}
		})
	}
}
