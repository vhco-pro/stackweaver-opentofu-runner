// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"os"
	"path/filepath"
	"testing"
)

// testStage is the environment of a job without a deployment's settings, whose secret directory is dir.
func testStage(t *testing.T, dir string) stageEnv {
	t.Helper()
	stages, err := newStageEnv(nil, dir)
	if err != nil {
		t.Fatal(err)
	}
	return stages
}

// writeFile creates parent dirs and writes a file under root.
func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
