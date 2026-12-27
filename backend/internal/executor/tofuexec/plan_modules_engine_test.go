// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestPlanModulesWithTheRealEngine (AC-11) plans a configuration whose git::file module exists, deletes
// the module's repository, and applies the saved plan in a new working directory and a new data
// directory, as guarded apply allocates them, with only the restored archive. Set
// STACKWEAVER_TEST_TOFU to the OpenTofu binary the job image pins.
func TestPlanModulesWithTheRealEngine(t *testing.T) {
	tofuBin := os.Getenv("STACKWEAVER_TEST_TOFU")
	if tofuBin == "" {
		t.Skip("STACKWEAVER_TEST_TOFU names no OpenTofu binary")
	}
	root := t.TempDir()
	repo := filepath.Join(root, "module-repo")
	writeTree(t, repo, map[string]string{"main.tf": "output \"v\" { value = \"from-private-module\" }\n"})
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"-c", "user.email=test@example.invalid", "-c", "user.name=test", "commit", "-qm", "module"},
	} {
		cmd := exec.CommandContext(t.Context(), "git", args...) //nolint:gosec // G204: fixed git arguments of the test
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	config := "module \"m\" {\n  source = \"git::file://" + repo + "\"\n}\noutput \"o\" { value = module.m.v }\n"

	run := func(dir, data string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), tofuBin, args...) //nolint:gosec // G204: the OpenTofu binary the tester names
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "TF_DATA_DIR="+data, "TF_IN_AUTOMATION=1", "TF_CLI_CONFIG_FILE=/dev/null")
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err != nil {
			t.Fatalf("tofu %v: %v\n%s", args, err, out.String())
		}
		return out.String()
	}

	planDir, planData := filepath.Join(root, "plan"), filepath.Join(root, "plan-data")
	writeTree(t, planDir, map[string]string{"main.tf": config})
	run(planDir, planData, "init", "-no-color", "-input=false")
	planFile := filepath.Join(root, "saved.tfplan")
	run(planDir, planData, "plan", "-no-color", "-input=false", "-out="+planFile)
	archive, err := archiveModules(planData, nil)
	if err != nil || archive == nil {
		t.Fatalf("archiving the installed modules: %v", err)
	}

	if err := os.RemoveAll(repo); err != nil {
		t.Fatal(err)
	}

	applyDir, applyData := filepath.Join(root, "apply"), filepath.Join(root, "apply-data")
	writeTree(t, applyDir, map[string]string{"main.tf": config})
	if err := os.MkdirAll(applyData, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := extractModules(bytes.NewReader(archive), applyData); err != nil {
		t.Fatal(err)
	}
	run(applyDir, applyData, "init", "-no-color", "-input=false", "-reconfigure", "-get=false")
	out := run(applyDir, applyData, "apply", "-no-color", "-input=false", planFile)
	if !strings.Contains(out, "from-private-module") {
		t.Fatalf("the saved plan did not apply the module's output:\n%s", out)
	}
}
