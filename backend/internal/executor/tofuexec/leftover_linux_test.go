// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A process the plan command leaves running in its group, as a local-exec `nohup ... &` does, is
// stopped when the command ends, on every driver (#1426).
func TestExecute_PlanLeavesNoProcessInItsGroup(t *testing.T) {
	marker := fmt.Sprintf("%d.%d", 100000+time.Now().Nanosecond()%800000, os.Getpid())
	h := newTofuHarness(t, "run-plan-leftover")
	if err := os.WriteFile(filepath.Join(h.record, "leave"), []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := h.execute(t, "plan-only"); res.Status != "completed" {
		t.Fatalf("plan-only = %+v", res)
	}
	var left []string
	paths, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), marker) { //nolint:gosec // a /proc path from the glob
			stat, _ := os.ReadFile(filepath.Join(filepath.Dir(p), "stat")) //nolint:gosec // a /proc path from the glob
			if i := strings.LastIndexByte(string(stat), ')'); i >= 0 && strings.HasPrefix(strings.TrimSpace(string(stat[i+1:])), "Z") {
				continue
			}
			left = append(left, p)
			var pid int
			if _, err := fmt.Sscanf(filepath.Base(filepath.Dir(p)), "%d", &pid); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	}
	if len(left) != 0 {
		t.Fatalf("the plan's background process is still running: %v", left)
	}
}
