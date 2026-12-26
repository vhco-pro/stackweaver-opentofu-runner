// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package jobproc

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func marker() string { return fmt.Sprintf("%d.%d", 100000+time.Now().Nanosecond()%800000, os.Getpid()) }

func running(marker string) bool {
	paths, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // a /proc path from the glob
		if err != nil || !strings.Contains(string(b), marker) {
			continue
		}
		stat, err := os.ReadFile(filepath.Join(filepath.Dir(p), "stat"))
		if err == nil {
			if f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:])); len(f) > 0 && f[0] != "Z" {
				return true
			}
		}
	}
	return false
}

// A sweep kills an orphan that left its group and session, and spares a running helper (#1426).
func TestSweepKillsOrphansAndSparesHelpers(t *testing.T) {
	if err := EnableSubreaper(); err != nil {
		t.Fatal(err)
	}
	orphan, helper := marker(), marker()
	if err := exec.CommandContext(t.Context(), "sh", "-c", fmt.Sprintf("(setsid sleep %s </dev/null >/dev/null 2>&1 &)", orphan)).Run(); err != nil { //nolint:gosec // the test's own script
		t.Fatal(err)
	}
	helperDone := make(chan error, 1)
	go func() {
		helperDone <- RunHelper(exec.CommandContext(context.WithoutCancel(t.Context()), "sh", "-c", "sleep "+helper+" & sleep 1; wait")) //nolint:gosec // the test's own script
	}()
	for deadline := time.Now().Add(5 * time.Second); !running(orphan) || !running(helper); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the test's processes did not start")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r, err := Sweep(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r.Killed < 1 || running(orphan) {
		t.Fatalf("swept %d processes; the orphan is running: %v", r.Killed, running(orphan))
	}
	if !running(helper) {
		t.Fatal("the sweep killed a helper's process")
	}
	_ = exec.CommandContext(t.Context(), "pkill", "-f", helper).Run() //nolint:gosec // the test's own marker
	select {
	case err := <-helperDone:
		_ = err
	case <-time.After(10 * time.Second):
		t.Fatal("the helper did not finish")
	}
}
