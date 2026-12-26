// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package executor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// liveMarked returns the live processes whose command line holds marker and kills them when the
// test ends, so that a failing test leaks nothing.
func liveMarked(t *testing.T, marker string) []int {
	t.Helper()
	find := func() []int {
		paths, _ := filepath.Glob("/proc/[0-9]*/cmdline")
		var out []int
		for _, p := range paths {
			b, err := os.ReadFile(p) //nolint:gosec // a /proc path from the glob
			if err != nil || !strings.Contains(string(b), marker) {
				continue
			}
			stat, err := os.ReadFile(filepath.Join(filepath.Dir(p), "stat"))
			if err != nil {
				continue
			}
			if f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:])); len(f) > 0 && f[0] == "Z" {
				continue
			}
			pid, _ := strconv.Atoi(filepath.Base(filepath.Dir(p)))
			out = append(out, pid)
		}
		return out
	}
	t.Cleanup(func() {
		for _, pid := range find() {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	// A killed process can take a moment to be gone from /proc.
	var left []int
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if left = find(); len(left) == 0 {
			return nil
		}
	}
	return left
}

func marker() string { return fmt.Sprintf("%d.%d", 100000+time.Now().Nanosecond()%800000, os.Getpid()) }

// What a command leaves running in its process group when it exits is killed with it (#1426).
func TestRunKillsWhatACommandLeftInItsGroup(t *testing.T) {
	m := marker()
	cmd := exec.CommandContext(t.Context(), "sh", "-c", fmt.Sprintf("nohup sleep %s >/dev/null 2>&1 & exit 0", m)) //nolint:gosec // the test's own script
	if err := Run(t.Context(), cmd); err != nil {
		t.Fatal(err)
	}
	if left := liveMarked(t, m); len(left) != 0 {
		t.Fatalf("processes %v the command started are still running", left)
	}
}

// Stopping a command stops every process in its group, not the command alone (#1426).
func TestRunStopsTheWholeGroupOfAStoppedCommand(t *testing.T) {
	shortOrphanPipeWait(t)
	m := marker()
	ctx, cancel := context.WithCancel(t.Context())
	cmd := AuxiliaryCommand(ctx, "sh", "-c", fmt.Sprintf("sleep %s; true", m))
	done := runAsync(ctx, cmd)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if len(liveMarkedNow(m)) > 0 {
			break
		}
	}
	cancel()
	select {
	case err := <-done:
		_ = err
	case <-time.After(5 * time.Second):
		t.Fatal("the stopped command did not return")
	}
	if left := liveMarked(t, m); len(left) != 0 {
		t.Fatalf("processes %v of the stopped command are still running", left)
	}
}

// liveMarkedNow reports, without waiting or cleaning up, which processes hold marker.
func liveMarkedNow(marker string) []string {
	paths, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	var out []string
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), marker) { //nolint:gosec // a /proc path from the glob
			out = append(out, p)
		}
	}
	return out
}

// A job command leads a session and process group of its own, so the launcher's helpers and the
// launcher itself are outside it.
func TestAuxiliaryCommandLeadsItsOwnSession(t *testing.T) {
	cmd := AuxiliaryCommand(t.Context(), "sh", "-c", `echo $$; cut -d' ' -f6 /proc/$$/stat`)
	out, err := Output(t.Context(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(out))
	if len(f) != 2 || f[0] != f[1] {
		t.Fatalf("pid and session = %q, want the command to lead its session", f)
	}
}
