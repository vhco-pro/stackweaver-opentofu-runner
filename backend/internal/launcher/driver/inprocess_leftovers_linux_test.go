// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package driver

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

// sleepMarker is a sleep duration no other process on the host uses, to find a test's processes.
func sleepMarker() string {
	return fmt.Sprintf("%d.%d", 100000+time.Now().Nanosecond()%800000, os.Getpid())
}

// withMarker returns the PIDs of the live processes whose command line holds marker, and kills
// them when the test ends so that a failing test leaks nothing.
func withMarker(t *testing.T, marker string) []int {
	t.Helper()
	t.Cleanup(func() {
		for _, pid := range markedPIDs(marker) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	return markedPIDs(marker)
}

func markedPIDs(marker string) []int {
	paths, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	var out []int
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // a /proc path from the glob
		if err != nil || !strings.Contains(string(b), marker) {
			continue
		}
		pid, _ := strconv.Atoi(filepath.Base(filepath.Dir(p)))
		if stat, err := os.ReadFile(filepath.Join(filepath.Dir(p), "stat")); err == nil {
			if f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:])); len(f) > 0 && f[0] == "Z" {
				continue
			}
		}
		out = append(out, pid)
	}
	return out
}

// A job whose command starts processes in the background and exits, as an OpenTofu local-exec
// provisioner running `nohup ... &` or a daemon that calls setsid does, leaves nothing running once
// the in-process driver reports the job ended (#1426).
func TestInProcessStopsWhatAJobLeftBehind(t *testing.T) {
	marker := sleepMarker()
	script := fmt.Sprintf(`nohup sleep %[1]s >/dev/null 2>&1 &
(setsid sleep %[1]s </dev/null >/dev/null 2>&1 &)
exit 0`, marker)
	d := &InProcess{ReapLeftovers: true, Executors: map[string]ExecutorFunc{"tofu": func(ctx context.Context, _ Invocation) int {
		if err := exec.CommandContext(ctx, "sh", "-c", script).Run(); err != nil { //nolint:gosec // the test's own script
			t.Errorf("job command: %v", err)
			return 1
		}
		deadline := time.Now().Add(5 * time.Second)
		for len(markedPIDs(marker)) < 2 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if n := len(markedPIDs(marker)); n != 2 {
			t.Errorf("the job started %d background processes, want 2", n)
		}
		return 0
	}}}
	p, err := d.Place(t.Context(), Request{JobID: "run-leftovers", Attempt: 1, Kind: "tofu"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := d.Wait(ctx, p); err != nil {
		t.Fatal(err)
	}
	if left := withMarker(t, marker); len(left) != 0 {
		t.Fatalf("processes %v of the finished job are still running", left)
	}
}

// A job stopped by Kill leaves nothing running either.
func TestInProcessStopsWhatAKilledJobLeftBehind(t *testing.T) {
	marker := sleepMarker()
	started := make(chan struct{})
	d := &InProcess{ReapLeftovers: true, Executors: map[string]ExecutorFunc{"tofu": func(ctx context.Context, _ Invocation) int {
		cmd := exec.CommandContext(ctx, "sh", "-c", fmt.Sprintf("(setsid sleep %[1]s </dev/null >/dev/null 2>&1 &); sleep %[1]s", marker)) //nolint:gosec // the test's own script
		if err := cmd.Start(); err != nil {
			t.Errorf("job command: %v", err)
			return 1
		}
		close(started)
		_ = cmd.Wait()
		return 1
	}}}
	p, err := d.Place(t.Context(), Request{JobID: "run-killed-leftovers", Attempt: 1, Kind: "tofu"})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	deadline := time.Now().Add(5 * time.Second)
	for len(markedPIDs(marker)) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if err := d.Kill(t.Context(), p, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if left := withMarker(t, marker); len(left) != 0 {
		t.Fatalf("processes %v of the stopped job are still running", left)
	}
}
