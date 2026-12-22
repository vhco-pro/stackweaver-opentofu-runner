// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package jobproc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// sweepRounds bounds how often a sweep kills what it finds; a process forking while it is killed
// is caught in the next round.
const sweepRounds = 200

func setSession(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
}

// leadsGroup reports whether cmd was started as the leader of its own process group.
func leadsGroup(cmd *exec.Cmd) bool {
	a := cmd.SysProcAttr
	return a != nil && (a.Setsid || (a.Setpgid && a.Pgid == 0))
}

func signalGroup(pgid int) error {
	return unix.Kill(-pgid, unix.SIGKILL)
}

// Settle blocks until cmd, started by the caller, exits, then kills whatever is left in the process
// group it leads, before the caller reaps it with cmd.Wait. The leader stays unreaped until then,
// so its ID cannot pass to another process before the group is killed. It does nothing for a
// command that does not lead its own group.
func Settle(cmd *exec.Cmd) {
	if cmd.Process == nil || !leadsGroup(cmd) {
		return
	}
	pid := cmd.Process.Pid
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(err, unix.EINTR) {
			if err != nil {
				return
			}
			break
		}
	}
	_ = signalGroup(pid)
}

// EnableSubreaper makes this process the reaper of every orphan among its descendants, so a job's
// process that leaves its parent stays a descendant of the launcher for Sweep to find.
func EnableSubreaper() error {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("making the launcher the reaper of its jobs' processes: %w", err)
	}
	return nil
}

// proc is what a sweep reads of one process.
type proc struct {
	pid, ppid, sid int
	zombie         bool
}

// Sweep kills and reaps every descendant of this process outside a running helper's session,
// round after round until none is left, and returns how many it killed. It must run only while no
// job of this process runs: it treats every such descendant as a leftover. It reaps only the
// leftovers, never a helper, so a helper's own wait is undisturbed.
//
// A descendant this process may not signal runs as another user, such as a job's sudo: it is
// outside the threat of a same-user leftover reading a later job, so the sweep reports it in
// Result.Foreign and does not wait for it. A zombie whose parent is not this process is already
// dead and is left to that parent.
func Sweep(ctx context.Context) (Result, error) {
	gate.Lock()
	defer gate.Unlock()
	self := os.Getpid()
	killed, foreign := map[int]bool{}, map[int]bool{}
	result := func() Result {
		r := Result{Killed: len(killed)}
		for pid := range foreign {
			r.Foreign = append(r.Foreign, pid)
		}
		return r
	}
	for range sweepRounds {
		left, err := leftovers(self)
		if err != nil {
			return result(), err
		}
		pending := 0
		for _, p := range left {
			switch {
			case p.zombie && p.ppid == self:
				var ws unix.WaitStatus
				_, _ = unix.Wait4(p.pid, &ws, unix.WNOHANG, nil)
				pending++
			case p.zombie, foreign[p.pid]:
			default:
				switch err := unix.Kill(p.pid, unix.SIGKILL); {
				case err == nil:
					killed[p.pid] = true
					pending++
				case errors.Is(err, unix.EPERM):
					foreign[p.pid] = true
				}
			}
		}
		if pending == 0 {
			return result(), nil
		}
		select {
		case <-ctx.Done():
			return result(), fmt.Errorf("%w: %w", ErrNotSwept, ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	return result(), ErrNotSwept
}

// leftovers returns the descendants of self that no running helper's session holds.
func leftovers(self int) ([]proc, error) {
	all, err := processes()
	if err != nil {
		return nil, err
	}
	children := map[int][]proc{}
	for _, p := range all {
		children[p.ppid] = append(children[p.ppid], p)
	}
	var out []proc
	queue := []int{self}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		for _, c := range children[pid] {
			if c.pid == self || isHelperSession(c.sid) {
				continue
			}
			out = append(out, c)
			queue = append(queue, c.pid)
		}
	}
	return out, nil
}

// processes reads every process in /proc.
func processes() ([]proc, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("listing processes: %w", err)
	}
	out := make([]proc, 0, len(entries))
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		p, ok := readProc(pid)
		if ok {
			out = append(out, p)
		}
	}
	return out, nil
}

// readProc parses /proc/<pid>/stat; a process that ended meanwhile is skipped.
func readProc(pid int) (proc, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return proc{}, false
	}
	// The command name is in parentheses and may hold anything, so the fields start after the
	// last ')': state, ppid, pgrp, session.
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return proc{}, false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 4 {
		return proc{}, false
	}
	ppid, err1 := strconv.Atoi(f[1])
	sid, err2 := strconv.Atoi(f[3])
	if err1 != nil || err2 != nil {
		return proc{}, false
	}
	return proc{pid: pid, ppid: ppid, sid: sid, zombie: f[0] == "Z" || f[0] == "X"}, true
}
