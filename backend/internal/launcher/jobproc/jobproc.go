// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package jobproc keeps the processes a job starts from outliving it (#1426).
//
// On the in-process driver a job's processes run as the launcher's user, the same user as every
// later job, so a process left behind could read a later job's environment and secret files. Three
// parts close that:
//
//   - Isolate starts each job command in a session and process group of its own, so stopping the
//     command stops everything it started that stayed in its group, and Settle kills what is left
//     in the group when the command ends.
//   - EnableSubreaper makes the launcher the reaper of every orphan its jobs leave, so a process
//     that leaves its group (setsid, a double fork) stays a descendant of the launcher.
//   - Sweep kills and reaps every descendant of the launcher except the helpers the launcher runs
//     for itself through RunHelper. The in-process driver runs it whenever no job is running, before
//     it places the next one.
//
// The sweep fails closed: a process the launcher starts without RunHelper is a job's process to it.
// On other systems than Linux the package only isolates and settles commands.
package jobproc

import (
	"errors"
	"os"
	"os/exec"
	"sync"
)

// Result is what a sweep did: how many leftovers it killed, and the IDs of descendants it may not
// signal because they run as another user.
type Result struct {
	Killed  int
	Foreign []int
}

// ErrNotSwept is returned by Sweep when descendants remain after its rounds.
var ErrNotSwept = errors.New("processes left by an earlier job could not be stopped")

// helpers holds the session of every running helper: a sweep spares those sessions. gate keeps a
// sweep from running while a helper is between its start and its registration.
var (
	gate    sync.RWMutex
	helpers sync.Map // session ID (int) -> struct{}
)

// RunHelper runs cmd, a process the launcher starts for itself and not for a job (a cache
// verification, a toolchain probe), like cmd.Run, in a session of its own that a sweep spares.
func RunHelper(cmd *exec.Cmd) error {
	setSession(cmd)
	gate.RLock()
	err := cmd.Start()
	if err == nil {
		helpers.Store(cmd.Process.Pid, struct{}{})
	}
	gate.RUnlock()
	if err != nil {
		return err
	}
	defer helpers.Delete(cmd.Process.Pid)
	return cmd.Wait()
}

// isHelperSession reports whether sid is the session of a running helper.
func isHelperSession(sid int) bool {
	_, ok := helpers.Load(sid)
	return ok
}

// Isolate makes cmd, not yet started, start in a session and process group of its own, and makes
// its context's end kill that whole group rather than the command alone. A command that already
// sets its own process attributes is left as it is; otherwise Isolate replaces cmd.Cancel, so a
// caller that wants another stop signal sets cmd.Cancel after Isolate.
func Isolate(cmd *exec.Cmd) {
	if cmd.SysProcAttr != nil || cmd.Process != nil {
		return
	}
	setSession(cmd)
	cmd.Cancel = func() error { return killGroup(cmd) }
}

// killGroup kills the process group cmd leads.
func killGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	if !leadsGroup(cmd) {
		return cmd.Process.Kill()
	}
	if err := signalGroup(cmd.Process.Pid); err != nil {
		return os.ErrProcessDone
	}
	return nil
}
