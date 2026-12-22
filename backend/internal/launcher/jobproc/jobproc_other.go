// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !linux

package jobproc

import (
	"context"
	"os/exec"
)

// setSession is a no-op where the process attributes differ; the in-process driver isolates jobs
// on Linux only.
func setSession(*exec.Cmd) {}

func leadsGroup(*exec.Cmd) bool { return false }

func signalGroup(int) error { return nil }

// Settle does nothing outside Linux.
func Settle(*exec.Cmd) {}

// EnableSubreaper does nothing outside Linux.
func EnableSubreaper() error { return nil }

// Sweep does nothing outside Linux.
func Sweep(context.Context) (Result, error) { return Result{}, nil }
