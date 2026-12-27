// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build unix

package ansibleexec

import "syscall"

// stackLimit is the stack size a new process may have, when the system names one.
func stackLimit() (uint64, bool) {
	var stack syscall.Rlimit
	err := syscall.Getrlimit(syscall.RLIMIT_STACK, &stack)
	return stack.Cur, err == nil
}
