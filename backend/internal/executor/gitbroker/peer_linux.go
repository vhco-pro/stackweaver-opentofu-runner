// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package gitbroker

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// descendsFrom reports whether the peer of conn, read with SO_PEERCRED, is root or one of its
// descendants. A concurrent job on the same launcher runs under another executor, so its helpers are
// refused even though they share the user.
func descendsFrom(conn *net.UnixConn, root int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if credErr != nil {
		return credErr
	}
	return descends(int(cred.Pid), root, parentOf)
}

// descends walks pid's ancestry through parent until it meets root. root may be 1: on the container
// and Kubernetes drivers the executor is its container's first process, so the walk compares a
// process with root before it stops at the top of the tree.
func descends(pid, root int, parent func(int) (int, error)) error {
	for seen := 0; seen < 256; seen++ {
		if pid == root {
			return nil
		}
		if pid <= 1 {
			break
		}
		next, err := parent(pid)
		if err != nil {
			return fmt.Errorf("reading the peer's ancestry: %w", err)
		}
		pid = next
	}
	return errNotDescendant
}

func parentOf(pid int) (int, error) {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	// The command name is in parentheses and may hold spaces; the fields after it are fixed.
	s := string(stat)
	end := strings.LastIndexByte(s, ')')
	if end < 0 {
		return 0, fmt.Errorf("unreadable stat for %d", pid)
	}
	fields := strings.Fields(s[end+1:])
	if len(fields) < 2 {
		return 0, fmt.Errorf("unreadable stat for %d", pid)
	}
	return strconv.Atoi(fields[1])
}
