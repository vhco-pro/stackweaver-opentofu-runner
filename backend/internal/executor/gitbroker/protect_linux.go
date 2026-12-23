// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package gitbroker

import "golang.org/x/sys/unix"

// protectProcess makes this process non-dumpable: another process of the same user can then neither
// read its memory nor open its descriptors under /proc.
func protectProcess() error { return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }
