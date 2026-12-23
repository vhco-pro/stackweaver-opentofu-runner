// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !linux

package gitbroker

import "net"

// descendsFrom refuses every peer where the kernel cannot name it: the broker serves Linux only.
func descendsFrom(*net.UnixConn, int) error { return errNotDescendant }
