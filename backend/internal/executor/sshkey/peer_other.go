// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !linux

package sshkey

import "net"

// DescendsFrom refuses every peer where the kernel cannot name it: the callers serve Linux only.
func DescendsFrom(*net.UnixConn, int) error { return ErrNotDescendant }
