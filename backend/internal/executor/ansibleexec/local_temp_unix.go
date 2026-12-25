// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build unix

package ansibleexec

import "golang.org/x/sys/unix"

// mayWriteAndEnter reports whether this process may create entries in the directory at path.
func mayWriteAndEnter(path string) bool {
	return unix.Access(path, unix.W_OK|unix.X_OK) == nil
}
