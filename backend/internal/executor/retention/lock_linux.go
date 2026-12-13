// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func lockRecord(root *os.Root, name string) (func(), error) {
	handle, err := root.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(handle.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = handle.Close()
		return nil, errors.Join(ErrScopeUnavailable, err)
	}
	return func() { _ = handle.Close() }, nil
}
