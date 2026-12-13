// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package driver

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func verifyRecoveryControllerPeer(conn net.Conn, expected uint32) error {
	socket, ok := conn.(syscall.Conn)
	if !ok {
		return ErrContainerRecoveryUnavailable
	}
	file, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	var credentials *unix.Ucred
	var credErr error
	if err := file.Control(func(fd uintptr) {
		credentials, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if credErr != nil || credentials == nil || credentials.Uid != expected {
		return ErrContainerRecoveryUnavailable
	}
	return nil
}
