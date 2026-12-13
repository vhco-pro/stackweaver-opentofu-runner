// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !linux

package driver

import "net"

func verifyRecoveryControllerPeer(net.Conn, uint32) error {
	return ErrContainerRecoveryUnavailable
}
