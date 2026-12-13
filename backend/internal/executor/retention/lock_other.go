// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !linux

package retention

import "os"

func lockRecord(_ *os.Root, _ string) (func(), error) {
	return nil, ErrScopeUnavailable
}
