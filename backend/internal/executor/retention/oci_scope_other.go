// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !linux

package retention

func EnterOCIScope([]string) error {
	return ErrScopeUnavailable
}

func ExecOCIAuxiliary([]string) error {
	return ErrScopeUnavailable
}
