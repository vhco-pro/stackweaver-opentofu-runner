// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !unix

package ansibleexec

// stackLimit is unknown where no such limit exists.
func stackLimit() (uint64, bool) { return 0, false }
