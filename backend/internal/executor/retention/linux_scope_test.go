// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"slices"
	"testing"
)

func TestLinuxScopeInitProviderLock(t *testing.T) {
	for _, readonly := range []bool{false, true} {
		args := initArgs(readonly)
		if !slices.Contains(args, "-get=false") || slices.Contains(args, "-lockfile=readonly") != readonly {
			t.Fatalf("readonly %v, init arguments %v", readonly, args)
		}
	}
}
