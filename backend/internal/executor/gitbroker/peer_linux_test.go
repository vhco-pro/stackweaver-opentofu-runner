// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package gitbroker

import (
	"errors"
	"testing"
)

// TestDescends covers the ancestry walk, including an executor that is its container's first
// process (PID 1), as on the container and Kubernetes drivers.
func TestDescends(t *testing.T) {
	// 40 -> 30 -> 20 -> 1; 50 -> 1.
	parents := map[int]int{40: 30, 30: 20, 20: 1, 50: 1}
	parent := func(pid int) (int, error) {
		if p, ok := parents[pid]; ok {
			return p, nil
		}
		return 0, errors.New("no such process")
	}
	for _, tc := range []struct {
		name      string
		pid, root int
		want      error
	}{
		{"the root itself", 20, 20, nil},
		{"a descendant", 40, 20, nil},
		{"a descendant of the first process", 40, 1, nil},
		{"the first process as root and peer", 1, 1, nil},
		{"another branch", 50, 20, errNotDescendant},
		{"an ancestor of the root", 1, 20, errNotDescendant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := descends(tc.pid, tc.root, parent); !errors.Is(got, tc.want) {
				t.Fatalf("descends(%d, %d) = %v, want %v", tc.pid, tc.root, got, tc.want)
			}
		})
	}
}
