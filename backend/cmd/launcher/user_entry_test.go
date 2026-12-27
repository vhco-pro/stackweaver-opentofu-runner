// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
)

// `user-entry FILE` gives the record the home of a placed job. A launcher that runs its jobs in its own
// process outlives them, so its record names a home of its own: OpenSSH reads its configuration from
// there and not from HOME, and a home the jobs can write would hand one job's to the next.
func TestUserEntryArguments(t *testing.T) {
	for _, tc := range []struct {
		name       string
		args       []string
		file, home string
		refused    bool
	}{
		{"a file", []string{"/entry/passwd"}, "/entry/passwd", executor.PlacedHome, false},
		{"a file and a home", []string{"/entry/passwd", "/home/stackweaver"}, "/entry/passwd", "/home/stackweaver", false},
		{"nothing", nil, "", "", true},
		{"no file", []string{""}, "", "", true},
		{"too much", []string{"/entry/passwd", "/home/a", "b"}, "", "", true},
		{"a relative home", []string{"/entry/passwd", "home"}, "", "", true},
		{"a home that is empty", []string{"/entry/passwd", ""}, "", "", true},
		{"a home that ends its field", []string{"/entry/passwd", "/home/a:/bin/sh"}, "", "", true},
		{"a home that ends its record", []string{"/entry/passwd", "/home/a\nroot::0:0::/:/bin/sh"}, "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, home, err := userEntryArgs(tc.args)
			if (err != nil) != tc.refused || file != tc.file || home != tc.home {
				t.Errorf("userEntryArgs(%q) = %q, %q, %v, want %q, %q, refused %v", tc.args, file, home, err, tc.file, tc.home, tc.refused)
			}
		})
	}
}
