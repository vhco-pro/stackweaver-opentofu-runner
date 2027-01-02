// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The engine named here does not exist, so an accepted command fails on reading it and a refused one
// before that.
func TestEnterOCIScopeCommands(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the entry point refuses root")
	}
	boot, err := LinuxBootID()
	if err != nil {
		t.Fatal(err)
	}
	engine, plan := filepath.Join(t.TempDir(), "tofu"), "/work/stackweaver-saved-plan"
	for _, tc := range []struct {
		name     string
		args     []string
		accepted bool
	}{
		{"init", []string{"init", "-input=false"}, true},
		{"plan", []string{"plan"}, true},
		{"apply", []string{"apply", plan}, true},
		{"version", []string{"version"}, true},
		{"the saved plan as JSON", []string{"show", "-json", plan}, true},
		{"the state", []string{"show", "-json"}, false},
		{"a plan as text", []string{"show", plan}, false},
		{"a relative path", []string{"show", "-json", "stackweaver-saved-plan"}, false},
		{"a further argument", []string{"show", "-json", plan, "-show-sensitive"}, false},
		{"another command", []string{"state", "pull"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := EnterOCIScope(append([]string{"/sys/fs/cgroup/run", "/run", boot, engine, strings.Repeat("0", 64)}, tc.args...))
			if accepted := errors.Is(err, os.ErrNotExist); accepted != tc.accepted {
				t.Errorf("error = %v, want accepted %v", err, tc.accepted)
			}
		})
	}
}
