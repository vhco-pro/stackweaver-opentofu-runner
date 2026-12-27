// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
)

// RUNNER_JOB_IDENTITY says who picks a job pod's user: the launcher (fixed, also when it is unset)
// or the platform (assigned).
func TestJobIdentityIsReadFromTheEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name     string
		env      map[string]string
		assigned bool
	}{
		{"unset", nil, false},
		{"unset with a job user", map[string]string{EnvJobUID: "1001"}, false},
		{"unset with the recovery file", map[string]string{EnvRecoveryFile: "/etc/recovery.json"}, false},
		{"blank", map[string]string{EnvJobIdentity: "  "}, false},
		{"fixed", map[string]string{EnvJobIdentity: "fixed", EnvJobUID: "1001", EnvRecoveryFile: "/etc/recovery.json"}, false},
		{"fixed without a job user", map[string]string{EnvJobIdentity: "fixed"}, false},
		{"assigned", map[string]string{EnvJobIdentity: "assigned"}, true},
		{"assigned with blank conflicts", map[string]string{EnvJobIdentity: "assigned", EnvJobUID: " ", EnvRecoveryFile: " "}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := configFrom(t, withDriver(driver.NameKubernetes, tc.env))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.JobUserAssigned != tc.assigned {
				t.Errorf("JobUserAssigned = %v, want %v", cfg.JobUserAssigned, tc.assigned)
			}
		})
	}
}

// A launcher that cannot do what its settings ask does not start, and says which two disagree. A
// retained apply needs a user known in advance, so assigned mode never drops the retention silently.
func TestJobIdentityConflictsStopTheLauncher(t *testing.T) {
	for _, drv := range []string{driver.NameKubernetes, driver.NameContainer} {
		for _, tc := range []struct {
			name string
			env  map[string]string
			want []string
		}{
			{"unknown value", map[string]string{EnvJobIdentity: "random"}, []string{EnvJobIdentity + `="random"`, "fixed", "assigned"}},
			{"assigned with a job user", map[string]string{EnvJobIdentity: "assigned", EnvJobUID: "1001"}, []string{EnvJobIdentity + "=assigned", EnvJobUID}},
			{"assigned with the recovery file", map[string]string{EnvJobIdentity: "assigned", EnvRecoveryFile: "/etc/recovery.json"}, []string{EnvJobIdentity + "=assigned", EnvRecoveryFile}},
		} {
			t.Run(drv+"/"+tc.name, func(t *testing.T) {
				_, err := configFrom(t, withDriver(drv, tc.env))
				mustContain(t, err, tc.want...)
			})
		}
	}
}

// The refusal comes before the launcher has a driver or a client, so it never registers and is never
// offered an apply it would run without the retention it was configured for.
func TestAssignedIdentityWithRetentionNeverBuildsALauncher(t *testing.T) {
	env := withDriver(driver.NameKubernetes, map[string]string{
		EnvServer: "https://api.test", EnvToken: "swa-agent", EnvPoolID: "pool-1",
		EnvJobIdentity: "assigned", EnvRecoveryFile: "/etc/recovery.json",
	})
	built := false
	factory := func(context.Context, Binary, Config, func(string) string) (driver.Driver, error) {
		built = true
		return nil, errors.New("a driver was built")
	}
	quiet := func(string, ...any) {}
	l, err := buildLauncher(t.Context(), bothExecutors(), envOf(env), nil, factory, quiet, quiet)
	mustContain(t, err, EnvJobIdentity, EnvRecoveryFile)
	if l != nil || built {
		t.Errorf("launcher = %v, driver built = %v, want neither", l, built)
	}
}

func withDriver(name string, env map[string]string) map[string]string {
	out := map[string]string{EnvDriver: name}
	maps.Copy(out, env)
	return out
}

// A launcher that runs its jobs in its own process gives them its own user, and nothing adds a passwd
// entry for the one its platform assigned but the deployment. Without it the launcher says at start what
// fails and what to do; it still starts, because jobs that open no SSH connection work.
func TestAssignedInProcessLauncherSaysWhenItsUserHasNoEntry(t *testing.T) {
	stubToolchains(t, "ansible")
	for _, tc := range []struct {
		name, driver, identity string
		entry, warned          bool
	}{
		{"assigned without an entry", driver.NameInProcess, "assigned", false, true},
		{"assigned with an entry", driver.NameInProcess, "assigned", true, false},
		{"the default driver", "", "assigned", false, true},
		{"fixed", driver.NameInProcess, "fixed", false, false},
		{"unset", driver.NameInProcess, "", false, false},
		{"a pod per job", driver.NameKubernetes, "assigned", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binary := bothExecutors()
			binary.HasUserEntry = func() bool { return tc.entry }
			cfg, err := ConfigFromEnv(binary, envOf(map[string]string{
				EnvServer: "https://api.test", EnvToken: "swa-agent", EnvPoolID: "pool-1", EnvDriver: tc.driver, EnvJobIdentity: tc.identity,
			}))
			if err != nil {
				t.Fatal(err)
			}
			warned := slices.ContainsFunc(cfg.Warnings, func(w string) bool {
				return strings.Contains(w, EnvJobIdentity+"=assigned") && strings.Contains(w, "/etc/passwd") && strings.Contains(w, "user-entry") && strings.Contains(w, "SSH")
			})
			if warned != tc.warned {
				t.Errorf("warned = %v, want %v (%v)", warned, tc.warned, cfg.Warnings)
			}
		})
	}
}
