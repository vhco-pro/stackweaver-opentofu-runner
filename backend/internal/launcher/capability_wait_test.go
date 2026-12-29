// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A launcher against an API that does not issue job tokens places nothing: it waits for the API
// rather than hand the executor its runner token (#933, D2, AC72).
func TestLauncherWaitsForTheJobTokenCapability(t *testing.T) {
	api := newFakeAPI(t) // an older API: no capabilities declared
	d := newFakeDriver("container")
	l := New(testConfig(api), d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: "run-1", JobType: "tofu_run"})

	ctx, stop := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer stop()
	_ = l.Run(ctx)

	started, tokens, _, _ := api.snapshot()
	if len(started) != 0 || len(tokens) != 0 || len(d.placements()) != 0 {
		t.Errorf("claimed %v, tokens %v, placed %d: want nothing without the job-token capability", started, tokens, len(d.placements()))
	}
	api.mu.Lock()
	beats := api.heartbeats
	api.mu.Unlock()
	if beats == 0 {
		t.Error("the waiting launcher stopped heartbeating, so it would be marked offline")
	}
}

// A hosted launcher refuses the in-process driver before it registers unless the operator opted in,
// and hosted.strict overrules the opt-in; a pool's launcher needs no opt-in (#1206).
func TestHostedInProcessNeedsTheOptIn(t *testing.T) {
	stubToolchains(t, "tofu", "ansible")
	cases := []struct {
		name string
		env  map[string]string
		want string // a fragment of the refusal; empty when the configuration is accepted
	}{
		{name: "hosted without the opt-in", env: map[string]string{EnvHosted: "1", EnvHostedSecret: "s"}, want: EnvHostedAllowInProcess},
		{name: "hosted with the opt-in off", env: map[string]string{EnvHosted: "1", EnvHostedSecret: "s", EnvHostedAllowInProcess: "0"}, want: EnvHostedAllowInProcess},
		{name: "hosted with the opt-in", env: map[string]string{EnvHosted: "1", EnvHostedSecret: "s", EnvHostedAllowInProcess: "1"}},
		{name: "strict overrules the opt-in", env: map[string]string{EnvHosted: "1", EnvHostedSecret: "s", EnvHostedAllowInProcess: "1", EnvHostedStrict: "1"}, want: EnvHostedStrict},
		{name: "a pool's launcher", env: map[string]string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := configFrom(t, tc.env)
			if err != nil {
				t.Fatal(err)
			}
			err = New(cfg, &driver.InProcess{}).checkConfig()
			if tc.want == "" && err != nil {
				t.Fatalf("checkConfig = %v, want the configuration accepted", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("checkConfig = %v, want a refusal naming %s", err, tc.want)
			}
		})
	}

	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	cfg := testConfig(api)
	cfg.Hosted, cfg.PoolID = true, ""
	l := New(cfg, &driver.InProcess{})
	l.goos = "linux"
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	if err := l.Run(ctx); err == nil || !strings.Contains(err.Error(), EnvHostedAllowInProcess) {
		t.Errorf("Run = %v, want the hosted in-process launcher refused", err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.registrations != 0 || api.heartbeats != 0 {
		t.Errorf("a refused launcher sent %d registrations and %d heartbeats, want none", api.registrations, api.heartbeats)
	}
}

// Under hosted.strict a launcher refuses the in-process driver and the host-identity network
// before it registers.
func TestStrictRefusesInProcessAndHostIdentity(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	cfg := testConfig(api)
	cfg.Hosted, cfg.Strict, cfg.PoolID = true, true, ""
	// Opted in, so that only the strict check can refuse the driver.
	cfg.AllowHostedInProcess = true

	// Bounded, so that a refusal that is gone fails the test instead of running the launcher.
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	l := New(cfg, &driver.InProcess{})
	l.goos = "linux"
	if err := l.Run(ctx); err == nil || !strings.Contains(err.Error(), "forbids the in-process driver") {
		t.Errorf("Run = %v, want the in-process driver refused under hosted.strict", err)
	}
	cfg.NetworkMode = NetworkHostIdentity
	l = New(cfg, newFakeDriver("container"))
	l.goos = "linux"
	if err := l.Run(ctx); err == nil || !strings.Contains(err.Error(), "host-identity") {
		t.Errorf("Run = %v, want host-identity refused under hosted.strict", err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.registrations != 0 || api.heartbeats != 0 {
		t.Errorf("a refused launcher sent %d registrations and %d heartbeats, want none", api.registrations, api.heartbeats)
	}
}

// The launcher refuses a non-Linux host before it does anything.
func TestRunRefusesANonLinuxHost(t *testing.T) {
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	l := New(testConfig(api), newFakeDriver("container"))
	l.goos = "windows"
	if err := l.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "decision 4") {
		t.Errorf("Run on windows = %v, want the Linux-only refusal", err)
	}
}

// Under strict hosted isolation the container driver needs a jobs network: without one its jobs
// share the engine's default bridge.
func TestStrictRefusesTheContainerDriverWithoutAJobsNetwork(t *testing.T) {
	for _, shared := range []bool{false, true} {
		d := newFakeDriver(driver.NameContainer)
		d.sharedNetwork = shared
		l := New(Config{Hosted: true, Strict: true, VerifyTransparencyLog: true}, d)
		if err := l.checkConfig(); (err != nil) != shared {
			t.Errorf("shared network %t: %v", shared, err)
		}
		l.cfg.Strict = false
		if err := l.checkConfig(); err != nil {
			t.Errorf("not strict, shared network %t: %v", shared, err)
		}
	}
}
