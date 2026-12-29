// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A hosted launcher's proxy credential is the deployment's: the job it places gets the proxy
// address alone. A customer pool's launcher is the pool's own, and its proxy reaches the job as set.
func TestPlacementProxyCredentials(t *testing.T) {
	const (
		https = "http://egress:https-pass@proxy.invalid:3128" //nolint:gosec // G101: a placeholder credential
		plain = "egress:http-pass@proxy.invalid:3128"
	)
	for _, tc := range []struct {
		name   string
		hosted bool
		want   []string
	}{
		{"hosted", true, []string{"HTTPS_PROXY=http://proxy.invalid:3128", "https_proxy=http://proxy.invalid:3128", "HTTP_PROXY=proxy.invalid:3128", "ALL_PROXY=socks5://proxy.invalid:1080", "NO_PROXY=.svc"}},
		{"customer pool", false, []string{"HTTPS_PROXY=" + https, "https_proxy=" + https, "HTTP_PROXY=" + plain, "ALL_PROXY=socks5://egress:all-pass@proxy.invalid:1080", "NO_PROXY=.svc"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HTTPS_PROXY", https)
			t.Setenv("https_proxy", https)
			t.Setenv("HTTP_PROXY", plain)
			t.Setenv("ALL_PROXY", "socks5://egress:all-pass@proxy.invalid:1080")
			t.Setenv("NO_PROXY", ".svc")
			api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
			d := newFakeDriver("container")
			cfg := testConfig(api)
			if tc.hosted {
				cfg.Hosted, cfg.PoolID = true, ""
			}
			l := New(cfg, d)
			l.goos = "linux"
			api.offer(runnercontract.PendingJob{JobID: "run-1", JobType: "tofu_run", RunType: "plan"})
			runLauncher(t, l)
			eventually(t, "the job placed", func() bool { return len(d.placements()) == 1 })
			env := d.placements()[0].Env
			for _, want := range tc.want {
				if !slices.Contains(env, want) {
					t.Errorf("the job lacks %s", want)
				}
			}
			if tc.hosted && strings.Contains(strings.Join(env, "\n"), "-pass") {
				t.Errorf("a proxy credential of the hosted launcher reached the job")
			}
		})
	}
}
