// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"slices"
	"strings"
	"testing"
)

// A job's events state which of its pool's limits the driver enforced and which it could not
// (#933, D4, AC24): the report names each, and a job that asked for none gets no report.
func TestLimitsReport(t *testing.T) {
	both := Resources{CPULimit: "1", MemoryLimit: "1Gi"}
	for _, tc := range []struct {
		name    string
		r       Resources
		applied []string
		want    []string
		absent  []string
	}{
		{"none requested", Resources{}, nil, nil, nil},
		{"all enforced", both, []string{"cpu=1", "memory=1Gi"}, []string{"enforced: cpu=1, memory=1Gi"}, []string{"not enforced"}},
		{"none enforced", both, nil, []string{"not enforced", "cpu=1, memory=1Gi"}, []string{"limits enforced:"}},
		{"memory only", both, []string{"memory=1Gi"}, []string{"enforced: memory=1Gi", "not enforced", "cpu=1"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := LimitsReport(tc.r, tc.applied)
			if tc.want == nil && got != "" {
				t.Fatalf("report = %q, want none", got)
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("report %q lacks %q", got, w)
				}
			}
			for _, a := range tc.absent {
				if strings.Contains(got, a) {
					t.Errorf("report %q has %q", got, a)
				}
			}
		})
	}
}

// The container driver's job environment carries the limits report, and the network guard unless
// the launcher's network mode is host-identity, where the node's identity is the point (#933, D5,
// AC22).
func TestContainerJobEnv(t *testing.T) {
	req := Request{Env: []string{"A=1"}, Resources: Resources{CPULimit: "1"}}
	env := (&Container{}).jobEnv(req, []string{"cpu=1"}, nil)
	if !slices.Contains(env, "STACKWEAVER_NETWORK_GUARD=1") {
		t.Errorf("platform network: env %v lacks the network guard", env)
	}
	if !slices.Contains(env, "STACKWEAVER_USER_GUARD=1") {
		t.Errorf("env %v lacks the user guard", env)
	}
	if rootEnv := (&Container{AllowRoot: true}).jobEnv(req, nil, nil); !slices.Contains(rootEnv, "STACKWEAVER_USER_GUARD=0") {
		t.Errorf("a launcher that allows root does not turn the user guard off: %v", rootEnv)
	}
	if !slices.ContainsFunc(env, func(kv string) bool {
		return strings.HasPrefix(kv, EnvLimitsReport+"=") && strings.Contains(kv, "cpu=1")
	}) {
		t.Errorf("env %v lacks the limits report", env)
	}
	if !slices.Contains(env, "A=1") || !slices.Contains(env, "STACKWEAVER_PLACED=1") {
		t.Errorf("env %v lost the request's or the placement's variables", env)
	}
	hostEnv := (&Container{HostIdentity: true}).jobEnv(Request{}, nil, nil)
	if slices.Contains(hostEnv, "STACKWEAVER_NETWORK_GUARD=1") {
		t.Errorf("host-identity: env %v still carries the network guard", hostEnv)
	}
	if slices.ContainsFunc(hostEnv, func(kv string) bool { return strings.HasPrefix(kv, EnvLimitsReport+"=") }) {
		t.Errorf("a job with no limits got a report: %v", hostEnv)
	}
}

// On a host-identity launcher the jobs network leaves the metadata ranges open; every other denial
// stays (#933, D5, AC22).
func TestFirewallScript_HostIdentityLeavesMetadataOpen(t *testing.T) {
	pol := NetworkPolicy{Name: "jobs", Deny: []string{"10.9.0.0/16"}}
	platform, err := FirewallScript(pol, []string{"172.30.0.0/16"}, []string{"172.30.0.1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(platform, "169.254.0.0/16") {
		t.Fatalf("the platform network does not deny the metadata range:\n%s", platform)
	}
	pol.AllowMetadata = true
	host, err := FirewallScript(pol, []string{"172.30.0.0/16"}, []string{"172.30.0.1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, cidr := range MetadataCIDRs {
		if strings.Contains(host, cidr) {
			t.Errorf("host-identity still denies %s:\n%s", cidr, host)
		}
	}
	for _, kept := range []string{"10.9.0.0/16", "172.30.0.0/16", "172.30.0.1/32"} {
		if !strings.Contains(host, kept) {
			t.Errorf("host-identity dropped the denial of %s", kept)
		}
	}
}

// enforcedEntries is the enforced segment of a limits report (the text after "resource limits
// enforced: " up to the next ";" or the end), split on ", " into complete key=value entries (AC-11).
func enforcedEntries(report string) []string {
	const prefix = "resource limits enforced: "
	i := strings.Index(report, prefix)
	if i < 0 {
		return nil
	}
	seg := report[i+len(prefix):]
	if j := strings.Index(seg, ";"); j >= 0 {
		seg = seg[:j]
	}
	return strings.Split(seg, ", ")
}

// The enforced-limits line names the ephemeral-storage limit beside CPU and memory, and the AC-11
// segment check tells an enforced storage limit from an unenforced or different one (AC-11).
func TestLimitsReportNamesEphemeralStorage(t *testing.T) {
	r := Resources{CPULimit: "2", MemoryLimit: "2Gi", EphemeralStorageLimit: "8Gi"}
	applied := podLimits(r)
	if !slices.Equal(applied, []string{"cpu=2", "memory=2Gi", "ephemeral-storage=8Gi"}) {
		t.Fatalf("podLimits = %v", applied)
	}
	got := LimitsReport(r, applied)
	if got != "resource limits enforced: cpu=2, memory=2Gi, ephemeral-storage=8Gi" {
		t.Errorf("report = %q", got)
	}
	want := []string{"cpu=2", "memory=2Gi", "ephemeral-storage=8Gi"}
	hasAll := func(report string) bool {
		entries := enforcedEntries(report)
		for _, w := range want {
			if !slices.Contains(entries, w) {
				return false
			}
		}
		return true
	}
	if !hasAll(got) {
		t.Errorf("enforced segment of %q lacks one of %v", got, want)
	}
	for _, bad := range []string{
		"resource limits enforced: cpu=2, memory=2Gi; resource limits not enforced by this driver or engine: ephemeral-storage=8Gi",
		"resource limits enforced: cpu=20, memory=2Gi, ephemeral-storage=8Gi",
	} {
		if hasAll(bad) {
			t.Errorf("the segment check accepts %q", bad)
		}
	}
	// A driver that enforces only CPU and memory reports the storage limit as not enforced.
	if got := LimitsReport(r, []string{"cpu=2", "memory=2Gi"}); !strings.Contains(got, "not enforced by this driver or engine: ephemeral-storage=8Gi") {
		t.Errorf("report without storage enforcement = %q", got)
	}
}
