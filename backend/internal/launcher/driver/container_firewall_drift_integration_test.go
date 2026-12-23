// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The jobs network's rules live on the host, where a firewall reload or a configuration run can
// remove them. A placement reads them back first and writes them again when they are gone.
//
//	go test -tags integration ./internal/launcher/driver/ -run 'TestContainerPlacementRestoresTheFirewall'

//go:build integration

package driver

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

func TestContainerPlacementRestoresTheFirewall(t *testing.T) {
	for _, backend := range testFirewallBackends(t) {
		t.Run(backend.String(), func(t *testing.T) { firewallDrift(t, backend) })
	}
}

func firewallDrift(t *testing.T, backend firewallBackend) {
	sfx := uuid.NewString()[:8]
	d := newTestDriver(t, "sw-probe-drift-"+sfx+":1")
	e := d.engine()
	buildProbeImage(t, e, d.JobImages["tofu"], "1001:1001")
	tools := "sw-tools-" + sfx + ":1"
	buildToolsImage(t, e, tools)

	jobsNet := jobsNetworkName(sfx)
	t.Cleanup(func() { _ = e.do(context.Background(), http.MethodDelete, "/networks/"+jobsNet, nil, nil, nil) })
	t.Cleanup(func() { removeFirewallChains(context.Background(), d, tools, jobsNet) })
	programmed, err := d.EnsureNetwork(t.Context(), NetworkPolicy{Name: jobsNet, DenyOtherNetworks: true, FirewallImage: tools, firewall: backend})
	if err != nil {
		t.Fatalf("EnsureNetwork: %v", err)
	}
	if !programmed {
		t.Skip("a rootless engine: the rules are the executor's guard, covered by its own test")
	}
	jn, err := e.network(t.Context(), jobsNet)
	if err != nil {
		t.Fatal(err)
	}
	host := net.JoinHostPort(jn.IPAM.Config[0].Gateway, hostListener(t))
	reached := func(name string) bool {
		t.Helper()
		res, _, _ := runProbe(t, d, Request{JobID: name + "-" + sfx, Attempt: 1, Env: []string{"PROBE_DIAL=" + host}, Labels: map[string]string{}})
		return res.Reach[host]
	}
	if reached("before") {
		t.Fatalf("a job reaches %s under the rules as written; the drift proves nothing", host)
	}

	// Each removes what a reload of the host's firewall removes, for this test's network only.
	chain, table, subnet := chainName(jobsNet), nftTableName(jobsNet), jn.IPAM.Config[0].Subnet
	drifts := map[string]string{
		"the jumps are gone":   fmt.Sprintf("set -e\niptables -D DOCKER-USER -s %[1]s -j %[2]s\niptables -D INPUT -s %[1]s -j %[2]s-IN", subnet, chain),
		"the chains are empty": fmt.Sprintf("set -e\niptables -F %[1]s\niptables -F %[1]s-IN", chain),
	}
	if backend == firewallNFTables {
		drifts = map[string]string{"the tables are gone": fmt.Sprintf("set -e\nnft delete table inet %[1]s\nnft delete table bridge %[1]s", table)}
	}
	placed := 0
	for name, script := range drifts {
		placed++
		runScript(t, d, tools, script)
		// The control: with the rules gone the same dial goes through on a host that lets it.
		if !dialFrom(t, e, tools, jobsNet, host) {
			t.Logf("%s: the host itself refuses the dial, so only the rules' return is checked", name)
		}
		if reached(fmt.Sprintf("after-%d", placed)) {
			t.Errorf("%s: a job placed afterwards reaches %s", name, host)
		}
		if backend == firewallIPTables {
			// Also where the host itself refuses the dial: the rules themselves are back.
			runScript(t, d, tools, fmt.Sprintf("set -e\niptables -C INPUT -s %[1]s -j %[2]s-IN\niptables -C %[2]s-IN -j REJECT\niptables -C DOCKER-USER -s %[1]s -j %[2]s\niptables -C %[2]s -d %[1]s -j REJECT", subnet, chain))
		} else {
			runScript(t, d, tools, firewallPresent(jobsNet))
		}
	}
}
