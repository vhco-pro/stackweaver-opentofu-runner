// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration && linux

package tofuexec

import (
	"fmt"
	"net"
	"strings"
	"testing"
)

func TestBackendBlockEngine(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		count := 0
		for {
			conn, err := listener.Accept()
			if err != nil {
				done <- count
				return
			}
			count++
			if err := conn.Close(); err != nil {
				t.Error(err)
			}
		}
	}()
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Error(err)
		}
		if count := <-done; count != 0 {
			t.Errorf("backend received %d connections", count)
		}
	})
	h := engineHarness(t, fmt.Sprintf(`
terraform {
 backend "http" {
  address = "http://%s/state"
 }
}
resource "terraform_data" "sample" { input = "saved" }
`, listener.Addr()))
	enginePlan(t, h, "plan")
	if strings.Count(runLog(h), `Ignoring backend "http": state for this run is stored in the workspace.`) != 1 {
		t.Fatal(runLog(h))
	}
	if res := executeEngine(t, h, "apply"); res.Status != "completed" {
		t.Fatalf("apply: %+v %s", res, runLog(h))
	}
	checkEngineState(t, h.api.state, true)
}
