// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"fmt"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/services/logparser"
)

// However much a provisioner prints, the log an apply's state is read from stays bounded and still
// says what became of every resource.
func TestPhaseLogStaysBoundedAndKeepsTheResources(t *testing.T) {
	var log phaseLog
	noise := []byte(strings.Repeat("null_resource.a (local-exec): y\n", 32<<10)) // 1 MiB
	_, _ = log.Write([]byte("null_resource.first: Creating...\nnull_resource.first: Creation complete after 0s [id=1]\n"))
	for range 64 {
		_, _ = log.Write(noise)
	}
	// Lines arrive split over writes.
	_, _ = log.Write([]byte("null_resource.la"))
	_, _ = log.Write([]byte("st: Creating...\nnull_resource.last: Creation complete after 1s [id=2]\nError: boom\n\n  with null_resource.bad,\n"))
	_, _ = log.Write([]byte("Apply complete! Resources: 2 added, 0 changed, 0 destroyed."))
	if n := len(log.String()); n > phaseLogFull+(1<<20) {
		t.Errorf("the log holds %d bytes", n)
	}
	parsed, err := logparser.ParseApplyLogs(log.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range parsed.Resources {
		got[r.Address] = r.Status
	}
	if fmt.Sprint(got) != "map[null_resource.bad:failed null_resource.first:completed null_resource.last:completed]" {
		t.Errorf("resources = %v", got)
	}
}

// Neither a line without an end nor endless resource lines grow the log without bound.
func TestPhaseLogBoundsWhatMatters(t *testing.T) {
	var log phaseLog
	for range 64 {
		_, _ = log.Write([]byte(strings.Repeat("x", 1<<20)))
	}
	for range 64 {
		_, _ = log.Write([]byte(strings.Repeat("\nnull_resource.a: Creating...", 32<<10)))
	}
	_, _ = log.Write([]byte("\nApply complete! Resources: 7 added, 0 changed, 0 destroyed.\nOutputs:\n"))
	if parsed, err := logparser.ParseApplyLogs(log.String(), nil); err != nil || parsed.Summary.Additions != 7 {
		t.Errorf("summary = %+v (%v), want the engine's own", parsed, err)
	}
	if n := len(log.String()); n > phaseLogLimit+(1<<20) {
		t.Errorf("the log holds %d bytes", n)
	}
}
