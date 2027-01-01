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
	write := func(text string) { log.write(text, text) }
	noise := strings.Repeat("null_resource.a (local-exec): y\n", 32<<10) // 1 MiB
	write("null_resource.first: Creating...\nnull_resource.first: Creation complete after 0s [id=1]\n")
	for range 64 {
		write(noise)
	}
	// Lines arrive split over writes.
	write("null_resource.la")
	write("st: Creating...\nnull_resource.last: Creation complete after 1s [id=2]\nError: boom\n\n  with null_resource.bad,\n")
	write("Apply complete! Resources: 2 added, 0 changed, 0 destroyed.")
	if n := len(log.raw.String()); n > phaseLogFull+(1<<20) {
		t.Errorf("the log holds %d bytes", n)
	}
	parsed, err := logparser.ParseApplyLogs(log.raw.String(), nil)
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
	write := func(text string) { log.write(text, text) }
	for range 64 {
		write(strings.Repeat("x", 1<<20))
	}
	for range 64 {
		write(strings.Repeat("\nnull_resource.a: Creating...", 32<<10))
	}
	write("\nApply complete! Resources: 7 added, 0 changed, 0 destroyed.\nOutputs:\n")
	if parsed, err := logparser.ParseApplyLogs(log.raw.String(), nil); err != nil || parsed.Summary.Additions != 7 {
		t.Errorf("summary = %+v (%v), want the engine's own", parsed, err)
	}
	if n := len(log.raw.String()); n > phaseLogLimit+(1<<20) {
		t.Errorf("the log holds %d bytes", n)
	}
}

// The engine's lines and their masked texts stay side by side, whatever is left out.
func TestPhaseLogKeepsBothTextsInStep(t *testing.T) {
	var log phaseLog
	log.write("a.b: Creating...\n", "***...\n")
	for range 5 {
		log.write(strings.Repeat("value value value\n", 64<<10), strings.Repeat("*** *** ***\n", 64<<10))
	}
	log.write(strings.Repeat("value", phaseLineLimit)+"\nError: no value\n\n  with a.b,\n", strings.Repeat("***", phaseLineLimit)+"\nError: no ***\n\n  with a.b,\n")
	log.write("Apply complete! Resources: 1 added, 0 changed, 0 destroyed.", "***")
	raw, masked := strings.Split(log.raw.String(), "\n"), strings.Split(log.masked.String(), "\n")
	if len(raw) != len(masked) || strings.Contains(log.masked.String(), "value") {
		t.Fatalf("%d lines and %d masked ones, or a value among these", len(raw), len(masked))
	}
	parsed, err := logparser.ParseMaskedApplyLogs(log.raw.String(), log.masked.String(), []logparser.PlannedResource{{Address: "a.b", Action: "create"}})
	if err != nil || parsed.Summary.Additions != 1 || len(parsed.Resources) != 1 || parsed.Resources[0].ErrorMessage != "no ***" {
		t.Errorf("parsed = %+v (%v)", parsed, err)
	}
}
