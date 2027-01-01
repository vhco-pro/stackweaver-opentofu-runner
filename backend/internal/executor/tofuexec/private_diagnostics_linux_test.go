// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A value is masked before the excerpt is cut, in an event and in plain text, and one that a full buffer cut
// short is left out with its line.
func TestDiagnosticExcerptIsMasked(t *testing.T) {
	mask := &outputmask.Mask{}
	mask.Add(hiddenPassword, "a-hidden-value")
	event, err := json.Marshal(map[string]string{"@message": "set to " + strconv.Quote(hiddenPassword)})
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr privateDiagnosticBuffer
	limit := runnercontract.MaxPrivateDiagnosticReportBytes/2 - 64
	_, _ = stdout.Write(append(event, '\n'))
	_, _ = stdout.Write([]byte(strings.Repeat("x", limit-len(event)-6) + "a-hidden-value\n"))
	_, _ = stderr.Write([]byte("ends with a-hidden-value\n" + strings.Repeat("y", int(retention.MaxDiagnosticStreamBytes)-31) + "a-hidden"))
	if len(stderr.data) != int(retention.MaxDiagnosticStreamBytes) {
		t.Fatalf("the buffer holds %d bytes", len(stderr.data))
	}
	if masked := maskDiagnostics(mask, stderr.data); masked != "ends with ***\n" {
		t.Errorf("a full buffer = %.100q, %d bytes", masked, len(masked))
	}
	out := string(diagnosticExcerpt(mask, stdout, stderr))
	if strings.Contains(out, "hid") || !strings.Contains(out, "ends with ***") || strings.Count(out, "excerpt truncated") != 1 {
		t.Errorf("excerpt = %.200q ... %q", out, out[len(out)-100:])
	}
}
