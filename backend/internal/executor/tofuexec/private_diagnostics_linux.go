// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"bytes"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

type privateDiagnosticBuffer struct {
	data []byte
}

func (b *privateDiagnosticBuffer) Write(raw []byte) (int, error) {
	free := int(retention.MaxDiagnosticStreamBytes) - len(b.data)
	b.data = append(b.data, raw[:min(free, len(raw))]...)
	return len(raw), nil
}

// diagnosticExcerpt is the start of what the engine wrote, masked before it is cut: a value at the cut could
// not be recognised. The copy the recovery store keeps beside the raw state is not masked.
func diagnosticExcerpt(mask *outputmask.Mask, stdout, stderr privateDiagnosticBuffer) []byte {
	var out bytes.Buffer
	for _, stream := range []struct {
		label string
		data  []byte
	}{{"stdout", stdout.data}, {"stderr", stderr.data}} {
		if len(stream.data) == 0 {
			continue
		}
		data := maskDiagnostics(mask, stream.data)
		out.WriteString(stream.label + "\n")
		limit := runnercontract.MaxPrivateDiagnosticReportBytes/2 - 64
		out.WriteString(data[:min(len(data), limit)])
		if len(data) > limit || len(stream.data) == int(retention.MaxDiagnosticStreamBytes) {
			out.WriteString("\n[Private diagnostic excerpt truncated]\n")
		}
	}
	return out.Bytes()
}

// maskDiagnostics masks the engine's output, which is one JSON event or one text on each line. A full buffer
// can end inside a value, so its last line is left out.
func maskDiagnostics(mask *outputmask.Mask, data []byte) string {
	if len(data) == int(retention.MaxDiagnosticStreamBytes) {
		data = data[:bytes.LastIndexByte(data, '\n')+1]
	}
	var out strings.Builder
	var rests []string
	for line := range strings.Lines(string(data)) {
		if strings.HasPrefix(line, "{") {
			line = mask.Line(line)
		} else {
			line, rests = mask.WrappedLine(line, rests)
		}
		out.WriteString(line)
	}
	return out.String()
}
