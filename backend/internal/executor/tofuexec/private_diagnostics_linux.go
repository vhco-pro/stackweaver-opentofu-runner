// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"bytes"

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

func diagnosticExcerpt(stdout, stderr privateDiagnosticBuffer) []byte {
	var out bytes.Buffer
	for _, stream := range []struct {
		label string
		data  []byte
	}{{"stdout", stdout.data}, {"stderr", stderr.data}} {
		if len(stream.data) == 0 {
			continue
		}
		out.WriteString(stream.label + "\n")
		limit := runnercontract.MaxPrivateDiagnosticReportBytes/2 - 64
		out.Write(stream.data[:min(len(stream.data), limit)])
		if len(stream.data) > limit {
			out.WriteString("\n[Private diagnostic excerpt truncated]\n")
		}
	}
	return out.Bytes()
}
