// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestEmergencyOutputSurvivesFilledDiagnosticQuota(t *testing.T) {
	frame := `{"@level":"info","@message":"Emergency state dump","@module":"tofu.ui","state":{"value":"` +
		strings.Repeat("x", 144<<10) + `"},"type":"log"}` + "\n"
	ordinary := strings.Repeat("diagnostic input", 20<<10) + "\n"
	before := strings.NewReader(ordinary + frame + "another diagnostic\n")
	var recovered bytes.Buffer
	diagnostics := diagnosticQuota{remaining: 16}
	if err := captureEmergencyOutput(before, &diagnostics, func(input io.Reader) error {
		_, err := io.Copy(&recovered, input)
		return err
	}, nil); err != nil {
		t.Fatal(err)
	}
	if diagnostics.remaining != 0 || recovered.String() != frame {
		t.Fatalf("the captured event did not contain exactly its %d frame bytes", len(frame))
	}
}

func TestEmergencyOutputDrainsRefusedFrameBeforeContinuing(t *testing.T) {
	refused := errors.New("fixture exceeds retained capacity")
	frame := `{"@message":"Emergency state dump","state":{"value":"` + strings.Repeat("x", 160<<10) + `"}}` + "\n"
	var diagnostics bytes.Buffer
	err := captureEmergencyOutput(strings.NewReader(frame+"following diagnostic\n"), &diagnostics, func(input io.Reader) error {
		_, _ = io.CopyN(io.Discard, input, 32)
		return refused
	}, nil)
	if !errors.Is(err, refused) || diagnostics.String() != "following diagnostic\n" {
		t.Fatalf("refused frame leaked into the next diagnostic or lost its error: %v", err)
	}
}

type diagnosticQuota struct{ remaining int }

func (d *diagnosticQuota) Write(raw []byte) (int, error) {
	d.remaining -= min(d.remaining, len(raw))
	return len(raw), nil
}
