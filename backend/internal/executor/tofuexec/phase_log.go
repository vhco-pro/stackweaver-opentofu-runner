// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"bytes"
	"strings"
)

const (
	// phaseLogFull is up to where a phaseLog keeps every line, and phaseLogLimit where it stops.
	phaseLogFull  = 4 << 20
	phaseLogLimit = 16 << 20
	// phaseLineLimit is how much of one line it keeps.
	phaseLineLimit = 64 << 10
	// errorLines are the lines after an error in which the engine names its resource.
	errorLines = 5
	// summaryLine starts the line that counts what an apply did.
	summaryLine = "Apply complete!"
)

// phaseLog is the part of a phase's output its resource states are read from, as the engine wrote it and with
// its values hidden, line by line. Past phaseLogFull it keeps only the lines that say something about a
// resource, so that what a provisioner prints does not grow the executor's memory.
type phaseLog struct {
	raw, masked phaseText
	afterError  int
}

// phaseText is one of a phaseLog's two texts.
type phaseText struct {
	kept, line bytes.Buffer
	// summary is the last summary line that no longer fitted.
	summary string
}

func (t *phaseText) write(part string) {
	t.line.WriteString(part[:min(len(part), phaseLineLimit-t.line.Len())])
}

func (t *phaseText) completeLines() string { return t.kept.String() + t.summary }

// String includes the last line for the final report, even when it has no newline.
func (t *phaseText) String() string { return t.completeLines() + t.line.String() }

// write takes output and the same output with its values hidden, which has the same lines.
func (l *phaseLog) write(raw, masked string) {
	for raw != "" {
		part, rest, ended := strings.Cut(raw, "\n")
		shown, shownRest, _ := strings.Cut(masked, "\n")
		l.raw.write(part)
		l.masked.write(shown)
		if ended {
			l.endLine()
		}
		raw, masked = rest, shownRest
	}
}

func (l *phaseLog) endLine() {
	line := l.raw.line.String()
	matters := l.matters(line)
	fits := l.raw.kept.Len() < phaseLogFull || matters && l.raw.kept.Len() < phaseLogLimit
	for _, t := range []*phaseText{&l.raw, &l.masked} {
		if fits {
			t.kept.Write(t.line.Bytes())
			t.kept.WriteByte('\n')
		} else if strings.Contains(line, summaryLine) {
			t.summary = t.line.String() + "\n"
		}
		t.line.Reset()
	}
}

func (l *phaseLog) matters(line string) bool {
	if strings.Contains(line, "Error") {
		l.afterError = errorLines
		return true
	}
	if l.afterError > 0 {
		l.afterError--
		return true
	}
	for _, s := range []string{": Creat", ": Modif", ": Destr", "[id=", summaryLine, `"@level"`} {
		if strings.Contains(line, s) {
			return true
		}
	}
	return false
}
