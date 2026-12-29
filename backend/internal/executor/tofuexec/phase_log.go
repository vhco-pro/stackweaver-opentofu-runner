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

// phaseLog is the part of a phase's output its resource states are read from. Past phaseLogFull it
// keeps only the lines that say something about a resource, so that what a provisioner prints does
// not grow the executor's memory.
type phaseLog struct {
	kept, line bytes.Buffer
	afterError int
	// summary is the last summary line that no longer fitted.
	summary string
}

func (l *phaseLog) Write(p []byte) (int, error) {
	for rest := p; len(rest) > 0; {
		part, after, ended := bytes.Cut(rest, []byte("\n"))
		l.line.Write(part[:min(len(part), phaseLineLimit-l.line.Len())])
		if ended {
			l.endLine()
		}
		rest = after
	}
	return len(p), nil
}

func (l *phaseLog) endLine() {
	line := l.line.String()
	l.line.Reset()
	matters := l.matters(line)
	if l.kept.Len() < phaseLogFull || matters && l.kept.Len() < phaseLogLimit {
		l.kept.WriteString(line)
		l.kept.WriteByte('\n')
	} else if strings.Contains(line, summaryLine) {
		l.summary = line + "\n"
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

func (l *phaseLog) completeLines() string { return l.kept.String() + l.summary }

// String includes the last line for the final report, even when it has no newline.
func (l *phaseLog) String() string { return l.kept.String() + l.summary + l.line.String() }
