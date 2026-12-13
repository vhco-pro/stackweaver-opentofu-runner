// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

var emergencyMessage = []byte(`"@message":"Emergency state dump"`)

// captureEmergencyOutput diverts the engine's exact NDJSON event before it
// reaches the ordinary diagnostic quota.
func captureEmergencyOutput(stream io.Reader, diagnostics io.Writer, capture func(io.Reader) error, observe func([]byte)) error {
	reader := bufio.NewReaderSize(stream, 64<<10)
	var captureErr error
	for {
		first, err := reader.ReadSlice('\n')
		if len(first) == 0 && errors.Is(err, io.EOF) {
			return captureErr
		}
		if len(first) == 0 && err != nil {
			return errors.Join(captureErr, err)
		}
		line := &engineOutputLine{reader: reader, pending: first, finished: !errors.Is(err, bufio.ErrBufferFull)}
		if bytes.Contains(first[:min(4096, len(first))], emergencyMessage) {
			captureErr = errors.Join(captureErr, capture(line))
		} else {
			if observe != nil && err == nil {
				observe(first)
			}
			if _, err := io.Copy(diagnostics, line); err != nil {
				captureErr = errors.Join(captureErr, err)
				diagnostics = io.Discard
			}
		}
		// A refused or oversized frame must not block the original reporter
		// or merge the remaining bytes into the next diagnostic event.
		if _, err := io.Copy(io.Discard, line); err != nil {
			return errors.Join(captureErr, err)
		}
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
			return errors.Join(captureErr, err)
		}
	}
}

type engineOutputLine struct {
	reader   *bufio.Reader
	pending  []byte
	finished bool
	err      error
}

func (l *engineOutputLine) Read(p []byte) (int, error) {
	if len(l.pending) == 0 {
		if l.finished {
			if l.err != nil {
				return 0, l.err
			}
			return 0, io.EOF
		}
		part, err := l.reader.ReadSlice('\n')
		l.pending, l.finished = part, !errors.Is(err, bufio.ErrBufferFull)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
			l.err = err
		}
		if len(l.pending) == 0 && l.finished && l.err == nil {
			return 0, io.EOF
		}
	}
	n := copy(p, l.pending)
	l.pending = l.pending[n:]
	return n, nil
}
