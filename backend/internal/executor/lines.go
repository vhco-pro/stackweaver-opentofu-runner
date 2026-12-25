// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import "bytes"

// MaxLineBytes is the longest output line sent: the API refuses a larger output body.
const MaxLineBytes = 4 << 20

// LongLine stands in for a longer one.
const LongLine = "[a line longer than 4 MiB was omitted]\n"

// LineSplitter cuts what is written to it into lines and passes each, with its newline, to Line. It
// holds one unfinished line of at most MaxLineBytes; its caller serializes the calls.
type LineSplitter struct {
	Line func(line string)

	buffer bytes.Buffer
	// skipping drops the rest of a line that was too long.
	skipping bool
}

func (s *LineSplitter) Write(p []byte) (int, error) {
	for rest := p; len(rest) > 0; {
		part, after, ended := bytes.Cut(rest, []byte("\n"))
		rest = after
		if !s.skipping {
			s.buffer.Write(part)
		}
		if s.buffer.Len() > MaxLineBytes {
			s.buffer = bytes.Buffer{}
			s.skipping = true
			s.Line(LongLine)
		}
		if ended {
			if !s.skipping {
				s.Line(s.buffer.String() + "\n")
			}
			s.buffer.Reset()
			s.skipping = false
		}
	}
	return len(p), nil
}

// Flush passes on a last line that has no newline.
func (s *LineSplitter) Flush() {
	if s.buffer.Len() > 0 {
		s.Line(s.buffer.String())
		s.buffer.Reset()
	}
}
