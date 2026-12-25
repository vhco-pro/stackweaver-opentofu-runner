// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"slices"
	"strings"
	"testing"
)

// Lines arrive whole whatever the writes, and an endless one holds a bounded amount of memory.
func TestLineSplitter(t *testing.T) {
	var got []string
	s := &LineSplitter{Line: func(line string) { got = append(got, line) }}
	for _, p := range []string{"a", "b\nc\n\nd", "e\n"} {
		_, _ = s.Write([]byte(p))
	}
	for range 32 {
		_, _ = s.Write([]byte(strings.Repeat("x", 1<<20)))
		if n := s.buffer.Cap(); n > 4*MaxLineBytes {
			t.Fatalf("an endless line holds %d bytes", n)
		}
	}
	_, _ = s.Write([]byte("\nnext\nlast"))
	s.Flush()
	s.Flush()
	if want := []string{"ab\n", "c\n", "\n", "de\n", LongLine, "next\n", "last"}; !slices.Equal(got, want) {
		t.Errorf("lines = %.200q, want %q", got, want)
	}
}
