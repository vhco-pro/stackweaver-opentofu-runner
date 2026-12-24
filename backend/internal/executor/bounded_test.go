// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"strings"
	"testing"
)

func TestTailKeepsTheEnd(t *testing.T) {
	short := NewTail(10)
	_, _ = short.Write([]byte("0123456789"))
	if got := short.String(); got != "0123456789" {
		t.Errorf("within the bound = %q, want all of it", got)
	}
	long := NewTail(10)
	for range 1000 {
		_, _ = long.Write([]byte("abc"))
	}
	_, _ = long.Write([]byte("the end"))
	if got := long.String(); got != TailOmitted+"abcthe end" {
		t.Errorf("past the bound = %q, want a note and the last 10 bytes", got)
	}
	if cap(long.data) > 40 {
		t.Errorf("the tail holds %d bytes for a bound of 10", cap(long.data))
	}
	one := NewTail(10)
	_, _ = one.Write([]byte(strings.Repeat("x", 1<<20) + "0123456789"))
	if got := one.String(); got != TailOmitted+"0123456789" {
		t.Errorf("one large write = %q", got)
	}
}
