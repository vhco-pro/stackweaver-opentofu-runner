// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

// MaxReportedOutput is how much of an engine's output a completion carries: its end, where an engine
// says why it failed. The API has the whole output from the stream.
const MaxReportedOutput = 1 << 20

// TailOmitted stands before the end of an output whose beginning was dropped.
const TailOmitted = "[earlier output omitted; the log has all of it]\n"

// Tail is a writer that keeps the last bytes written to it.
type Tail struct {
	limit   int
	data    []byte
	dropped bool
}

// NewTail returns a Tail of limit bytes.
func NewTail(limit int) *Tail { return &Tail{limit: limit} }

func (t *Tail) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > t.limit {
		p, t.dropped = p[len(p)-t.limit:], true
	}
	// Trimmed at twice the limit, so that a byte is moved once and not on every write.
	if len(t.data)+len(p) > 2*t.limit {
		t.trim()
	}
	t.data = append(t.data, p...)
	return n, nil
}

func (t *Tail) trim() {
	if over := len(t.data) - t.limit; over > 0 {
		t.data, t.dropped = append(t.data[:0], t.data[over:]...), true
	}
}

func (t *Tail) String() string {
	t.trim()
	if t.dropped {
		return TailOmitted + string(t.data)
	}
	return string(t.data)
}
