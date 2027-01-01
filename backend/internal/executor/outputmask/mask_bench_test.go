// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package outputmask

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// largeResult is a result line just below the 4 MiB the API takes, shaped like the list of a host's packages.
func largeResult(tb testing.TB) string {
	tb.Helper()
	const limit = 4 << 20
	packages := map[string]any{}
	for i, size := 0, 0; size < limit-200_000; i++ {
		name := fmt.Sprintf("package-%05d", i)
		entry := []any{map[string]any{"name": name, "version": fmt.Sprintf("1.%d.0", i), "release": "3.fc43", "epoch": nil, "arch": "x86_64", "source": "rpm", "size": i}}
		text, err := json.Marshal(entry)
		if err != nil {
			tb.Fatal(err)
		}
		size += len(name) + len(text) + 4
		packages[name] = entry
	}
	return eventLine(tb, map[string]any{"changed": false, "ansible_facts": map[string]any{"packages": packages}})
}

// collidingResult is a result with 2^bits names that all read the same once they are masked.
func collidingResult(tb testing.TB, bits int) string {
	tb.Helper()
	names := map[string]any{}
	for i := range 1 << bits {
		var name strings.Builder
		for bit := range bits {
			name.WriteString([]string{"hunter-2", "hunter-3"}[i>>bit&1])
		}
		names[name.String()] = i
	}
	return eventLine(tb, map[string]any{"msg": names})
}

func eventLine(tb testing.TB, result map[string]any) string {
	tb.Helper()
	line, err := json.Marshal(map[string]any{"_event": "v2_runner_on_ok", "hosts": map[string]any{"web": result}})
	if err != nil {
		tb.Fatal(err)
	}
	return string(line) + "\n"
}

func BenchmarkLine(b *testing.B) {
	secrets := &Mask{}
	secrets.Add("hunter-2", "hunter-3")
	ordinary := largeResult(b)
	for _, bench := range []struct {
		name string
		mask *Mask
		line string
	}{
		{"ordinary/nothing to hide", &Mask{}, ordinary},
		{"ordinary/no secret in it", secrets, ordinary},
		{"ordinary/one secret in it", secrets, strings.Replace(ordinary, "3.fc43", "hunter-2", 1)},
		{"collisions/4096 names", secrets, collidingResult(b, 12)},
		{"collisions/16384 names", secrets, collidingResult(b, 14)},
	} {
		b.Run(bench.name, func(b *testing.B) {
			b.SetBytes(int64(len(bench.line)))
			b.ReportAllocs()
			for b.Loop() {
				bench.mask.Line(bench.line)
			}
		})
	}
}

// BenchmarkRunLog masks the lines of a run's log as the OpenTofu executor does, with as many values as a
// large workspace has: 40 passwords, two keys of 50 lines and a sentence.
func BenchmarkRunLog(b *testing.B) {
	mask := &Mask{}
	for i := range 40 {
		mask.Add(fmt.Sprintf("%x-password-%02d", i*7919, i))
	}
	for key := range 2 {
		var pem strings.Builder
		pem.WriteString("-----BEGIN PRIVATE KEY-----\n")
		for i := range 50 {
			fmt.Fprintf(&pem, "%02d%s%d\n", i, strings.Repeat("QkFzZTY0", 7), key)
		}
		mask.Add(pem.String() + "-----END PRIVATE KEY-----\n")
	}
	mask.Add("a sentence of words that is secret as a whole")
	var lines []string
	size := 0
	for i := 0; size < 1<<20; i++ {
		line := fmt.Sprintf("      + tags_%d = \"environment-%d owner team-platform\" # forces replacement\n", i, i%9)
		if i%3 == 0 {
			line = fmt.Sprintf("module.network[%d].aws_subnet.private: Still creating... [%ds elapsed]\n", i, i%600)
		}
		lines, size = append(lines, line), size+len(line)
	}
	b.SetBytes(int64(size))
	b.ReportAllocs()
	for b.Loop() {
		var rests []string
		for _, line := range lines {
			_, rests = mask.WrappedLine(line, rests)
		}
	}
}
