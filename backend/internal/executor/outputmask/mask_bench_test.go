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
