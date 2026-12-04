// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"errors"
	"math/big"
	"strings"
	"testing"
)

// A resource setting is a strictly positive Kubernetes quantity, a whole number of millicores (CPU)
// or bytes (memory, storage), within a signed 64-bit count, spelled in the Kubernetes grammar alone
// (hosted job pod resources, AC-06).
func TestParseSetting(t *testing.T) {
	pad := func(n int) string { return strings.Repeat("0", n-2) + "1m" }
	accept := []struct {
		kind ResourceKind
		in   string
		want string // the value in cores or bytes, as a rational
	}{
		{CPU, "1m", "1/1000"},
		{CPU, "250m", "1/4"},
		{CPU, "2", "2"},
		{CPU, "+2", "2"},
		{CPU, "1e3", "1000"},
		{CPU, "1E3", "1000"},
		{CPU, "2.5e-1", "1/4"},
		{CPU, "1000u", "1/1000"},
		{CPU, "1000000n", "1/1000"},
		{CPU, ".5", "1/2"},
		{CPU, "1.", "1"},
		{CPU, "9223372036854775807m", "9223372036854775807/1000"},
		{CPU, pad(64), "1/1000"},
		{Memory, "512Mi", "536870912"},
		{Memory, "1000000u", "1"},
		{Memory, "7Ei", "8070450532247928832"},
		{Memory, "1k", "1000"},
		{Memory, "1M", "1000000"},
		{Memory, "1G", "1000000000"},
		{Memory, "1T", "1000000000000"},
		{Memory, "1P", "1000000000000000"},
		{Memory, "1E", "1000000000000000000"},
		{Memory, "1Ki", "1024"},
		{Memory, "1Ti", "1099511627776"},
		{Memory, "1Pi", "1125899906842624"},
		{Memory, "0.5" + strings.Repeat("0", 40) + "Ei", "576460752303423488"},
		{EphemeralStorage, "8Gi", "8589934592"},
	}
	for _, tc := range accept {
		got, err := ParseSetting(tc.kind, tc.in)
		if err != nil {
			t.Errorf("%s %q refused: %v", tc.kind, tc.in, err)
			continue
		}
		want, _ := new(big.Rat).SetString(tc.want)
		if got.Cmp(want) != 0 {
			t.Errorf("%s %q = %s, want %s", tc.kind, tc.in, got.RatString(), want.RatString())
		}
	}
	refuse := []struct {
		kind ResourceKind
		in   string
	}{
		{CPU, ""},
		{CPU, "two"},
		{CPU, "0"},
		{CPU, "-1"},
		{CPU, "0.0001"},
		{CPU, "1.0001"},
		{CPU, "500u"},
		{CPU, "9223372036854775808m"},
		{CPU, "1/2"},
		{CPU, "0x10"},
		{CPU, "1p2"},
		{CPU, "1e999999999"},
		{CPU, "2.5e2m"},
		{CPU, pad(65)},
		{CPU, "1 "},
		{CPU, "1e"},
		{Memory, "1.5"},
		{Memory, "1500m"},
		{Memory, "7000K"},
		{Memory, "9300000000000000000"},
		{Memory, "8Ei"},
		{Memory, "0.00000000000000088817841970012523233890533447265625Ei"},
		{EphemeralStorage, "0"},
		{EphemeralStorage, "7000K"},
	}
	for _, tc := range refuse {
		if v, err := ParseSetting(tc.kind, tc.in); err == nil {
			t.Errorf("%s %q accepted as %s", tc.kind, tc.in, v.RatString())
		}
	}
}

// The lexical stage reads digits and an exponent without arithmetic and refuses an exponent out of
// range itself, so an oversized exponent never reaches a power of ten (AC-06).
func TestLexQuantityRefusesAnOversizedExponentBeforeArithmetic(t *testing.T) {
	for _, in := range []string{"1e999999999", "1e41", "1e-45", "1e99999999999999999999999"} {
		if _, err := lexQuantity(in, false); !errors.Is(err, ErrQuantityOutOfRange) {
			t.Errorf("lexQuantity(%q) error = %v, want ErrQuantityOutOfRange", in, err)
		}
	}
	lx, err := lexQuantity("2.50e-1", false)
	if err != nil || lx.digits != "25" || lx.exp10 != -2 || lx.bin != 0 {
		t.Errorf("lexQuantity(2.50e-1) = %+v, %v, want digits 25, exponent -2", lx, err)
	}
	// Trailing zeros are dropped before the bound: 0.5 followed by 40 zeros is 5e-1.
	if lx, err := lexQuantity("0.5"+strings.Repeat("0", 40)+"Ei", false); err != nil || lx.exp10 != -1 || lx.bin != 6 {
		t.Errorf("lexQuantity(0.5...Ei) = %+v, %v", lx, err)
	}
}

// A pool's limit is read in the agent-pool API's grammar for its resource, which adds uppercase K
// for memory and has no exponent, for comparison only; a value outside that grammar is reported
// unreadable (AC-04). CPU is cores or whole millicores; memory is bytes or a number with a binary or
// decimal suffix up to T (backend/internal/api/v2/handlers/agent_pools.go, cpuLimitPattern and
// memoryLimitPattern).
func TestParsePool(t *testing.T) {
	for _, tc := range []struct {
		kind     ResourceKind
		in, want string
	}{
		{Memory, "7000K", "7000000"},
		{Memory, "256000K", "256000000"},
		{Memory, "1Gi", "1073741824"},
		{Memory, "1.5K", "1500"},
		{Memory, "512", "512"},
		{CPU, "0.0105", "21/2000"},
		{CPU, "0.010512345678901234567890123456", "10512345678901234567890123456/1000000000000000000000000000000"},
		{CPU, "100m", "1/10"},
		{CPU, "2", "2"},
	} {
		got, ok := ParsePool(tc.kind, tc.in)
		want, _ := new(big.Rat).SetString(tc.want)
		if !ok || got.Cmp(want) != 0 {
			t.Errorf("ParsePool(%s, %q) = %v, %v, want %s", tc.kind, tc.in, got, ok, tc.want)
		}
	}
	for _, tc := range []struct {
		kind ResourceKind
		in   string
	}{
		{Memory, "badK"},
		{Memory, ""},
		{Memory, ".5K"},
		{Memory, "1e3"},
		{Memory, "1Pi"},
		{Memory, "100m"},
		{CPU, "1Gi"},
		{CPU, "1K"},
		{CPU, ".5"},
		{CPU, "-1"},
		{CPU, "1/2"},
		{CPU, "0x10"},
		{CPU, "1 K"},
		{CPU, "1.5m"},
	} {
		if v, ok := ParsePool(tc.kind, tc.in); ok {
			t.Errorf("ParsePool(%s, %q) read as %s, want unreadable", tc.kind, tc.in, v.RatString())
		}
	}
}

// KubernetesSpelling writes the uppercase K of a pool memory limit that reads in the API's memory
// grammar as k and leaves every other value, an unreadable one included, unchanged (AC-04).
func TestKubernetesSpelling(t *testing.T) {
	for in, want := range map[string]string{
		"7000K": "7000k", "256000K": "256000k", "1.5K": "1.5k",
		"512Mi": "512Mi", "100m": "100m", "badK": "badK", "1Ki": "1Ki", "": "", ".5K": ".5K",
	} {
		if got := KubernetesSpelling(in); got != want {
			t.Errorf("KubernetesSpelling(%q) = %q, want %q", in, got, want)
		}
	}
}
