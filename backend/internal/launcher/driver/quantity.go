// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strings"
)

// ResourceKind names a job resource: its unit decides the precision a setting may have.
type ResourceKind string

// The job resources the launcher sizes (hosted job pod resources).
const (
	CPU              ResourceKind = "cpu"
	Memory           ResourceKind = "memory"
	EphemeralStorage ResourceKind = "ephemeral-storage"
)

// ErrQuantityOutOfRange is a quantity the lexical stage refuses for its size alone: longer than
// maxSettingLength bytes, or a decimal exponent outside maxDecimalExponent, so no arithmetic ever
// builds a power for it.
var ErrQuantityOutOfRange = errors.New("is out of range")

const (
	// maxSettingLength bounds a setting's spelling; no value in range needs more.
	maxSettingLength = 64
	// maxDecimalExponent bounds a setting's decimal exponent (the exponent or decimal suffix minus
	// the fractional digits, after the digits' trailing zeros are dropped), before any binary suffix.
	maxDecimalExponent = 40
)

var (
	decimalSuffixes = map[string]int{"n": -9, "u": -6, "m": -3, "": 0, "k": 3, "M": 6, "G": 9, "T": 12, "P": 15, "E": 18}
	binarySuffixes  = map[string]int{"Ki": 1, "Mi": 2, "Gi": 3, "Ti": 4, "Pi": 5, "Ei": 6}
	maxInt64        = new(big.Rat).SetInt64(math.MaxInt64)
	thousand        = big.NewRat(1000, 1)
)

// lexed is a quantity read without arithmetic: its digits with leading and trailing zeros dropped,
// the power of ten they are scaled by, and the power of 1024 of a binary suffix.
type lexed struct {
	negative bool
	digits   string
	exp10    int
	bin      int
}

// lexQuantity reads a quantity in the Kubernetes grammar, or with pool in the pool grammar: no
// sign, no exponent, and uppercase K as a decimal multiple of 1000, the spelling the agent-pool API
// accepts. A setting longer than maxSettingLength or with a decimal exponent outside
// maxDecimalExponent is refused with ErrQuantityOutOfRange; forms math/big would also read (1/2,
// 0x10, 1p2) are not the grammar and are refused.
func lexQuantity(s string, pool bool) (lexed, error) {
	var lx lexed
	if !pool && len(s) > maxSettingLength {
		return lx, ErrQuantityOutOfRange
	}
	rest := s
	if !pool && rest != "" && (rest[0] == '+' || rest[0] == '-') {
		lx.negative = rest[0] == '-'
		rest = rest[1:]
	}
	intPart, rest := leadingDigits(rest)
	var frac string
	if strings.HasPrefix(rest, ".") {
		frac, rest = leadingDigits(rest[1:])
	}
	if intPart == "" && frac == "" {
		return lx, errNotQuantity
	}
	exp, err := suffixExponent(rest, pool, &lx)
	if err != nil {
		return lx, err
	}
	digits := strings.TrimLeft(intPart+frac, "0")
	exp -= len(frac)
	trimmed := strings.TrimRight(digits, "0")
	exp += len(digits) - len(trimmed)
	if trimmed == "" {
		return lexed{digits: "0"}, nil
	}
	lx.digits, lx.exp10 = trimmed, exp
	if !pool && (exp < -maxDecimalExponent || exp > maxDecimalExponent) {
		return lx, ErrQuantityOutOfRange
	}
	return lx, nil
}

var errNotQuantity = errors.New("is not a Kubernetes quantity")

// suffixExponent reads a quantity's suffix: a decimal suffix gives a power of ten, a binary suffix
// sets lx.bin, and in the Kubernetes grammar an exponent gives its signed integer.
func suffixExponent(suffix string, pool bool, lx *lexed) (int, error) {
	if e, ok := decimalSuffixes[suffix]; ok {
		return e, nil
	}
	if pool && suffix == "K" {
		return 3, nil
	}
	if b, ok := binarySuffixes[suffix]; ok {
		lx.bin = b
		return 0, nil
	}
	if pool || len(suffix) < 2 || (suffix[0] != 'e' && suffix[0] != 'E') {
		return 0, errNotQuantity
	}
	body, sign := suffix[1:], 1
	if body[0] == '+' || body[0] == '-' {
		if body[0] == '-' {
			sign = -1
		}
		body = body[1:]
	}
	digits, tail := leadingDigits(body)
	if digits == "" || tail != "" {
		return 0, errNotQuantity
	}
	digits = strings.TrimLeft(digits, "0")
	// Any exponent this long is out of range; refusing it here keeps the conversion exact.
	if len(digits) > 6 {
		return 0, ErrQuantityOutOfRange
	}
	e := 0
	for _, c := range digits {
		e = e*10 + int(c-'0')
	}
	return sign * e, nil
}

func leadingDigits(s string) (string, string) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i], s[i:]
}

// value is a lexed quantity's exact value; the lexical stage has bounded its exponent.
func (lx lexed) value() *big.Rat {
	n, _ := new(big.Int).SetString(lx.digits, 10)
	v := new(big.Rat).SetInt(n)
	if lx.exp10 != 0 {
		p := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(abs(lx.exp10))), nil)
		if lx.exp10 > 0 {
			v.Mul(v, new(big.Rat).SetInt(p))
		} else {
			v.Quo(v, new(big.Rat).SetInt(p))
		}
	}
	if lx.bin > 0 {
		v.Mul(v, new(big.Rat).SetInt(new(big.Int).Lsh(big.NewInt(1), uint(10*lx.bin))))
	}
	if lx.negative {
		v.Neg(v)
	}
	return v
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// ParseSetting reads a launcher resource setting: a strictly positive Kubernetes quantity, a whole
// number of millicores for CPU or of bytes for memory and storage, that fits a signed 64-bit count
// of that unit. It returns the value in cores or bytes.
func ParseSetting(kind ResourceKind, s string) (*big.Rat, error) {
	lx, err := lexQuantity(s, false)
	if err != nil {
		return nil, err
	}
	v := lx.value()
	if v.Sign() <= 0 {
		return nil, errors.New("must be greater than zero")
	}
	units, unit := v, "a byte"
	if kind == CPU {
		units, unit = new(big.Rat).Mul(v, thousand), "a millicore"
	}
	if !units.IsInt() {
		return nil, fmt.Errorf("is finer than %s", unit)
	}
	if units.Cmp(maxInt64) > 0 {
		return nil, errors.New("is beyond the 64-bit range")
	}
	return v, nil
}

// The agent-pool API's grammar for each resource's limit (backend/internal/api/v2/handlers/
// agent_pools.go, cpuLimitPattern and memoryLimitPattern): CPU is cores or whole millicores; memory
// is bytes or a number with a binary or decimal suffix up to T, uppercase K included.
var poolPatterns = map[ResourceKind]*regexp.Regexp{
	CPU:    regexp.MustCompile(`^(?:[0-9]+m|[0-9]+(?:\.[0-9]+)?)$`),
	Memory: regexp.MustCompile(`^(?:[0-9]+|[0-9]+(?:\.[0-9]+)?(?:Ki|Mi|Gi|Ti|K|M|G|T))$`),
}

// ParsePool reads a pool's limit of a resource in the agent-pool API's grammar for that resource,
// for comparison, reporting false for a value outside it. Pool values are at most 32 bytes (the
// agent pool's varchar(32) columns), so their exact values are cheap.
func ParsePool(kind ResourceKind, s string) (*big.Rat, bool) {
	if p, ok := poolPatterns[kind]; !ok || !p.MatchString(s) {
		return nil, false
	}
	lx, err := lexQuantity(s, true)
	if err != nil {
		return nil, false
	}
	return lx.value(), true
}

// KubernetesSpelling is a pool memory limit as a Kubernetes quantity: the uppercase K of a value
// that reads in the API's memory grammar, which Kubernetes refuses, written as k, the same value;
// any other value, an unreadable one included, is returned unchanged.
func KubernetesSpelling(s string) string {
	if _, ok := ParsePool(Memory, s); ok && strings.HasSuffix(s, "K") {
		return s[:len(s)-1] + "k"
	}
	return s
}
