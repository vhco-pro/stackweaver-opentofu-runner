// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

var (
	deviceNumber = regexp.MustCompile(`^[0-9]+:[0-9]+$`)
	luks2Device  = regexp.MustCompile(`^CRYPT-LUKS2-([0-9a-f]{32})-.+$`)
)

// EncryptedMount verifies the live device, as seen inside the supervisor's
// mount namespace. An ordinary directory on the same host cannot provide a
// recovery reservation in place of its original encrypted volume.
type EncryptedMount struct {
	LUKSUUID string
	KeyID    string
}

func (v EncryptedMount) allocate(file *os.File, size int64) error {
	return unix.Fallocate(int(file.Fd()), 0, 0, size)
}

func (v EncryptedMount) Verify(ctx context.Context, path string) (Backing, error) {
	if err := ctx.Err(); err != nil {
		return Backing{}, err
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return Backing{}, err
	}
	absolute, err = filepath.EvalSymlinks(absolute)
	if err != nil {
		return Backing{}, err
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return Backing{}, err
	}
	device, err := enclosingMountDevice(string(mounts), absolute)
	if err != nil {
		return Backing{}, err
	}
	identity, err := os.ReadFile(filepath.Join("/sys/dev/block", device, "dm", "uuid")) //nolint:gosec // device is a validated mountinfo major:minor
	if err != nil {
		return Backing{}, errors.Join(ErrScopeUnavailable, err)
	}
	match := luks2Device.FindStringSubmatch(strings.TrimSpace(string(identity)))
	expected := strings.ReplaceAll(strings.ToLower(v.LUKSUUID), "-", "")
	if len(match) != 2 || v.KeyID == "" || match[1] != expected {
		return Backing{}, ErrScopeUnavailable
	}
	return Backing{Handle: "luks2:" + expected, KeyID: v.KeyID}, nil
}

func enclosingMountDevice(mounts, path string) (string, error) {
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	best := ""
	bestID := ""
	for line := range strings.SplitSeq(mounts, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || !deviceNumber.MatchString(f[2]) {
			continue
		}
		point := unescape.Replace(f[4])
		if (path == point || strings.HasPrefix(path, strings.TrimSuffix(point, "/")+"/")) && len(point) >= len(best) {
			best, bestID = point, f[2]
		}
	}
	if bestID == "" {
		return "", fmt.Errorf("resolve retained filesystem: %w", ErrScopeUnavailable)
	}
	return bestID, nil
}
