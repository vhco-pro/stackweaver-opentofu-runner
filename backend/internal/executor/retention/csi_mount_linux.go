// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"golang.org/x/sys/unix"
)

// CSIMountedVolume checks the same independently signed physical handle every
// time the installed supervisor opens its retained mount.
type CSIMountedVolume struct {
	Identity runnercontract.CSIVolumeIdentity
	Trust    runnercontract.CSIEncryptionTrust
	LUKSUUID string
}

func (v CSIMountedVolume) allocate(file *os.File, size int64) error {
	return unix.Fallocate(int(file.Fd()), 0, 0, size)
}

func (v CSIMountedVolume) Verify(ctx context.Context, path string) (Backing, error) {
	if err := v.Trust.VerifyRetainedEncryption(ctx, v.Identity); err != nil {
		return Backing{}, errors.Join(ErrScopeUnavailable, err)
	}
	switch v.Identity.Provisioner {
	case "hostpath.csi.k8s.io":
		// The disposable host-path qualifier uses an actual encrypted filesystem.
		volume := EncryptedMount{LUKSUUID: v.LUKSUUID, KeyID: v.Identity.KeyID}
		if _, err := volume.Verify(ctx, path); err != nil {
			return Backing{}, err
		}
		if err := v.verifyExactHostPathMount(path); err != nil {
			return Backing{}, err
		}
	case "ebs.csi.aws.com":
		if err := verifyEBSDevice(path, v.Identity.Handle); err != nil {
			return Backing{}, err
		}
	default:
		return Backing{}, ErrScopeUnavailable
	}
	return Backing{Handle: "csi:" + v.Identity.Provisioner + ":" + v.Identity.Handle, KeyID: v.Identity.KeyID}, nil
}

func verifyEBSDevice(path, volumeID string) error {
	if !strings.HasPrefix(volumeID, "vol-") || strings.ContainsAny(volumeID, "/\\") {
		return ErrScopeUnavailable
	}
	absolute, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	device, err := enclosingMountDevice(string(mounts), absolute)
	if err != nil {
		return err
	}
	serial, err := os.ReadFile(filepath.Join("/sys/dev/block", device, "device", "serial")) //nolint:gosec // the mountinfo match validates the kernel device number
	if err != nil || strings.TrimSpace(string(serial)) != strings.ReplaceAll(volumeID, "-", "") {
		return errors.Join(ErrScopeUnavailable, err)
	}
	return nil
}

func (v CSIMountedVolume) verifyExactHostPathMount(path string) error {
	absolute, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	best, bound := "", ""
	for line := range strings.SplitSeq(string(mounts), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && (absolute == fields[4] || strings.HasPrefix(absolute, fields[4]+"/")) && len(fields[4]) > len(best) {
			best, bound = fields[4], fields[3]
		}
	}
	if best == "" || filepath.Base(bound) != v.Identity.Handle {
		return ErrScopeUnavailable
	}
	return nil
}
