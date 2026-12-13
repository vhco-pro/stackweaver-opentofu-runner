// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const ociAuxiliaryPath = "/usr/local/libexec/stackweaver-recovery/aux"

func VerifyOCIAuxiliary(path, digest string, policy OCIProcessPolicy) error {
	if path != ociAuxiliaryPath {
		return ErrScopeUnavailable
	}
	return errors.Join(policy.Verify(), verifyEngineFile(path, digest))
}

func ExecOCIAuxiliary(args []string) error {
	if len(args) == 0 || args[0] == "" || os.Geteuid() == 0 {
		return ErrIsolationUnconfirmed
	}
	aa, _ := os.ReadFile("/proc/self/attr/apparmor/current")
	se, _ := os.ReadFile("/proc/self/attr/current")
	label := strings.SplitN(strings.TrimRight(string(se), "\x00\n"), ":", 4)
	if !isEnforcedAuxiliaryAppArmor(string(aa)) &&
		(len(label) != 4 || label[2] != "stackweaver_recovery_auxiliary_t") {
		return ErrIsolationUnconfirmed
	}
	return unix.Exec(args[0], args, os.Environ())
}

func isEnforcedAuxiliaryAppArmor(raw string) bool {
	stack, enforcing := strings.CutSuffix(strings.TrimRight(raw, "\x00\n"), " (enforce)")
	if enforcing {
		for profile := range strings.SplitSeq(stack, "//&") {
			if strings.HasSuffix(profile, "-auxiliary") {
				return true
			}
		}
	}
	return false
}
