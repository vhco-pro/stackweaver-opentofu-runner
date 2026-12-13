// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"golang.org/x/sys/unix"
)

type OCIProcessPolicy struct {
	AppArmorProfile string `json:"apparmor_profile,omitempty"`
	SELinuxContext  string `json:"selinux_context,omitempty"`
}

type OCIScopeConfig struct {
	DelegatedGroup string
	Membership     string
	OriginalBoot   string
	EntryPath      string
	EntrySHA256    string
	EnginePath     string
	EngineSHA256   string
	Policy         OCIProcessPolicy
}

func OpenOCIScope(cfg OCIScopeConfig) (*LinuxScope, error) {
	if !filepath.IsAbs(cfg.DelegatedGroup) || !filepath.IsAbs(cfg.Membership) ||
		filepath.Base(cfg.DelegatedGroup) != filepath.Base(cfg.Membership) ||
		!strings.HasPrefix(filepath.Base(cfg.Membership), "state-") || cfg.OriginalBoot == "" {
		return nil, ErrIsolationUnconfirmed
	}
	if err := cfg.Policy.Verify(); err != nil {
		return nil, err
	}
	boot, err := LinuxBootID()
	if err != nil || boot != cfg.OriginalBoot {
		return nil, errors.Join(ErrIsolationUnconfirmed, err)
	}
	if err := verifyEngineFile(cfg.EntryPath, cfg.EntrySHA256); err != nil {
		return nil, err
	}
	if err := verifyEngineFile(cfg.EnginePath, cfg.EngineSHA256); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(cfg.DelegatedGroup))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	scope, err := openLinuxCgroup(root, filepath.Base(cfg.DelegatedGroup))
	if err != nil {
		return nil, err
	}
	empty, err := scope.empty()
	if err != nil || !empty {
		scope.Close()
		return nil, errors.Join(ErrIsolationUnconfirmed, err)
	}
	scope.oci, scope.bootID = &cfg, boot
	return scope, nil
}

func (p OCIProcessPolicy) Verify() error {
	if os.Geteuid() == 0 || (p.AppArmorProfile == "") == (p.SELinuxContext == "") {
		return ErrIsolationUnconfirmed
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	if !restrictedOCIStatus(string(status)) {
		return ErrIsolationUnconfirmed
	}
	var fs unix.Statfs_t
	if err := unix.Statfs("/", &fs); err != nil || fs.Flags&unix.ST_RDONLY == 0 {
		return errors.Join(ErrIsolationUnconfirmed, err)
	}
	if p.AppArmorProfile != "" {
		label, err := os.ReadFile("/proc/self/attr/apparmor/current")
		if err != nil || strings.TrimSpace(string(label)) != p.AppArmorProfile+" (enforce)" {
			return errors.Join(ErrIsolationUnconfirmed, err)
		}
		return nil
	}
	err = unix.Statfs(runnercontract.OCIRecoverySELinuxEnforce, &fs)
	if err != nil || fs.Flags&unix.ST_RDONLY == 0 {
		return errors.Join(ErrIsolationUnconfirmed, err)
	}
	if uint32(fs.Type) != unix.SELINUX_MAGIC { //nolint:gosec // Linux defines filesystem magic as a 32-bit value
		return ErrIsolationUnconfirmed
	}
	label, labelErr := os.ReadFile("/proc/self/attr/current")
	context := strings.TrimRight(string(label), "\x00\n")
	parts := strings.SplitN(context, ":", 4)
	enforcing, modeErr := os.ReadFile(runnercontract.OCIRecoverySELinuxEnforce)
	if labelErr != nil || modeErr != nil || context != p.SELinuxContext ||
		len(parts) != 4 || parts[2] != runnercontract.OCIRecoverySELinuxType ||
		strings.TrimSpace(string(enforcing)) != "1" {
		return errors.Join(ErrIsolationUnconfirmed, labelErr, modeErr)
	}
	return nil
}

func restrictedOCIStatus(status string) bool {
	required := map[string]string{
		"NoNewPrivs": "1",
		"CapEff":     "0000000000000000",
		"CapPrm":     "0000000000000000",
		"CapBnd":     "0000000000000000",
	}
	for line := range strings.SplitSeq(status, "\n") {
		key, value, _ := strings.Cut(line, ":")
		if expected, ok := required[key]; ok {
			if strings.TrimSpace(value) != expected {
				return false
			}
			delete(required, key)
		}
	}
	return len(required) == 0
}
