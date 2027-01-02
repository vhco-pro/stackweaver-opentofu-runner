// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// EnterOCIScope is the launcher's trusted pre-exec entry point. The installation
// delegates the exact child of the original container, and the engine is
// executed only after the kernel reports that this process is in that child.
func EnterOCIScope(args []string) error {
	if len(args) < 6 || os.Geteuid() == 0 || !filepath.IsAbs(args[0]) || !strings.HasPrefix(args[1], "/") ||
		strings.ContainsAny(args[1], "\r\n") || !ociEngineCommand(args[5:]) {
		return ErrIsolationUnconfirmed
	}
	group, expectedMembership, bootID, engine, digest := args[0], args[1], args[2], args[3], args[4]
	actualBoot, err := LinuxBootID()
	if err != nil || actualBoot != bootID || filepath.Base(group) != filepath.Base(expectedMembership) {
		return errors.Join(ErrIsolationUnconfirmed, err)
	}
	if err := verifyEngineFile(engine, digest); err != nil {
		return err
	}
	if err := enterDelegatedOCIGroup(group, expectedMembership); err != nil {
		return err
	}
	return unix.Exec(engine, append([]string{engine}, args[5:]...), os.Environ())
}

// ociEngineCommand reports whether the supervisor runs this command. Of show it only runs the one
// LinuxScope.Show builds, which reads the saved plan.
func ociEngineCommand(args []string) bool {
	switch args[0] {
	case "init", "plan", "apply", "version":
		return true
	case "show":
		return len(args) == 3 && args[1] == "-json" && filepath.IsAbs(args[2])
	}
	return false
}

func enterDelegatedOCIGroup(group, expectedMembership string) error {
	scope, err := os.OpenRoot(group)
	if err != nil {
		return err
	}
	defer func() { _ = scope.Close() }()
	groupDir, err := scope.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = groupDir.Close() }()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(groupDir.Fd()), &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return errors.Join(ErrIsolationUnconfirmed, err)
	}
	member, err := scope.OpenFile("cgroup.procs", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, writeErr := io.WriteString(member, strconv.Itoa(os.Getpid()))
	if err := errors.Join(writeErr, member.Close()); err != nil {
		return fmt.Errorf("enter exact delegated scope: %w", err)
	}
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || strings.TrimSpace(string(raw)) != "0::"+expectedMembership {
		return errors.Join(ErrIsolationUnconfirmed, err)
	}
	return nil
}
