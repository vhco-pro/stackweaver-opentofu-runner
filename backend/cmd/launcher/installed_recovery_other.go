// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !linux

package main

import (
	"context"
	"errors"
	"io"

	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
)

func connectInstalledRecovery(path string) (recoveryExecutor, error) {
	if path != "" {
		return nil, errors.New("native state retention requires Linux")
	}
	return nil, nil
}

func serveInstalledRecovery(context.Context, string) error {
	return errors.New("native state retention requires Linux")
}

func measureInstalledRecovery(string) error {
	return errors.New("native state retention requires Linux")
}

func loadOCIRecovery(context.Context, string) (ociSupervisor, func(), error) {
	return nil, nil, errors.New("OCI state retention requires Linux")
}

func runContainerRecoveryController(context.Context, string) error {
	return errors.New("OCI state retention requires Linux")
}

func sealInstalledCSIPlacement(context.Context, string, string) error {
	return errors.New("CSI state retention requires Linux")
}

func releaseInstalledCSIPlacement(context.Context, string, []string) error {
	return retention.ErrScopeUnavailable
}

func reportInstalledCSIIsolation(context.Context, string, []string, io.Writer) error {
	return retention.ErrIsolationUnconfirmed
}
