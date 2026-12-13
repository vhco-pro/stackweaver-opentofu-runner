// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !linux

package main

import (
	"context"
	"errors"
)

func runRecoveryCatalog(context.Context, []string, string) error {
	return errors.New("installed recovery catalog requires Linux")
}
