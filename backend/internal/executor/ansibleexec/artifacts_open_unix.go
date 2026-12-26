// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build unix

package ansibleexec

import (
	"os"
	"syscall"
)

// openPublished opens the file a play published into. It follows no link and waits for no writer.
func openPublished(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: a fixed name in the job's secret directory
}
