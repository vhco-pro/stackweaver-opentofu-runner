// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !unix

package ansibleexec

import (
	"errors"
	"os"
)

// openPublished refuses: ansible-playbook runs on no such system, so no play has published anything.
func openPublished(string) (*os.File, error) {
	return nil, errors.ErrUnsupported
}
