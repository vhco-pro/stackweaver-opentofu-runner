// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"fmt"
	"os"
)

// JobHome creates a home directory for one job under root (the system temp directory when empty)
// and returns it with the function that removes it. An executor in the launcher's own process
// shares the launcher's home with every other job there, and engines run what they find in it:
// plugins, CLI configuration, ssh configuration. In a container or pod the home is the job's own
// already, so JobHome returns "" there and the job keeps it.
func JobHome(root string) (dir string, remove func(), err error) {
	if os.Getenv(EnvPlaced) == "1" {
		return "", func() {}, nil
	}
	dir, err = os.MkdirTemp(root, "stackweaver-home-")
	if err != nil {
		return "", nil, fmt.Errorf("creating the job's home directory: %w", err)
	}
	return dir, func() { _ = os.RemoveAll(dir) }, nil
}
