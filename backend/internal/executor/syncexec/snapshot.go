// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

// BuildPlaybookSnapshot produces the gzipped tar a job runs its playbook from: the whole repository in
// repoDir, as capturePaths captures it. No scan of a playbook can tell which files a play reads,
// because modules, lookups and roles name them at run time.
//
// It also returns how many of the archive's files are Git LFS pointers.
func BuildPlaybookSnapshot(ctx context.Context, repoDir string) (archive []byte, pointers int, err error) {
	return capturePaths(ctx, repoDir, []string{"."})
}

// checkPlaybookFile refuses a playbook path that names no file of the repository. The path may go
// through symbolic links that stay inside the repository.
func checkPlaybookFile(repoDir, playbookPath string) error {
	repo, err := os.OpenRoot(repoDir)
	if err != nil {
		return fmt.Errorf("opening the repository: %w", err)
	}
	defer func() { _ = repo.Close() }()
	if _, err := repo.Lstat(filepath.FromSlash(playbookPath)); err != nil {
		return fmt.Errorf("playbook file not found at path: %s", playbookPath)
	}
	real, _, ok := newRepoPaths(repo).resolve(playbookPath)
	if !ok {
		return fmt.Errorf("the playbook path is a symbolic link that leads to no file of the repository: %s", playbookPath)
	}
	if info, err := repo.Lstat(filepath.FromSlash(real)); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("the playbook path is not a file: %s", playbookPath)
	}
	return nil
}
