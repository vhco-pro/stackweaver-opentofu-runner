// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// BuildPlaybookSnapshot produces the gzipped tar a job runs its playbook from: the whole repository in
// repoDir, as capturePaths captures it. No scan of a playbook can tell which files a play reads,
// because modules, lookups and roles name them at run time.
//
// It also returns how many of the archive's files are Git LFS pointers.
func BuildPlaybookSnapshot(ctx context.Context, repoDir string) (archive []byte, pointers int, err error) {
	return capturePaths(ctx, repoDir, []string{"."})
}

// recognizeTool looks for a tool in directory of the captured repository in repoDir, for the
// capture's manifest, and names what it found in out. It is nil when the directory holds none. A nil
// table is preparation.DefaultTable.
func recognizeTool(repoDir, directory string, tools *preparation.Table, out io.Writer) (*runnercontract.RecognizedPreparation, error) {
	if tools == nil {
		table := preparation.DefaultTable()
		tools = &table
	}
	found, ok, err := tools.Recognize(os.DirFS(repoDir), directory)
	if err != nil {
		return nil, fmt.Errorf("looking for the configuration's tool: %w", err)
	}
	if !ok {
		return nil, nil //nolint:nilnil // no tool is an answer, not a failure
	}
	definition, _ := tools.Lookup(found.Tool)
	_, _ = fmt.Fprintf(out, "Found %s", definition.Name)
	if found.Language != "" {
		_, _ = fmt.Fprintf(out, " (%s)", found.Language)
	}
	_, _ = fmt.Fprintln(out)
	return &runnercontract.RecognizedPreparation{Tool: found.Tool, Language: found.Language, PackageManager: found.PackageManager}, nil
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
