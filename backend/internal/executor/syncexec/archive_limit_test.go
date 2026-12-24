// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// A repository above what the API stores is refused while it is archived, not once all of it is in
// memory. What compresses to less than the limit is captured however large it is.
func TestArchivesStopAtTheAPIsLimit(t *testing.T) {
	previous := archiveLimits
	archiveLimits.playbook, archiveLimits.repository = 64<<10, 64<<10
	t.Cleanup(func() { archiveLimits = previous })

	write := func(repo, name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(repo, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	random := make([]byte, 1<<20)
	for i := range random {
		random[i] = byte(rand.IntN(256)) //nolint:gosec // G404: only has to be hard to compress
	}
	large, compressible := t.TempDir(), t.TempDir()
	for _, repo := range []string{large, compressible} {
		// The include makes the playbook snapshot hold the whole repository.
		write(repo, "site.yml", []byte("- hosts: all\n  tasks:\n    - include_tasks: other.yml\n"))
	}
	write(large, "blob", random)
	write(compressible, "zeros", make([]byte, 1<<20))

	for name, capture := range map[string]func(repo string) error{
		"playbook": func(repo string) error {
			_, _, err := BuildPlaybookSnapshot(t.Context(), repo, "site.yml")
			return err
		},
		"configuration": func(repo string) error {
			_, err := captureTree(t.Context(), repo, models.WorkItemConfigurationSnapshot, io.Discard)
			return err
		},
	} {
		if err := capture(large); err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Errorf("%s of a large repository = %v, want it refused for its size", name, err)
		}
		if err := capture(compressible); err != nil {
			t.Errorf("%s of a repository that compresses well = %v", name, err)
		}
	}
}
