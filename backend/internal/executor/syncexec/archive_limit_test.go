// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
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
	large, compressible := t.TempDir(), t.TempDir()
	for _, repo := range []string{large, compressible} {
		write(repo, "site.yml", []byte("- hosts: all\n"))
	}
	write(large, "blob", randomBytes(1<<20))
	write(compressible, "zeros", make([]byte, 1<<20))

	for name, capture := range map[string]func(repo string) error{
		"playbook": func(repo string) error {
			_, _, err := BuildPlaybookSnapshot(t.Context(), repo)
			return err
		},
		"configuration": func(repo string) error {
			_, _, err := captureTree(t.Context(), repo, models.WorkItemConfigurationSnapshot, io.Discard)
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

// randomBytes returns n bytes that do not compress.
func randomBytes(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(rand.IntN(256)) //nolint:gosec // G404: only has to be hard to compress
	}
	return data
}

// The error of a repository over the limit says which files to look at first.
func TestBuildPlaybookSnapshot_NamesTheLargestFilesOverTheLimit(t *testing.T) {
	previous := archiveLimits
	archiveLimits.playbook = 1 << 20
	t.Cleanup(func() { archiveLimits = previous })

	repo := t.TempDir()
	for name, kib := range map[string]int{
		"site.yml": 100, "roles/web/files/app.tar": 700, "docs/video.mp4": 600, "a.iso": 500,
		"z.iso": 400, "images/logo.png": 300, "small.bin": 200,
	} {
		writeFile(t, repo, name, string(randomBytes(kib<<10)))
	}
	_, _, err := BuildPlaybookSnapshot(t.Context(), repo)
	const want = "the repository's content is larger than 1 MiB once compressed; its largest files are: " +
		"roles/web/files/app.tar (700 KiB), docs/video.mp4 (600 KiB), a.iso (500 KiB), z.iso (400 KiB), images/logo.png (300 KiB)"
	if err == nil || err.Error() != want {
		t.Errorf("BuildPlaybookSnapshot() = %v\nwant %s", err, want)
	}
}

// A tree that a job would refuse to unpack fails the capture, however well it compresses.
func TestBuildPlaybookSnapshot_RefusesATreeAJobCannotUnpack(t *testing.T) {
	seed := func(t *testing.T) string {
		repo := t.TempDir()
		writeFile(t, repo, "site.yml", strings.Repeat("#", 1000))
		writeFile(t, repo, "files/data", strings.Repeat("0", 2048))
		symlink(t, repo, "linked", "files")
		return repo
	}
	for _, tt := range []struct {
		name           string
		perFile, total int64
		entries        int
		want           string // "" is a tree within the limits
	}{
		{"at every limit", 2048, 3048, 4, ""},
		{"entries", 2048, 3048, 3, "the repository holds more than 3 files, directories and links, which is the most a job can unpack"},
		{"one file", 1024, 3048, 4, "files/data is 2 KiB, and the largest file a job can unpack is 1 KiB"},
		{"the total", 2048, 3047, 4, "the repository's files are larger than 3 KiB in total, which is the most a job can unpack"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			old := executor.ExtractLimits
			executor.ExtractLimits.PerFile, executor.ExtractLimits.Total, executor.ExtractLimits.Entries = tt.perFile, tt.total, tt.entries
			t.Cleanup(func() { executor.ExtractLimits = old })

			data, _, err := BuildPlaybookSnapshot(t.Context(), seed(t))
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Errorf("BuildPlaybookSnapshot() = %v, want %q", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := executor.ExtractPlaybookSnapshot(bytes.NewReader(data), t.TempDir()); err != nil {
				t.Errorf("a captured tree does not unpack: %v", err)
			}
		})
	}
}
