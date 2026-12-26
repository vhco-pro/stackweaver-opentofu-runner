// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/security/archive"
)

// ExtractLimits bound what one archive may unpack to, against decompression bombs and
// runaway snapshots. The capture of a playbook snapshot refuses a repository over them, so that no
// snapshot is stored that a job cannot unpack. A snapshot download is capped at 1 GiB compressed
// (the snapshot download cap), so the total allows a few times that once unpacked; the
// per-file limit is the long-standing one. Variables so tests can shrink them.
var ExtractLimits = struct {
	PerFile int64 // bytes one entry may unpack to
	Total   int64 // bytes the whole archive may unpack to
	Entries int   // entries (files, directories, anything) the archive may hold
}{
	PerFile: 100 << 20,
	Total:   4 << 30,
	Entries: 200_000,
}

// maxLinkTarget is the longest target of a symbolic link, as Linux bounds it.
const maxLinkTarget = 4095

// ExtractTarGz unpacks a gzip-compressed tarball read from r into targetDir: a job's configuration,
// a playbook snapshot or any other archive the executor is served. Every entry name is validated
// before a path is built from it, and the unpacked size is bounded per file, in total and in
// entries; an archive over a limit fails the extraction rather than leaving a truncated tree,
// because a truncated playbook or configuration would run.
//
// Symbolic links are left out. ExtractPlaybookSnapshot restores them.
func ExtractTarGz(r io.Reader, targetDir string) error {
	return extractTarGz(r, targetDir, nil)
}

// ExtractPlaybookSnapshot unpacks a playbook snapshot as ExtractTarGz does, and restores the symbolic
// links it holds. They are made once every file is written, so no file is written through one, and a
// link that does not lead to something inside targetDir is left out.
func ExtractPlaybookSnapshot(r io.Reader, targetDir string) error {
	links := map[string]string{}
	if err := extractTarGz(r, targetDir, links); err != nil || len(links) == 0 {
		return err
	}
	root, err := os.OpenRoot(targetDir)
	if err != nil {
		return fmt.Errorf("opening the extracted snapshot: %w", err)
	}
	defer func() { _ = root.Close() }()
	names := slices.Sorted(maps.Keys(links))
	for _, name := range names {
		if err := root.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			return fmt.Errorf("creating parent directory: %w", err)
		}
		if err := root.Symlink(links[name], name); err != nil {
			return fmt.Errorf("creating symbolic link: %w", err)
		}
	}
	// A link that goes through another can only be judged with all of them in place, and the root
	// follows none that leaves it.
	var unusable []string
	for _, name := range names {
		if _, err := root.Stat(name); err != nil {
			unusable = append(unusable, name)
		}
	}
	for _, name := range unusable {
		logger.Warnf("Leaving out the symbolic link %s: it does not lead to anything inside the snapshot", name)
		if err := root.Remove(name); err != nil {
			return fmt.Errorf("removing symbolic link: %w", err)
		}
	}
	return nil
}

// extractTarGz unpacks an archive's files and directories, and records its symbolic links, name to
// target, in links unless that is nil.
func extractTarGz(r io.Reader, targetDir string, links map[string]string) error {
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("creating gzip reader: %w", err)
	}
	defer func() {
		if err := gzr.Close(); err != nil {
			logger.Warnf("Failed to close gzip reader: %v", err)
		}
	}()

	tr := tar.NewReader(gzr)

	var (
		entries   int
		extracted int64
	)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading tar entry: %w", err)
		}
		entries++
		if entries > ExtractLimits.Entries {
			return fmt.Errorf("archive has more than %d entries", ExtractLimits.Entries)
		}

		// Validate the entry name BEFORE constructing any filesystem path.
		// archive.SafeEntryName uses filepath.IsLocal which CodeQL's
		// go/zipslip query recognises as a sanitiser (Wave 8 / D3).
		safeName, err := archive.SafeEntryName(header.Name)
		if err != nil {
			return fmt.Errorf("invalid file path in archive: %w", err)
		}
		target := filepath.Join(targetDir, safeName) //nolint:gosec // safeName validated by archive.SafeEntryName

		// Defence-in-depth: also verify the joined path stays under targetDir.
		cleanTarget := filepath.Clean(target)
		cleanTargetDir := filepath.Clean(targetDir)
		if !strings.HasPrefix(cleanTarget, cleanTargetDir+string(filepath.Separator)) && cleanTarget != cleanTargetDir {
			return fmt.Errorf("invalid file path in archive (directory traversal attempt): %s", header.Name)
		}

		switch header.Typeflag {
		case tar.TypeSymlink:
			if links != nil {
				if len(header.Linkname) > maxLinkTarget {
					return fmt.Errorf("the target of symbolic link %s is longer than %d bytes", header.Name, maxLinkTarget)
				}
				links[safeName] = filepath.FromSlash(header.Linkname)
			}
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil { //nolint:gosec // archive directory permissions
				return fmt.Errorf("creating directory: %w", err)
			}
		case tar.TypeReg:
			// Ensure parent directory exists
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return fmt.Errorf("creating parent directory: %w", err)
			}

			// Security: Validate file mode to prevent integer overflow
			fileMode := header.Mode & 0o777 // Only use permission bits (0-777 octal)
			if fileMode > 0o777 {
				fileMode = 0o644 // Default to safe permissions if invalid
			}

			f, err := os.OpenFile(target, os.O_CREATE|os.O_RDWR|os.O_TRUNC, os.FileMode(fileMode)) //nolint:gosec // fileMode is validated above
			if err != nil {
				return fmt.Errorf("creating file: %w", err)
			}

			// Security: bound what one entry may decompress to. One byte past the limit is
			// read so a file at the limit is told apart from one over it: an oversized file
			// fails the extraction, because cutting it off would run a truncated playbook.
			written, err := io.Copy(f, io.LimitReader(tr, ExtractLimits.PerFile+1))
			if closeErr := f.Close(); closeErr != nil {
				logger.Warnf("Failed to close file %s: %v", target, closeErr)
			}
			if err != nil {
				return fmt.Errorf("writing file: %w", err)
			}
			if written > ExtractLimits.PerFile {
				return fmt.Errorf("archive entry %s is larger than the %d byte per-file limit", header.Name, ExtractLimits.PerFile)
			}
			extracted += written
			if extracted > ExtractLimits.Total {
				return fmt.Errorf("archive unpacks to more than the %d byte limit", ExtractLimits.Total)
			}
		}
	}

	return nil
}
