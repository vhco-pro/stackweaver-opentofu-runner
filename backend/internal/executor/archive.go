// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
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

// MaxConfigurationLinkBytes bounds the link names and targets retained during configuration reads.
const MaxConfigurationLinkBytes = 4 << 20

// ExtractTarGz unpacks a configuration into the executor's private, empty work directory.
// It copies in-tree link targets as files or directories after extracting the archive's data.
func ExtractTarGz(r io.Reader, targetDir string) error {
	root, err := os.OpenRoot(targetDir)
	if err != nil {
		return fmt.Errorf("opening the configuration directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return fmt.Errorf("reading the configuration directory: %w", err)
	}
	if len(entries) != 0 {
		return errors.New("the configuration directory must be empty before extraction")
	}
	return extractTarGz(r, root, map[string]string{}, true)
}

// ExtractPlaybookSnapshot unpacks a playbook snapshot as ExtractTarGz does, and restores the symbolic
// links it holds. They are made once every file is written, so no file is written through one, and a
// link that does not lead to something inside targetDir is left out.
func ExtractPlaybookSnapshot(r io.Reader, targetDir string) error {
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		return fmt.Errorf("creating the snapshot directory: %w", err)
	}
	root, err := os.OpenRoot(targetDir)
	if err != nil {
		return fmt.Errorf("opening the snapshot directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	links := map[string]string{}
	if err := extractTarGz(r, root, links, false); err != nil {
		return err
	}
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

// extractTarGz writes ordinary archive entries and records symbolic links without creating them.
func extractTarGz(r io.Reader, root *os.Root, links map[string]string, configuration bool) error {
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("creating gzip reader: %w", err)
	}
	defer func() {
		if err := gzr.Close(); err != nil {
			logger.Warnf("Closing gzip reader: %v", err)
		}
	}()

	tr := tar.NewReader(gzr)

	var (
		entries   int
		extracted int64
		linkBytes int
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

		safeName, err := archive.SafeEntryName(header.Name)
		if err != nil {
			return fmt.Errorf("invalid file path in archive: %w", err)
		}
		name := filepath.Clean(safeName)
		if configuration {
			for part := range strings.SplitSeq(safeName, string(filepath.Separator)) {
				if part == ".." {
					return fmt.Errorf("archive entry %q contains a parent path component", header.Name)
				}
			}
			if link := ConfigurationLinkOnPath(links, name); link != "" {
				if link == name {
					return fmt.Errorf("archive entry %q conflicts with symbolic link %q", header.Name, link)
				}
				return fmt.Errorf("archive entry %q is under symbolic link %q", header.Name, link)
			}
		}

		switch header.Typeflag {
		case tar.TypeLink:
			if configuration {
				return fmt.Errorf("archive entry %q is a hard link", header.Name)
			}
		case tar.TypeSymlink:
			if len(header.Linkname) > maxLinkTarget {
				return fmt.Errorf("the target of symbolic link %q is longer than %d bytes", header.Name, maxLinkTarget)
			}
			if configuration {
				linkBytes += len(header.Name) + len(header.Linkname)
				if linkBytes > MaxConfigurationLinkBytes {
					return fmt.Errorf("the archive's symbolic links take more than %d bytes", MaxConfigurationLinkBytes)
				}
				if _, err := root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
					if err != nil {
						return fmt.Errorf("checking symbolic link %q: %w", name, err)
					}
					return fmt.Errorf("archive entry %q conflicts with symbolic link %q", header.Name, name)
				}
				// Reserve implicit parents, including those of a link that comes before its target.
				if err := root.MkdirAll(filepath.Dir(name), 0o750); err != nil {
					return fmt.Errorf("creating parent directory for symbolic link %q: %w", name, err)
				}
			}
			links[name] = filepath.FromSlash(header.Linkname)
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil { //nolint:gosec // archive directory permissions
				return fmt.Errorf("creating directory: %w", err)
			}
		case tar.TypeReg:
			// Ensure parent directory exists
			if err := root.MkdirAll(filepath.Dir(name), 0o750); err != nil {
				return fmt.Errorf("creating parent directory: %w", err)
			}

			// Security: Validate file mode to prevent integer overflow
			fileMode := header.Mode & 0o777 // Only use permission bits (0-777 octal)
			if fileMode > 0o777 {
				fileMode = 0o644 // Default to safe permissions if invalid
			}

			f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(fileMode)) //nolint:gosec // fileMode is validated above
			if err != nil {
				return fmt.Errorf("creating file: %w", err)
			}

			// Security: bound what one entry may decompress to. One byte past the limit is
			// read so a file at the limit is told apart from one over it: an oversized file
			// fails the extraction, because cutting it off would run a truncated playbook.
			written, err := io.Copy(f, io.LimitReader(tr, ExtractLimits.PerFile+1))
			if err := errors.Join(err, f.Close()); err != nil {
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

	if configuration {
		return copyConfigurationLinks(root, links, entries, extracted)
	}
	return nil
}

// ConfigurationLinkOnPath finds a recorded link at name or in one of its parents.
// Both name and the link keys are clean, native paths relative to the configuration root.
func ConfigurationLinkOnPath(links map[string]string, name string) string {
	for at := name; at != "."; at = filepath.Dir(at) {
		if _, ok := links[at]; ok {
			return at
		}
	}
	return ""
}

func isTerraformDataPath(name string) bool {
	// Managed runs initialize a fresh TF_DATA_DIR.
	for part := range strings.SplitSeq(name, string(filepath.Separator)) {
		if part == ".terraform" {
			return true
		}
	}
	return false
}

// ConfigurationLinkNames sorts configuration links and cache links for target subtree checks.
func ConfigurationLinkNames(links map[string]string) (names, cacheNames []string) {
	for name := range links {
		if isTerraformDataPath(name) {
			cacheNames = append(cacheNames, name)
		} else {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	slices.Sort(cacheNames)
	return names, cacheNames
}

// ConfigurationLinkTarget resolves a recorded link without traversing any other link.
// It returns an empty path for links in uploaded .terraform data directories. The sorted lists
// from ConfigurationLinkNames are used to check directory targets.
func ConfigurationLinkTarget(links map[string]string, names, cacheNames []string, name string) (string, error) {
	if isTerraformDataPath(name) {
		return "", nil
	}
	target := links[name]
	if len(target) > maxLinkTarget {
		return "", fmt.Errorf("the target of symbolic link %q is longer than %d bytes", name, maxLinkTarget)
	}
	if target == "" || os.IsPathSeparator(target[0]) || filepath.VolumeName(target) != "" || strings.ContainsRune(target, 0) {
		return "", fmt.Errorf("symbolic link %q requires a relative target, got %q", name, target)
	}
	at := filepath.Dir(name)
	for part := range strings.SplitSeq(target, string(filepath.Separator)) {
		switch part {
		case "", ".":
		case "..":
			if at == "." {
				return "", fmt.Errorf("target %q of symbolic link %q escapes the configuration", target, name)
			}
			at = filepath.Dir(at)
		default:
			if !filepath.IsLocal(part) {
				return "", fmt.Errorf("symbolic link %q has an invalid target %q", name, target)
			}
			at = filepath.Join(at, part)
			if _, ok := links[at]; ok {
				return "", fmt.Errorf("symbolic link %q target passes through symbolic link %q", name, at)
			}
		}
	}
	if isTerraformDataPath(at) {
		// The copy makes this cache subtree part of the configuration.
		names = cacheNames
	}
	prefix := at + string(filepath.Separator)
	index, _ := slices.BinarySearch(names, prefix)
	if at == "." || index < len(names) && strings.HasPrefix(names[index], prefix) {
		return "", fmt.Errorf("symbolic link %q target directory contains symbolic links", name)
	}
	return at, nil
}

// copyConfigurationLinks works on the private tree while it still contains only ordinary files and
// directories. Rejecting links in source paths and subtrees makes the copies independent of order.
func copyConfigurationLinks(root *os.Root, links map[string]string, entries int, extracted int64) error {
	names, cacheNames := ConfigurationLinkNames(links)
	for _, name := range names {
		target, err := ConfigurationLinkTarget(links, names, cacheNames, name)
		if err != nil {
			return err
		}
		prefix := target + string(filepath.Separator)
		// Check the original spelling too. A component before '..' must exist as a directory.
		rawPath := filepath.Dir(name) + string(filepath.Separator) + links[name]
		if _, err := root.Lstat(rawPath); err != nil {
			return fmt.Errorf("checking target %q of symbolic link %q: %w", links[name], name, err)
		}
		err = fs.WalkDir(root.FS(), filepath.ToSlash(target), func(source string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			source = filepath.FromSlash(source)
			destination := name
			if source != target {
				entries++ // The top-level copy already counts as the archive's link entry.
				if entries > ExtractLimits.Entries {
					return fmt.Errorf("archive unpacks to more than %d entries", ExtractLimits.Entries)
				}
				destination = filepath.Join(name, strings.TrimPrefix(source, prefix))
			}
			if entry.IsDir() {
				return root.Mkdir(destination, 0o750)
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("target %q is neither a regular file nor a directory", source)
			}
			if info.Size() > ExtractLimits.PerFile || info.Size() > ExtractLimits.Total-extracted {
				return fmt.Errorf("copying %q would exceed the archive's unpacked size limit", source)
			}
			written, err := copyConfigurationFile(root, source, destination, info.Mode().Perm(), info.Size())
			extracted += written
			return err
		})
		if err != nil {
			return fmt.Errorf("copying target %q of symbolic link %q: %w", links[name], name, err)
		}
	}
	return nil
}

func copyConfigurationFile(root *os.Root, source, destination string, perm fs.FileMode, size int64) (int64, error) {
	in, err := root.Open(source)
	if err != nil {
		return 0, err
	}
	defer func() { _ = in.Close() }()
	out, err := root.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return 0, err
	}
	written, err := io.CopyN(out, in, size)
	return written, errors.Join(err, out.Close())
}
