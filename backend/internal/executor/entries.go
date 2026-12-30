// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"archive/tar"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/michielvha/stackweaver/core/security/archive"
)

// An entry's name is bounded before anything walks its parents: in bytes as Linux bounds a path, in
// depth beyond any source tree, and all names together.
const (
	maxEntryName      = 4095
	maxEntryDepth     = 256
	maxEntryNameBytes = 64 << 20
)

// EntryRules is what an extraction refuses of an archive's entries, judged from their headers in
// their order. The extraction applies it, and so does whoever takes an archive it will extract.
type EntryRules struct {
	configuration bool
	links         map[string]string
	entries       int
	linkBytes     int
	nameBytes     int
}

// NewConfigurationEntryRules applies the rules of a configuration.
func NewConfigurationEntryRules() *EntryRules {
	return &EntryRules{configuration: true, links: map[string]string{}}
}

// Check returns the entry's clean native path, or why the archive is refused. It records symbolic
// links, so that later entries are judged against them.
func (r *EntryRules) Check(header *tar.Header) (string, error) {
	r.entries++
	if r.entries > ExtractLimits.Entries {
		return "", fmt.Errorf("archive has more than %d entries", ExtractLimits.Entries)
	}
	if len(header.Name) > maxEntryName || strings.Count(header.Name, "/") > maxEntryDepth {
		return "", fmt.Errorf("an entry name of the archive is longer than %d bytes or deeper than %d directories", maxEntryName, maxEntryDepth)
	}
	if r.configuration {
		if r.nameBytes += len(header.Name); r.nameBytes > maxEntryNameBytes {
			return "", fmt.Errorf("the archive's entry names take more than %d bytes", maxEntryNameBytes)
		}
	}
	safeName, err := archive.SafeEntryName(header.Name)
	if err != nil {
		return "", fmt.Errorf("invalid file path in archive: %w", err)
	}
	name := filepath.Clean(safeName)
	if r.configuration {
		for part := range strings.SplitSeq(safeName, string(filepath.Separator)) {
			if part == ".." {
				return "", fmt.Errorf("archive entry %q contains a parent path component", header.Name)
			}
		}
		if link := ConfigurationLinkOnPath(r.links, name); link != "" {
			if link == name {
				return "", fmt.Errorf("archive entry %q conflicts with symbolic link %q", header.Name, link)
			}
			return "", fmt.Errorf("archive entry %q is under symbolic link %q", header.Name, link)
		}
	}
	switch header.Typeflag {
	case tar.TypeLink:
		if r.configuration {
			return "", fmt.Errorf("archive entry %q is a hard link", header.Name)
		}
	case tar.TypeSymlink:
		if len(header.Linkname) > maxLinkTarget {
			return "", fmt.Errorf("the target of symbolic link %q is longer than %d bytes", header.Name, maxLinkTarget)
		}
		if r.configuration {
			r.linkBytes += len(header.Name) + len(header.Linkname)
			if r.linkBytes > MaxConfigurationLinkBytes {
				return "", fmt.Errorf("the archive's symbolic links take more than %d bytes", MaxConfigurationLinkBytes)
			}
		}
		r.links[name] = filepath.FromSlash(header.Linkname)
	case tar.TypeReg:
		if header.Size > ExtractLimits.PerFile {
			return "", fmt.Errorf("archive entry %s is larger than the %d byte per-file limit", header.Name, ExtractLimits.PerFile)
		}
	}
	return name, nil
}
