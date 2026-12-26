// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"archive/tar"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/core/models"
)

// linkedLimits bound what the symbolic links of one repository add to its archive: links can repeat
// a directory, and repeat it again inside each copy. Variables so tests can shrink them.
var linkedLimits = struct {
	entries int   // files and directories, those left out of a linked directory included
	bytes   int64 // their content
}{
	entries: 50_000,
	bytes:   256 << 20,
}

// captureTree builds a gzipped tar of the whole repository in root, for an OpenTofu configuration or
// a registry module. Git's metadata is never in it, and neither is anything outside root.
//
// The archive holds what a symbolic link points at in place of the link, as plain files and
// directories. A run refuses a configuration file that is a link, and OpenTofu installs a module with
// go-getter, which writes a link as an empty file. A link that has nothing to copy is left out, and
// out names it: one that leads outside the repository, to nothing, or back to a directory it is in.
// So is a module's link to a file the registry does not publish, which would publish it under another
// name.
//
// A configuration over executor.ExtractLimits, which no run could unpack, is refused. captureTree also
// returns how many of the repository's archived files are Git LFS pointers.
func captureTree(ctx context.Context, root, kind string, out io.Writer) (archive []byte, pointers int, err error) {
	repo, err := os.OpenRoot(root)
	if err != nil {
		return nil, 0, fmt.Errorf("opening the repository: %w", err)
	}
	defer func() { _ = repo.Close() }()
	buf := boundedBuffer{limit: archiveLimits.repository}
	gz := gzip.NewWriter(&buf)
	t := tree{repo: newRepoPaths(repo), module: kind == models.WorkItemModuleTagSnapshot, tar: tar.NewWriter(gz), out: out}
	if err := t.addDir(ctx, ".", ".", nil, false); err != nil {
		return nil, 0, err
	}
	if err := errors.Join(t.tar.Close(), gz.Close()); err != nil {
		return nil, 0, fmt.Errorf("writing the archive: %w", err)
	}
	return buf.Bytes(), int(t.pointers), nil
}

// tree writes a repository's files and directories to an archive.
type tree struct {
	repo   *repoPaths
	module bool
	tar    *tar.Writer
	out    io.Writer

	pointers lfsPointers
	entries  int
	bytes    int64

	linkedEntries int
	linkedBytes   int64
}

// addDir archives what the directory at the real path real holds, under name. above are the real
// paths of the directories name is archived in, and linked is whether a link led here.
func (t *tree) addDir(ctx context.Context, real, name string, above []string, linked bool) error {
	children, err := t.repo.children(real)
	if err != nil {
		return fmt.Errorf("reading the repository: %w", err)
	}
	slices.SortFunc(children, func(a, b fs.DirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
	above = append(slices.Clone(above), real)
	for _, child := range children {
		if err := ctx.Err(); err != nil {
			return err
		}
		if linked {
			if err := t.countLinked(); err != nil {
				return err
			}
		}
		if isGitDir(child.Name()) {
			continue
		}
		childReal, childName, childLinked := path.Join(real, child.Name()), path.Join(name, child.Name()), linked
		if child.Type()&fs.ModeSymlink != 0 {
			target, ok := t.repo.follow(childReal)
			switch {
			case !ok:
				t.leaveOut(childName, "leads to nothing in the repository")
				continue
			case slices.Contains(above, target):
				t.leaveOut(childName, "leads back to a directory it is in")
				continue
			case t.module && t.unpublished(target):
				t.leaveOut(childName, "leads to a file the registry does not publish")
				continue
			}
			if !linked {
				if err := t.countLinked(); err != nil {
					return err
				}
			}
			childReal, childLinked = target, true
		}
		if err := t.add(ctx, childReal, childName, above, childLinked); err != nil {
			return err
		}
	}
	return nil
}

// add archives the file or directory at the real path real under name.
func (t *tree) add(ctx context.Context, real, name string, above []string, linked bool) error {
	info, err := t.repo.root.Lstat(filepath.FromSlash(real))
	if err != nil {
		return fmt.Errorf("reading the repository: %w", err)
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return nil
	}
	if linked && info.Mode().IsRegular() {
		if t.linkedBytes += info.Size(); t.linkedBytes > linkedLimits.bytes {
			return fmt.Errorf("the repository's symbolic links lead to more than %d bytes", linkedLimits.bytes)
		}
	}
	if !t.module {
		t.entries++
		if err := errors.Join(checkFile(name, info, &t.bytes), checkEntryCount(t.entries)); err != nil {
			return err
		}
	}
	if err := t.pointers.look(t.repo.root, real, info); err != nil {
		return fmt.Errorf("reading %s: %w", name, err)
	}
	if err := writeEntry(t.tar, t.repo.root, real, name, info); err != nil {
		return fmt.Errorf("writing %s to the archive: %w", name, err)
	}
	if info.IsDir() {
		return t.addDir(ctx, real, name, above, linked)
	}
	return nil
}

// countLinked counts one more entry that a link leads to.
func (t *tree) countLinked() error {
	if t.linkedEntries++; t.linkedEntries > linkedLimits.entries {
		return fmt.Errorf("the repository's symbolic links lead to more than %d files and directories", linkedLimits.entries)
	}
	return nil
}

func (t *tree) leaveOut(link, reason string) {
	_, _ = fmt.Fprintf(t.out, "Leaving out the symbolic link %q: it %s\n", link, reason)
}

// unpublished reports whether the registry leaves the file or directory at the real path real out of
// a module's archive (ModulePublisher.createTarball). It ignores case, because a disk that does finds
// the file under a spelling the registry would publish.
func (t *tree) unpublished(real string) bool {
	for part := range strings.SplitSeq(real, "/") {
		if strings.HasPrefix(part, ".") && part != "." {
			return true
		}
	}
	lower := strings.ToLower(real)
	if !strings.HasSuffix(lower, ".tfstate") && !strings.HasSuffix(lower, ".terraform.lock.hcl") {
		return false
	}
	info, err := t.repo.root.Lstat(filepath.FromSlash(real))
	return err != nil || !info.IsDir()
}
