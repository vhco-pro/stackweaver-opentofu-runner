// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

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
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor"
)

// capturePaths builds a gzipped tar of the repository in root: the listed paths, files or whole
// directories, where "." is the whole repository. Git's metadata is never in it, and neither is
// anything outside root, also when a path reaches either through a symbolic link.
//
// The archive also holds the symbolic links that stay inside the repository, before its files, and
// what they lead to. A tree over executor.ExtractLimits, which no job could unpack, is refused before
// anything is archived. Each link leads straight to its final target, so the archive needs no other link
// to follow it.
//
// It also returns how many of the archive's files are Git LFS pointers.
func capturePaths(ctx context.Context, root string, paths []string) (archive []byte, pointers int, err error) {
	repo, err := os.OpenRoot(root)
	if err != nil {
		return nil, 0, fmt.Errorf("opening the repository: %w", err)
	}
	defer func() { _ = repo.Close() }()
	c := capture{repo: newRepoPaths(repo), entries: map[string]fs.FileInfo{}, links: map[string]string{}}
	if err := c.add(ctx, paths); err != nil {
		return nil, 0, fmt.Errorf("reading the repository: %w", err)
	}
	buf := boundedBuffer{limit: archiveLimits.playbook}
	if err := c.write(ctx, &buf); err != nil {
		if tooLarge, ok := errors.AsType[archiveTooLargeError](err); ok {
			return nil, 0, fmt.Errorf("%s; its largest files are: %s", tooLarge.size(), c.largestFiles(5))
		}
		return nil, 0, fmt.Errorf("writing the archive: %w", err)
	}
	return buf.Bytes(), int(c.pointers), nil
}

// capture is what an archive of a repository will hold.
type capture struct {
	repo     *repoPaths
	entries  map[string]fs.FileInfo // files and directories by their real path
	links    map[string]string      // symbolic links by their real path, to their target's
	bytes    int64                  // what the files take
	pointers lfsPointers
}

// add takes the files and directories at names, whole, and the links that lead to them. One that does
// not exist in the repository is left out.
func (c *capture) add(ctx context.Context, names []string) error {
	pending := slices.Clone(names)
	for len(pending) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		real, through, ok := c.repo.resolve(name)
		if !ok {
			continue
		}
		for _, link := range through {
			c.links[link], _ = c.repo.follow(link)
		}
		if err := c.checkEntries(); err != nil {
			return err
		}
		if _, seen := c.entries[real]; seen {
			continue
		}
		info, err := c.repo.root.Lstat(filepath.FromSlash(real))
		if err != nil {
			return err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			continue
		}
		c.entries[real] = info
		if err := c.checkLimits(real, info); err != nil {
			return err
		}
		if !info.IsDir() {
			continue
		}
		children, err := c.repo.children(real)
		if err != nil {
			return err
		}
		for _, child := range children {
			pending = append(pending, path.Join(real, child.Name()))
		}
	}
	return nil
}

// checkLimits counts the entry just taken, and fails when a job could not unpack what the capture
// holds now.
func (c *capture) checkLimits(name string, info fs.FileInfo) error {
	if err := checkFile(name, info, &c.bytes); err != nil {
		return err
	}
	return c.checkEntries()
}

// checkEntries fails when the archive would hold more entries than a job can unpack.
func (c *capture) checkEntries() error {
	entries := len(c.entries) + len(c.links)
	if _, ok := c.entries["."]; ok {
		entries-- // the root itself is not in the archive
	}
	return checkEntryCount(entries)
}

// checkFile adds a file, or a directory, which takes nothing, to total, and fails when a job could not
// unpack it or all of them.
func checkFile(name string, info fs.FileInfo, total *int64) error {
	limits := executor.ExtractLimits
	if !info.Mode().IsRegular() {
		return nil
	}
	if info.Size() > limits.PerFile {
		return fmt.Errorf("%s is %s, and the largest file a job can unpack is %s", name, formatSize(info.Size()), formatSize(limits.PerFile))
	}
	if *total += info.Size(); *total > limits.Total {
		return fmt.Errorf("the repository's files are larger than %s in total, which is the most a job can unpack", formatSize(limits.Total))
	}
	return nil
}

// checkEntryCount fails when a job could not unpack an archive of that many entries.
func checkEntryCount(entries int) error {
	if limit := executor.ExtractLimits.Entries; entries > limit {
		return fmt.Errorf("the repository holds more than %d files, directories and links, which is the most a job can unpack", limit)
	}
	return nil
}

// largestFiles lists the n largest files of the capture with their sizes, largest first.
func (c *capture) largestFiles(n int) string {
	var files []string
	for name, info := range c.entries {
		if info.Mode().IsRegular() {
			files = append(files, name)
		}
	}
	slices.SortFunc(files, func(a, b string) int {
		return cmp.Or(cmp.Compare(c.entries[b].Size(), c.entries[a].Size()), strings.Compare(a, b))
	})
	files = files[:min(n, len(files))]
	for i, name := range files {
		files[i] = fmt.Sprintf("%s (%s)", name, formatSize(c.entries[name].Size()))
	}
	return strings.Join(files, ", ")
}

// write writes the archive: the links, then the files and directories.
func (c *capture) write(ctx context.Context, w io.Writer) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, name := range slices.Sorted(maps.Keys(c.links)) {
		target, err := filepath.Rel(filepath.FromSlash(path.Dir(name)), filepath.FromSlash(c.links[name]))
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: filepath.ToSlash(target), Mode: 0o777}); err != nil {
			return err
		}
	}
	// The order of a walk: a directory, then all it holds, then what follows it.
	order := slices.SortedFunc(maps.Keys(c.entries), func(a, b string) int {
		return strings.Compare(strings.ReplaceAll(a, "/", "\x00"), strings.ReplaceAll(b, "/", "\x00"))
	})
	for _, name := range order {
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == "." {
			continue
		}
		if err := c.pointers.look(c.repo.root, name, c.entries[name]); err != nil {
			return err
		}
		if err := writeEntry(tw, c.repo.root, name, name, c.entries[name]); err != nil {
			return err
		}
	}
	return errors.Join(tw.Close(), gz.Close())
}

// writeEntry writes the file or directory at the real path real to an archive, under name.
func writeEntry(tw *tar.Writer, repo *os.Root, real, name string, info fs.FileInfo) error {
	hdr, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	hdr.Name = name
	if info.IsDir() {
		hdr.Name += "/"
		return tw.WriteHeader(hdr)
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	f, err := repo.Open(filepath.FromSlash(real))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = io.Copy(tw, f)
	return err
}

// isGitDir reports whether name is that of Git's metadata, in any spelling a disk that ignores case
// finds it under.
func isGitDir(name string) bool { return strings.EqualFold(name, ".git") }

// repoPaths looks up paths of a cloned repository, whose author controls its symbolic links. It
// remembers what it found, so following many links that lead through each other stays cheap.
type repoPaths struct {
	root *os.Root
	// linked is whether a path that exists is a symbolic link.
	linked map[string]bool
	// targets are the real paths that links lead to, "" for one that leads to nothing usable or is
	// being followed.
	targets map[string]string
	depth   int // how many links are being followed, each through the one before
}

// maxLinkDepth bounds how many links lead through each other. Linux gives up after 40.
const maxLinkDepth = 1000

func newRepoPaths(root *os.Root) *repoPaths {
	return &repoPaths{root: root, linked: map[string]bool{}, targets: map[string]string{}}
}

// resolve follows name to what it leads to: the real path, and the real paths of the symbolic links
// on the way. It is false when that does not exist, is outside the repository at any step, or is
// Git's metadata.
func (r *repoPaths) resolve(name string) (real string, links []string, ok bool) {
	return r.walk(".", name)
}

// walk is resolve for a path relative to the directory at.
func (r *repoPaths) walk(at, name string) (real string, links []string, ok bool) {
	real = at
	for part := range strings.SplitSeq(name, "/") {
		if isGitDir(part) {
			return "", nil, false
		}
		switch part {
		case "", ".":
			continue
		case "..":
			if real == "." {
				return "", nil, false
			}
			real = path.Dir(real)
			continue
		}
		next := path.Join(real, part)
		linked, known := r.linked[next]
		if !known {
			info, err := r.root.Lstat(filepath.FromSlash(next))
			if err != nil {
				return "", nil, false
			}
			linked = info.Mode()&os.ModeSymlink != 0
			r.linked[next] = linked
		}
		if !linked {
			real = next
			continue
		}
		links = append(links, next)
		if real, ok = r.follow(next); !ok {
			return "", nil, false
		}
	}
	return real, links, true
}

// follow returns the real path that the link at the real path name leads to.
func (r *repoPaths) follow(name string) (string, bool) {
	if target, known := r.targets[name]; known {
		return target, target != ""
	}
	r.targets[name] = "" // a link that leads back here does not end
	if r.depth == maxLinkDepth {
		return "", false
	}
	r.depth++
	defer func() { r.depth-- }()
	target, err := r.root.Readlink(filepath.FromSlash(name))
	if err != nil || path.IsAbs(target) {
		return "", false
	}
	real, _, ok := r.walk(path.Dir(name), target)
	if ok {
		r.targets[name] = real
	}
	return real, ok
}

// children lists the directory at the real path dir.
func (r *repoPaths) children(dir string) ([]fs.DirEntry, error) {
	f, err := r.root.Open(filepath.FromSlash(dir))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return f.ReadDir(-1)
}
