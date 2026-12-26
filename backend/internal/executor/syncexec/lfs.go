// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// maxLFSPointer is the size below which Git LFS looks for a pointer, too.
const maxLFSPointer = 1 << 10

// lfsPointerRe matches a whole Git LFS pointer file: the version, extensions if any, the object and its
// size.
var lfsPointerRe = regexp.MustCompile(`^version https://git-lfs\.github\.com/spec/v1\n(?:ext-[0-9]-[^\n]+\n)*oid sha256:[0-9a-f]{64}\nsize [0-9]+\n?$`)

// lfsPointers counts the Git LFS pointers among the files that a capture holds or parses (#1628, D6).
type lfsPointers int

// look counts the file at the real path name when it is a pointer.
func (l *lfsPointers) look(repo *os.Root, name string, info fs.FileInfo) error {
	if !info.Mode().IsRegular() || info.Size() > maxLFSPointer {
		return nil
	}
	f, err := repo.Open(filepath.FromSlash(name))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	content, err := io.ReadAll(io.LimitReader(f, maxLFSPointer))
	if err != nil {
		return err
	}
	if lfsPointerRe.Match(content) {
		*l++
	}
	return nil
}

// reportLFSPointers tells of count pointers among the captured files, if there are any.
func reportLFSPointers(out io.Writer, count int) {
	switch count {
	case 0:
	case 1:
		_, _ = fmt.Fprintln(out, "1 file is a Git LFS pointer. LFS content is not fetched: jobs and runs see the pointer file.")
	default:
		_, _ = fmt.Fprintf(out, "%d files are Git LFS pointers. LFS content is not fetched: jobs and runs see the pointer files.\n", count)
	}
}

// varsExtensions are those of the variable files Ansible reads, in the order it looks for them.
var varsExtensions = []string{"", ".yml", ".yaml", ".json"}

// inventoryPointers counts the Git LFS pointers among the variable files that ansible-inventory reads
// beside the inventory file rel of the clone at dir. It fails when that file is a pointer itself. It
// runs before the inventory is parsed, so a file for a group or host that the inventory turns out not to
// have counts too. A file counts once, however many links lead to it.
func inventoryPointers(ctx context.Context, dir, rel string) (int, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, fmt.Errorf("opening the repository: %w", err)
	}
	defer func() { _ = root.Close() }()
	v := varsFiles{paths: newRepoPaths(root), seen: map[string]bool{}}
	rel = path.Clean(filepath.ToSlash(rel))
	if err := v.visit(ctx, rel); err != nil {
		return 0, fmt.Errorf("reading the inventory file: %w", err)
	}
	if v.pointers > 0 {
		return 0, errors.New("The inventory file is a Git LFS pointer; LFS content is not fetched.") //nolint:staticcheck,revive // the sentence a person reads
	}
	for _, vars := range []string{"group_vars", "host_vars"} {
		if err := v.top(ctx, path.Join(path.Dir(rel), vars), vars == "host_vars"); err != nil {
			return 0, fmt.Errorf("reading the inventory's variables: %w", err)
		}
	}
	return int(v.pointers), nil
}

// varsFiles looks at the files that Ansible's host_group_vars plugin loads.
type varsFiles struct {
	paths    *repoPaths
	pointers lfsPointers
	// seen are the real paths already visited. Links can lead to one directory in more ways than there
	// are files, so each is read once, which bounds the scan by the entries of the checkout.
	seen map[string]bool
}

// top visits a group_vars or host_vars directory. A group or host takes the first of its name with one of
// varsExtensions. The name of a host may hold dots.
func (v *varsFiles) top(ctx context.Context, dir string, hosts bool) error {
	real, _, ok := v.paths.resolve(dir)
	if !ok {
		return nil
	}
	if info, err := v.paths.root.Lstat(filepath.FromSlash(real)); err != nil || !info.IsDir() {
		return err
	}
	children, err := v.paths.children(real)
	if err != nil {
		return err
	}
	names := map[string]bool{}
	for _, child := range children {
		names[child.Name()] = true
	}
	for name := range names {
		rank := slices.Index(varsExtensions, path.Ext(name))
		switch {
		case strings.HasPrefix(name, "."), strings.HasSuffix(name, "~"), rank < 0 && !hosts:
			continue
		case rank > 0 && slices.ContainsFunc(varsExtensions[:rank], func(earlier string) bool {
			return names[strings.TrimSuffix(name, varsExtensions[rank])+earlier]
		}):
			continue
		}
		if err := v.visit(ctx, path.Join(real, name)); err != nil {
			return err
		}
	}
	return nil
}

// visit looks at the file at name, or at those that Ansible loads of the directory there, unless it was
// visited before.
func (v *varsFiles) visit(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	real, _, ok := v.paths.resolve(name)
	if !ok || v.seen[real] {
		return nil
	}
	v.seen[real] = true
	info, err := v.paths.root.Lstat(filepath.FromSlash(real))
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return v.pointers.look(v.paths.root, real, info)
	}
	children, err := v.paths.children(real)
	if err != nil {
		return err
	}
	for _, child := range children {
		// Ansible skips hidden files, backups and other extensions, and directories with any extension.
		if strings.HasPrefix(child.Name(), ".") || strings.HasSuffix(child.Name(), "~") || !slices.Contains(varsExtensions, path.Ext(child.Name())) {
			continue
		}
		if path.Ext(child.Name()) != "" && v.isDir(path.Join(real, child.Name())) {
			continue
		}
		if err := v.visit(ctx, path.Join(real, child.Name())); err != nil {
			return err
		}
	}
	return nil
}

func (v *varsFiles) isDir(name string) bool {
	real, _, ok := v.paths.resolve(name)
	if !ok {
		return false
	}
	info, err := v.paths.root.Lstat(filepath.FromSlash(real))
	return err == nil && info.IsDir()
}
