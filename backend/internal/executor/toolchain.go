// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// ToolchainMarker is the file that says a toolchain copy is complete. It is written last.
const ToolchainMarker = ".complete"

// toolchainLibraries are the libraries Node.js needs that a language's image may not have.
var toolchainLibraries = []string{"libstdc++.so.6", "libgcc_s.so.1", "libatomic.so.1"}

// libraryDirectories are where the official Alpine and Debian images keep them.
var libraryDirectories = []string{
	"usr/lib", "lib",
	"usr/lib/x86_64-linux-gnu", "lib/x86_64-linux-gnu",
	"usr/lib/aarch64-linux-gnu", "lib/aarch64-linux-gnu",
}

// nodeWrapper points Node.js at the copied libraries and keeps the image's own setting for
// nodeEnvironment to put back.
const nodeWrapper = `#!/bin/sh
here=$(CDPATH= cd -- "${0%/*}/.." && pwd) || exit 1
_SW_IMAGE_LD="${LD_LIBRARY_PATH-}"
LD_LIBRARY_PATH="$here/lib/native${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export _SW_IMAGE_LD LD_LIBRARY_PATH
exec "$here/libexec/node" --require "$here/lib/environment.cjs" "$@"
`

// nodeEnvironment runs before the program: what Node.js starts must not inherit the library setting,
// and what it starts as itself must go through the wrapper again.
const nodeEnvironment = `if (process.env._SW_IMAGE_LD) process.env.LD_LIBRARY_PATH = process.env._SW_IMAGE_LD
else delete process.env.LD_LIBRARY_PATH
delete process.env._SW_IMAGE_LD
process.execPath = require('path').join(__dirname, '..', 'bin', 'node')
`

// CopyToolchain copies Node.js, npm and the libraries Node.js needs from the file system at root
// into dest, where bin goes on the path of a job in another image. It runs no program of the image.
// Every file takes its name in one rename and the marker comes last, so two copies into one
// directory do not disturb each other and an interrupted copy is made again.
func CopyToolchain(root, dest string) error {
	marker := filepath.Join(dest, ToolchainMarker)
	if _, err := os.Stat(marker); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("looking for a complete copy: %w", err)
	}
	if err := copyFile(filepath.Join(root, "usr/local/bin/node"), filepath.Join(dest, "libexec/node"), 0o755); err != nil {
		return err
	}
	for _, name := range toolchainLibraries {
		source, err := findLibrary(root, name)
		if err != nil {
			return err
		}
		if err := copyFile(source, filepath.Join(dest, "lib/native", name), 0o755); err != nil {
			return err
		}
	}
	const npm = "lib/node_modules/npm"
	if err := copyTree(filepath.Join(root, "usr/local", npm), filepath.Join(dest, npm)); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dest, "lib/environment.cjs"), []byte(nodeEnvironment), 0o644); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dest, "bin/node"), []byte(nodeWrapper), 0o755); err != nil {
		return err
	}
	for name, script := range map[string]string{"npm": "npm-cli.js", "npx": "npx-cli.js"} {
		if err := os.Chmod(filepath.Join(dest, npm, "bin", script), 0o755); err != nil { //nolint:gosec // the job's user runs it
			return fmt.Errorf("making %s executable: %w", name, err)
		}
		if err := link("../"+npm+"/bin/"+script, filepath.Join(dest, "bin", name)); err != nil {
			return err
		}
	}
	return writeFile(marker, nil, 0o644)
}

// findLibrary is the library of that name under root. An absolute link is read under root too.
func findLibrary(root, name string) (string, error) {
	for _, dir := range libraryDirectories {
		path := filepath.Join(root, dir, name)
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("looking for %s: %w", name, err)
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			return path, nil
		}
		target, err := os.Readlink(path)
		if err != nil {
			return "", fmt.Errorf("reading the link %s: %w", name, err)
		}
		if filepath.IsAbs(target) {
			return filepath.Join(root, target), nil
		}
		return filepath.Join(filepath.Dir(path), target), nil
	}
	return "", fmt.Errorf("the toolchain image has no %s", name)
}

func copyTree(source, dest string) error {
	err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		to := filepath.Join(dest, relative)
		switch {
		case entry.IsDir():
			return os.MkdirAll(to, 0o755) //nolint:gosec // the job's user reads it
		case entry.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return link(target, to)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		return copyFile(path, to, 0o644|info.Mode().Perm()&0o111)
	})
	if err != nil {
		return fmt.Errorf("copying %s: %w", filepath.Base(source), err)
	}
	return nil
}

func copyFile(source, dest string, mode fs.FileMode) error {
	in, err := os.Open(source) //nolint:gosec // a file of the toolchain image
	if err != nil {
		return fmt.Errorf("opening %s: %w", source, err)
	}
	defer func() { _ = in.Close() }()
	return place(dest, mode, func(out io.Writer) error {
		_, err := io.Copy(out, in)
		return err
	})
}

func writeFile(dest string, data []byte, mode fs.FileMode) error {
	return place(dest, mode, func(out io.Writer) error {
		_, err := out.Write(data)
		return err
	})
}

// place writes a file beside dest and renames it to dest.
func place(dest string, mode fs.FileMode, write func(io.Writer) error) (err error) {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil { //nolint:gosec // the job's user reads it
		return fmt.Errorf("creating the directory of %s: %w", dest, err)
	}
	out, err := os.CreateTemp(filepath.Dir(dest), ".copy-*")
	if err != nil {
		return fmt.Errorf("creating %s: %w", dest, err)
	}
	defer func() {
		if err != nil {
			_ = out.Close()
			_ = os.Remove(out.Name())
		}
	}()
	if err := write(out); err != nil {
		return fmt.Errorf("writing %s: %w", dest, err)
	}
	if err := out.Chmod(mode); err != nil {
		return fmt.Errorf("setting the mode of %s: %w", dest, err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("closing %s: %w", dest, err)
	}
	if err := os.Rename(out.Name(), dest); err != nil {
		return fmt.Errorf("naming %s: %w", dest, err)
	}
	return nil
}

// link makes dest a link to target; one that another copy made is left.
func link(target, dest string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil { //nolint:gosec // the job's user reads it
		return fmt.Errorf("creating the directory of %s: %w", dest, err)
	}
	if err := os.Symlink(target, dest); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("linking %s: %w", dest, err)
	}
	return nil
}
