// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
)

// toolchainImage is the file system of a toolchain image as far as the copy reads it.
func toolchainImage(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range map[string]string{
		"usr/local/bin/node":                            "the node binary",
		"usr/local/lib/node_modules/npm/bin/npm-cli.js": "npm",
		"usr/local/lib/node_modules/npm/bin/npx-cli.js": "npx",
		"usr/local/lib/node_modules/npm/lib/cli.js":     "cli",
		"usr/lib/libstdc++.so.6.0.34":                   "stdc++",
		"usr/lib/libgcc_s.so.1":                         "gcc_s",
		"usr/lib/aarch64-linux-gnu/libatomic.so.1":      "atomic",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("libstdc++.so.6.0.34", filepath.Join(root, "usr/lib/libstdc++.so.6")); err != nil {
		t.Fatal(err)
	}
	return root
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // a file of the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestCopyToolchain(t *testing.T) {
	root, dest := toolchainImage(t), t.TempDir()
	if err := executor.CopyToolchain(root, dest); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"libexec/node":                    "the node binary",
		"lib/native/libstdc++.so.6":       "stdc++",
		"lib/native/libgcc_s.so.1":        "gcc_s",
		"lib/native/libatomic.so.1":       "atomic",
		"lib/node_modules/npm/lib/cli.js": "cli",
		"bin/npm":                         "npm",
		"bin/npx":                         "npx",
	} {
		if got := read(t, filepath.Join(dest, name)); got != want {
			t.Errorf("%s holds %q, want %q", name, got, want)
		}
	}
	for _, name := range []string{"libexec/node", "bin/node", "bin/npm"} {
		info, err := os.Stat(filepath.Join(dest, name))
		if err != nil || info.Mode().Perm()&0o555 != 0o555 {
			t.Errorf("%s is not executable by the job's user: %v %v", name, info, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dest, executor.ToolchainMarker)); err != nil {
		t.Errorf("the copy is not marked complete: %v", err)
	}
}

func TestCopyToolchain_Interrupted(t *testing.T) {
	root, dest := toolchainImage(t), t.TempDir()
	library := filepath.Join(root, "usr/lib/libgcc_s.so.1")
	if err := os.Remove(library); err != nil {
		t.Fatal(err)
	}
	err := executor.CopyToolchain(root, dest)
	if err == nil || !strings.Contains(err.Error(), "libgcc_s.so.1") {
		t.Fatalf("a copy without a library ended with %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, executor.ToolchainMarker)); !os.IsNotExist(err) {
		t.Fatalf("an interrupted copy is marked complete: %v", err)
	}
	// Half a file and a later attempt: the copy replaces what it finds.
	if err := os.WriteFile(filepath.Join(dest, "libexec/node"), []byte("the no"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(library, []byte("gcc_s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := executor.CopyToolchain(root, dest); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(dest, "libexec/node")); got != "the node binary" {
		t.Errorf("the half file stayed: %q", got)
	}
	// A complete copy is left as it is, also when the image can no longer be read.
	if err := executor.CopyToolchain(t.TempDir(), dest); err != nil {
		t.Errorf("a complete copy was made again: %v", err)
	}
}

// Neither a shell that Node.js starts nor a child of Node.js sees the library setting of the
// wrapper as its own, and a child started as process.execPath goes through the wrapper.
func TestCopyToolchain_ChildProcesses(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node on this host")
	}
	dest := t.TempDir()
	if err := executor.CopyToolchain(toolchainImage(t), dest); err != nil {
		t.Fatal(err)
	}
	// The host's own Node.js stands in for the copied one, which needs no copied library.
	binary := filepath.Join(dest, "libexec/node")
	if err := os.Remove(binary); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(node, binary); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dest, "lib/native")); err != nil {
		t.Fatal(err)
	}
	script := `const cp = require('child_process')
const shell = () => cp.execSync('echo "${LD_LIBRARY_PATH-unset}"').toString().trim()
console.log(shell())
console.log(process.execPath)
console.log(cp.execFileSync(process.execPath, ['-e', 'console.log(process.env.LD_LIBRARY_PATH ?? "unset")']).toString().trim())`
	wrapper := filepath.Join(dest, "bin/node")
	for _, own := range []string{"", "/opt/of/the/image"} {
		cmd := exec.CommandContext(t.Context(), wrapper, "-e", script) //nolint:gosec // the wrapper the test made
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		want := "unset"
		if own != "" {
			cmd.Env, want = append(cmd.Env, "LD_LIBRARY_PATH="+own), own
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if got := strings.Fields(string(out)); len(got) != 3 || got[0] != want || got[1] != wrapper || got[2] != want {
			t.Errorf("with the image's setting %q the children saw %q", own, got)
		}
	}
}
