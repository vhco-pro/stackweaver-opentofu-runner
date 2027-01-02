// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/cli/folder"
)

// The CLI checks a folder against its own copy of these limits, because it links no executor
// code (#951).
func TestUploadLimitsAreTheExecutors(t *testing.T) {
	if folder.Limits.File != ExtractLimits.PerFile || folder.Limits.Total != ExtractLimits.Total || folder.Limits.Entries != ExtractLimits.Entries ||
		folder.Limits.Names != maxEntryNameBytes || folder.Limits.Links != MaxConfigurationLinkBytes {
		t.Errorf("the CLI's limits %+v are not the executor's %+v, %d, %d", folder.Limits, ExtractLimits, maxEntryNameBytes, MaxConfigurationLinkBytes)
	}
}

// What the CLI packs, the executor unpacks: files with their content and mode, empty
// directories, and links as the copies it makes of them (#951).
func TestExecutorUnpacksWhatTheCLIPacks(t *testing.T) {
	src := t.TempDir()
	for name, body := range map[string]string{
		"main.tf": "resource", "modules/net/main.tf": "net", "modules/net/files/a b.txt": "x",
		"ünï.tf": "u", ".terraform/modules/modules.json": "{}", ".env": "SECRET",
	} {
		p := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(src, "empty"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "run.sh"), []byte("#!"), 0o700); err != nil { //nolint:gosec // an executable file is the case
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"env/net": "../modules/net", "env/main.tf": filepath.Join(src, "main.tf"), ".terraform/modules/l": "/etc/passwd",
	} {
		p := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	f, err := folder.Open(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var archive bytes.Buffer
	if err := f.Pack(t.Context(), &archive); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if err := ExtractTarGz(&archive, dst); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	err = fs.WalkDir(os.DirFS(dst), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(filepath.Join(dst, name)) //nolint:gosec // this test's own directory
		got[name] = string(raw)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"main.tf": "resource", "modules/net/main.tf": "net", "modules/net/files/a b.txt": "x", "ünï.tf": "u",
		".terraform/modules/modules.json": "{}", "run.sh": "#!",
		"env/net/main.tf": "net", "env/net/files/a b.txt": "x", "env/main.tf": "resource",
	}
	for name, body := range want {
		if got[name] != body {
			t.Errorf("%s holds %q, want %q", name, got[name], body)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unpacked %v", got)
	}
	if info, err := os.Stat(filepath.Join(dst, "empty")); err != nil || !info.IsDir() {
		t.Errorf("the empty directory is missing: %v", err)
	}
	if info, err := os.Stat(filepath.Join(dst, "run.sh")); err != nil || info.Mode().Perm()&0o100 == 0 {
		t.Errorf("run.sh is not executable: %v", err)
	}
}
