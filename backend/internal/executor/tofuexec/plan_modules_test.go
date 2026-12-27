// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// AC-11: the plan phase's modules round-trip through the archive, byte for byte, deterministically.
func TestModulesArchiveRoundTrip(t *testing.T) {
	data := t.TempDir()
	writeTree(t, filepath.Join(data, "modules"), map[string]string{
		"modules.json":    `{"Modules":[{"Key":"m","Source":"git::https://git.example.com/acme/m.git","Dir":".terraform/modules/m"}]}`,
		"m/main.tf":       `output "v" { value = 1 }`,
		"m/nested/var.tf": `variable "x" {}`,
	})
	first, err := archiveModules(data, nil)
	if err != nil || first == nil {
		t.Fatalf("archive = %v, %v", first, err)
	}
	second, _ := archiveModules(data, nil)
	if !bytes.Equal(first, second) {
		t.Fatal("archiving the same modules twice gave different bytes")
	}
	dest := t.TempDir()
	if err := extractModules(bytes.NewReader(first), dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "modules", "m", "nested", "var.tf")) //nolint:gosec // G304: the test's own temporary directory
	if err != nil || string(got) != `variable "x" {}` {
		t.Fatalf("restored file = %q, %v", got, err)
	}
	if none, err := archiveModules(t.TempDir(), nil); err != nil || none != nil {
		t.Fatalf("a configuration without modules archived %d bytes, %v", len(none), err)
	}
}

func tarOf(t *testing.T, entries ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := range entries {
		h := entries[i]
		body := []byte(nil)
		if h.Typeflag == tar.TypeReg {
			body = make([]byte, h.Size)
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if len(body) > 0 {
			if _, err := tw.Write(body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// AC-11: an archive that would escape the directory, link, create a device or exceed the bounds
// is refused before anything is written outside the modules directory.
func TestExtractModulesRefusesUnsafeArchives(t *testing.T) {
	savedBytes, savedEntries := maxModulesUnpackedBytes, maxModulesEntries
	maxModulesUnpackedBytes, maxModulesEntries = 64, 10
	t.Cleanup(func() { maxModulesUnpackedBytes, maxModulesEntries = savedBytes, savedEntries })
	cases := map[string][]byte{
		"absolute path":  tarOf(t, tar.Header{Name: "/etc/passwd", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644}),
		"dot-dot path":   tarOf(t, tar.Header{Name: "modules/../../x", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644}),
		"outside root":   tarOf(t, tar.Header{Name: "other/x", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644}),
		"symlink":        tarOf(t, tar.Header{Name: "modules/l", Typeflag: tar.TypeSymlink, Linkname: "/etc"}),
		"hard link":      tarOf(t, tar.Header{Name: "modules/h", Typeflag: tar.TypeLink, Linkname: "modules/x"}),
		"device":         tarOf(t, tar.Header{Name: "modules/d", Typeflag: tar.TypeChar}),
		"too large file": tarOf(t, tar.Header{Name: "modules/big", Typeflag: tar.TypeReg, Size: maxModulesUnpackedBytes + 1, Mode: 0o644}),
	}
	for name, archive := range cases {
		t.Run(name, func(t *testing.T) {
			dest := t.TempDir()
			if err := extractModules(bytes.NewReader(archive), dest); err == nil {
				t.Fatal("an unsafe archive was extracted")
			}
		})
	}
	many := make([]tar.Header, 0, maxModulesEntries+1)
	for i := 0; i <= maxModulesEntries; i++ {
		many = append(many, tar.Header{Name: "modules/d" + hex.EncodeToString([]byte{byte(i)}), Typeflag: tar.TypeDir, Mode: 0o755})
	}
	if err := extractModules(bytes.NewReader(tarOf(t, many...)), t.TempDir()); err == nil {
		t.Fatal("an archive with too many entries was extracted")
	}

	t.Run("pre-existing symlink escape", func(t *testing.T) {
		outside := t.TempDir()
		dest := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dest, "modules"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dest, "modules", "escape")); err != nil {
			t.Fatal(err)
		}
		archive := tarOf(t, tar.Header{Name: "modules/escape/pwn.tf", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644})
		if err := extractModules(bytes.NewReader(archive), dest); err == nil {
			t.Fatal("extractModules wrote through a pre-existing symlink outside dataDir")
		}
		if _, err := os.Stat(filepath.Join(outside, "pwn.tf")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected file created outside dataDir: err=%v", err)
		}
	})
}

type fakeFetch struct {
	archive []byte
	calls   int
}

func (f *fakeFetch) fetch(_ context.Context, ref runnercontract.BlobRef, validator, destination string, maxBytes int64) error {
	f.calls++
	if maxBytes != maxPlanModulesBytes || validator != "\""+ref.SHA256+"\"" {
		return errors.New("unexpected fetch bounds or validator")
	}
	sum := sha256.Sum256(f.archive)
	if hex.EncodeToString(sum[:]) != ref.SHA256 || int64(len(f.archive)) != ref.SizeBytes {
		return errors.New("digest mismatch")
	}
	return os.WriteFile(destination, f.archive, 0o600)
}

// AC-11: guarded preparation restores exactly the bound archive, and a missing or altered one fails
// before init without any fetch of module sources.
func TestRestorePlanModules(t *testing.T) {
	data := t.TempDir()
	writeTree(t, filepath.Join(data, "modules"), map[string]string{"modules.json": "{}", "m/main.tf": "x"})
	archive, err := archiveModules(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(archive)
	ref := &runnercontract.BlobRef{Path: "/api/v2/runner/jobs/run-x/plan-modules", SizeBytes: int64(len(archive)), SHA256: hex.EncodeToString(sum[:])}

	f := &fakeFetch{archive: archive}
	dest := t.TempDir()
	if err := restorePlanModules(context.Background(), f.fetch, ref, t.TempDir(), dest); err != nil || f.calls != 1 {
		t.Fatalf("restore = %v (%d fetches)", err, f.calls)
	}
	if _, err := os.Stat(filepath.Join(dest, "modules", "m", "main.tf")); err != nil {
		t.Fatal("the module was not restored")
	}
	if err := restorePlanModules(context.Background(), f.fetch, nil, t.TempDir(), t.TempDir()); err != nil {
		t.Fatalf("a plan without modules: %v", err)
	}
	altered := append(bytes.Clone(archive[:len(archive)-1]), archive[len(archive)-1]^0xff)
	if err := restorePlanModules(context.Background(), (&fakeFetch{archive: altered}).fetch, ref, t.TempDir(), t.TempDir()); err == nil {
		t.Fatal("an altered archive was restored")
	}
	wrongSize := *ref
	wrongSize.SizeBytes++
	if err := restorePlanModules(context.Background(), (&fakeFetch{archive: archive}).fetch, &wrongSize, t.TempDir(), t.TempDir()); err == nil {
		t.Fatal("an archive of the wrong size was restored")
	}
	if err := restorePlanModules(context.Background(), nil, ref, t.TempDir(), t.TempDir()); err == nil {
		t.Fatal("restore without a fetch succeeded")
	}
}
