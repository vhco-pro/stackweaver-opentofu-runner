// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// buildTarGz packs the given files, in order, into a gzip-compressed tarball.
func buildTarGz(t *testing.T, names []string, content func(name string) []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range names {
		data := content(name)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatalf("writing header for %s: %v", name, err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatalf("writing %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("closing tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("closing gzip: %v", err)
	}
	return buf.Bytes()
}

// withExtractLimits shrinks the extraction limits for one test.
func withExtractLimits(t *testing.T, perFile, total int64, entries int) {
	t.Helper()
	old := ExtractLimits
	ExtractLimits.PerFile, ExtractLimits.Total, ExtractLimits.Entries = perFile, total, entries
	t.Cleanup(func() { ExtractLimits = old })
}

func TestExtractTarGz_Limits(t *testing.T) {
	sized := func(n int) func(string) []byte {
		return func(string) []byte { return bytes.Repeat([]byte("x"), n) }
	}
	tests := []struct {
		name    string
		files   []string
		content func(string) []byte
		wantErr string // "" means the archive must extract
	}{
		{"everything within the limits", []string{"site.yml", "roles/web/tasks/main.yml"}, sized(100), ""},
		{"a file exactly at the per-file limit", []string{"site.yml"}, sized(1000), ""},
		// A file over the limit used to be cut off silently, and the truncated playbook ran.
		{"a file over the per-file limit", []string{"site.yml"}, sized(1001), "larger than the 1000 byte per-file limit"},
		{"files that together exceed the total limit", []string{"a.yml", "b.yml", "c.yml"}, sized(900), "more than the 2500 byte limit"},
		{"more entries than the entry limit", []string{"1", "2", "3", "4", "5", "6"}, sized(1), "more than 5 entries"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withExtractLimits(t, 1000, 2500, 5)
			target := t.TempDir()

			err := ExtractTarGz(bytes.NewReader(buildTarGz(t, tt.files, tt.content)), target)

			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ExtractTarGz() error = %v, want the archive extracted", err)
				}
				for _, name := range tt.files {
					info, statErr := os.Stat(filepath.Join(target, name))
					if statErr != nil || info.Size() != int64(len(tt.content(name))) {
						t.Errorf("%s: stat = %v, %v; want the whole file", name, info, statErr)
					}
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ExtractTarGz() error = %v, want one mentioning %q", err, tt.wantErr)
			}
		})
	}
}

// writeTarGz packs the given headers into a gzip-compressed tarball; a regular file holds its name.
func writeTarGz(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range headers {
		h.Mode = 0o644
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(h.Name))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(h.Name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A snapshot's links are restored only where they stay inside the job's directory, and no file is
// written through one, whatever the archive says.
func TestExtractPlaybookSnapshot_Links(t *testing.T) {
	file := func(name string) tar.Header { return tar.Header{Typeflag: tar.TypeReg, Name: name} }
	link := func(name, target string) tar.Header {
		return tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: target}
	}
	tests := []struct {
		name    string
		entries []tar.Header
		reads   map[string]string // path to the content read there
		absent  []string
		wantErr bool
	}{
		{
			"a file and a directory",
			[]tar.Header{link("p/vars", "../vars"), link("p/a.yml", "../vars/all.yml"), file("vars/all.yml")},
			map[string]string{"p/vars/all.yml": "vars/all.yml", "p/a.yml": "vars/all.yml"},
			nil, false,
		},
		{
			"links that leave",
			[]tar.Header{link("up", "../outside"), link("abs", "/etc"), link("via", "up/secret"), link("none", "missing"), file("a")},
			map[string]string{"a": "a"},
			[]string{"up", "abs", "via", "none"},
			false,
		},
		{"a target no system accepts", []tar.Header{link("long", strings.Repeat("a/", 2048)), file("a")}, nil, nil, true},
		{"a file under a link that leaves", []tar.Header{link("up", "../outside"), file("up/secret")}, nil, nil, true},
		{"a link under a link that leaves", []tar.Header{link("up", "../outside"), link("up/new", "secret"), file("a")}, nil, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parent := t.TempDir()
			outside, target := filepath.Join(parent, "outside"), filepath.Join(parent, "job")
			for _, dir := range []string{outside, target} {
				if err := os.Mkdir(dir, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("kept"), 0o600); err != nil {
				t.Fatal(err)
			}
			err := ExtractPlaybookSnapshot(bytes.NewReader(writeTarGz(t, tt.entries...)), target)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ExtractPlaybookSnapshot() error = %v, want an error: %v", err, tt.wantErr)
			}
			for name, want := range tt.reads {
				if got, err := os.ReadFile(filepath.Join(target, name)); err != nil || string(got) != want { //nolint:gosec // G304: inside the test's temp dir
					t.Errorf("%s = %q, %v; want %q", name, got, err, want)
				}
			}
			for _, name := range tt.absent {
				if _, err := os.Lstat(filepath.Join(target, name)); err == nil {
					t.Errorf("%s was restored", name)
				}
			}
			if entries, err := os.ReadDir(outside); err != nil || len(entries) != 1 {
				t.Errorf("the directory outside holds %v, %v; want it untouched", entries, err)
			}
			if got, err := os.ReadFile(filepath.Join(outside, "secret")); err != nil || string(got) != "kept" { //nolint:gosec // G304: inside the test's temp dir
				t.Errorf("the file outside holds %q, %v", got, err)
			}
		})
	}
}
