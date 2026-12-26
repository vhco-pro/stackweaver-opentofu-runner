// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package cachedesc

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"strconv"
	"strings"
	"testing"
)

// linkArchive packs links, in order as name and target, before one file.
func linkArchive(t *testing.T, file string, links ...[2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, l := range links {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: l[0], Linkname: l[1]}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: file, Mode: 0o644, Size: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// An OpenTofu configuration is extracted without its links, so a file behind one does not exist for
// the run and is not read here.
func TestReadFromTarGz_DoesNotFollowLinks(t *testing.T) {
	data := linkArchive(t, "shared/lock", [2]string{LockFileName, "shared/lock"})
	files, err := ReadFromTarGz(bytes.NewReader(data), []string{LockFileName}, 10)
	if err != nil || len(files) != 0 {
		t.Errorf("ReadFromTarGz() = %v, %v; want nothing", files, err)
	}
	files, err = ReadSnapshotFiles(bytes.NewReader(data), []string{LockFileName}, 10)
	if err != nil || string(files[LockFileName]) != "x" {
		t.Errorf("ReadSnapshotFiles() = %v, %v; want the linked file", files, err)
	}
}

// The API reads archives that customers' repositories shape, so what their links can cost is bounded.
func TestReadSnapshotFiles_LinksAreBounded(t *testing.T) {
	long := strings.Repeat("a/", 100_000) + "x"
	many := make([][2]string, 0, 200_000)
	for i := range cap(many) {
		many = append(many, [2]string{"links/" + strconv.Itoa(i), "../somewhere/else/entirely"})
	}
	chain := make([][2]string, 0, 1000)
	for i := range cap(chain) {
		chain = append(chain, [2]string{"c" + strconv.Itoa(i), strings.Repeat("d/../", 500) + "c" + strconv.Itoa(i+1)})
	}
	for _, tt := range []struct {
		name  string
		links [][2]string
		read  string
		fails bool
	}{
		{"a long target", [][2]string{{"site.yml", long}}, "site.yml", false},
		{"long targets", [][2]string{{"a", long}, {"b", long}, {"c", long}, {"d", long}, {"e", long}, {"f", long}, {"g", long}, {"h", long}, {"i", long}, {"j", long}, {"k", long}, {"l", long}, {"m", long}, {"n", long}, {"o", long}, {"p", long}, {"q", long}, {"r", long}, {"s", long}, {"t", long}, {"u", long}, {"v", long}}, "a", true},
		{"many links", many, "links/1", true},
		{"a long chain", chain, "c0", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := linkArchive(t, "file", tt.links...)
			// The work is counted in allocations, which a busy host does not change: those of
			// following the links, on top of those of reading the archive without following any.
			unread := testing.AllocsPerRun(1, func() { _, _ = ReadSnapshotFiles(bytes.NewReader(data), nil, 10) })
			var files map[string][]byte
			var err error
			read := testing.AllocsPerRun(1, func() {
				files, err = ReadSnapshotFiles(bytes.NewReader(data), []string{tt.read}, 10)
			})
			if (err != nil) != tt.fails || len(files) != 0 {
				t.Errorf("ReadSnapshotFiles() = %v, %v; want nothing, and an error: %v", files, err, tt.fails)
			}
			if followed := read - unread; followed > 2*maxPathSegments {
				t.Errorf("following the links allocated %.0f times, want at most twice for each of %d segments", followed, maxPathSegments)
			}
		})
	}
}

// A cache descriptor reads a snapshot's requirements files up to a bound on what the archive unpacks
// to, not on its compressed size.
func TestReadSnapshotFiles_StopsAtTheUnpackedLimit(t *testing.T) {
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "data", Mode: 0o644, Size: MaxSnapshotBytes}); err != nil {
		t.Fatal(err)
	}
	zeros := make([]byte, 1<<20)
	for range MaxSnapshotBytes / len(zeros) {
		if _, err := tw.Write(zeros); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSnapshotFiles(bytes.NewReader(buf.Bytes()), []string{"requirements.yml"}, 10); !errors.Is(err, ErrSnapshotTooLarge) {
		t.Errorf("a %d byte archive that unpacks to more than %d bytes: %v, want ErrSnapshotTooLarge", buf.Len(), MaxSnapshotBytes, err)
	}
}
