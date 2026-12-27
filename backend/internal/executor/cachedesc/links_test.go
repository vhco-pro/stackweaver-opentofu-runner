// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package cachedesc

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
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

func TestReadFromTarGz_ReadsLinkedProviderLock(t *testing.T) {
	data := linkArchive(t, "shared/lock", [2]string{LockFileName, "shared/lock"})
	files, err := ReadFromTarGz(bytes.NewReader(data), []string{LockFileName}, 10)
	if err != nil || string(files[LockFileName]) != "x" {
		t.Errorf("ReadFromTarGz() = %v, %v; want the linked lock file", files, err)
	}
	files, err = ReadSnapshotFiles(bytes.NewReader(data), []string{LockFileName}, 10)
	if err != nil || string(files[LockFileName]) != "x" {
		t.Errorf("ReadSnapshotFiles() = %v, %v; want the linked file", files, err)
	}
	data = linkArchive(t, "shared/"+LockFileName, [2]string{"prod", "shared"})
	name := "prod/" + LockFileName
	files, err = ReadFromTarGz(bytes.NewReader(data), []string{name}, 10)
	if err != nil || string(files[name]) != "x" {
		t.Errorf("ReadFromTarGz() = %v, %v; want the lock file under a linked directory", files, err)
	}
}

func TestReadFromTarGz_SkipsLinksInTerraformDataDirectory(t *testing.T) {
	name := ".terraform/modules/x/" + LockFileName
	data := linkArchive(t, LockFileName, [2]string{name, "../../../" + LockFileName})
	files, err := ReadFromTarGz(bytes.NewReader(data), []string{name, LockFileName}, 10)
	if _, ok := files[name]; err != nil || ok || string(files[LockFileName]) != "x" {
		t.Errorf("ReadFromTarGz() = %v, %v, want only the regular lock file", files, err)
	}
}

func TestReadFromTarGz_ReadsLockFromLinkedDirectoryWithCachedLinks(t *testing.T) {
	name := "prod/" + LockFileName
	data := linkArchive(t, "shared/"+LockFileName,
		[2]string{"prod", "shared"},
		[2]string{"shared/.terraform/modules/x/parent", ".."},
	)
	files, err := ReadFromTarGz(bytes.NewReader(data), []string{name}, 10)
	if err != nil || string(files[name]) != "x" {
		t.Errorf("ReadFromTarGz() = %v, %v; want the lock file under the linked directory", files, err)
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

// largeArchive packs a first file of one byte, one that unpacks to MaxSnapshotBytes and a last file.
func largeArchive(t *testing.T, first, last string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(gz)
	write := func(name string, size int64) {
		t.Helper()
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: size}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.CopyN(tw, zeros{}, size); err != nil {
			t.Fatal(err)
		}
	}
	write(first, 1)
	write("data", MaxSnapshotBytes)
	write(last, 1)
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// A cache descriptor reads an archive up to a bound on what it unpacks to, not on its compressed size.
func TestReadFiles_StopAtTheUnpackedLimit(t *testing.T) {
	data := largeArchive(t, "first", "last")
	for name, read := range map[string]func(io.ReadSeeker, []string, int64) (map[string][]byte, error){
		"a snapshot": func(r io.ReadSeeker, names []string, maxBytes int64) (map[string][]byte, error) {
			return ReadSnapshotFiles(r, names, maxBytes)
		},
		"a configuration": ReadFromTarGz,
	} {
		if _, err := read(bytes.NewReader(data), []string{"last", "none"}, 10); !errors.Is(err, ErrSnapshotTooLarge) {
			t.Errorf("%s of %d bytes that unpacks to more than %d: %v, want ErrSnapshotTooLarge", name, len(data), MaxSnapshotBytes, err)
		}
	}
}

// A snapshot holds each path once, so what it holds behind its named files counts against no bound.
func TestReadSnapshotFiles_StopAtTheLastNamedFile(t *testing.T) {
	data := largeArchive(t, "first", "last")
	files, err := ReadSnapshotFiles(bytes.NewReader(data), []string{"first"}, 10)
	if err != nil || len(files["first"]) != 1 {
		t.Errorf("ReadSnapshotFiles() = %v, %v; want the file", files, err)
	}
	if _, err := ReadFromTarGz(bytes.NewReader(data), []string{"first"}, 10); !errors.Is(err, ErrSnapshotTooLarge) {
		t.Errorf("ReadFromTarGz() = %v, want ErrSnapshotTooLarge: a later entry may replace the file", err)
	}
}

// An uploaded configuration may hold a path more than once. The last entry counts, as it does for the run
// that extracts the archive, also when an earlier one is too large to read.
func TestReadFromTarGz_TheLastEntryCounts(t *testing.T) {
	archive := func(contents ...string) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for i, content := range contents {
			name := LockFileName
			if i%2 == 1 {
				name = "./" + name
			}
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(content))}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(tw, content); err != nil {
				t.Fatal(err)
			}
		}
		if err := errors.Join(tw.Close(), gz.Close()); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	const tooLarge = "more than ten bytes"
	for name, contents := range map[string][]string{
		"twice": {"old", "new"}, "three times": {"old", "older", "new"}, "after one that is too large": {tooLarge, "new"},
	} {
		data := archive(contents...)
		files, err := ReadFromTarGz(bytes.NewReader(data), []string{LockFileName}, 10)
		if err != nil || string(files[LockFileName]) != "new" {
			t.Errorf("%s: ReadFromTarGz() = %q, %v; want the last entry", name, files[LockFileName], err)
		}
		dir := t.TempDir()
		if err := executor.ExtractTarGz(bytes.NewReader(data), dir); err != nil {
			t.Fatal(err)
		}
		if extracted, err := fs.ReadFile(os.DirFS(dir), LockFileName); err != nil || string(extracted) != "new" {
			t.Errorf("%s: the run gets %q, %v; want the last entry", name, extracted, err)
		}
	}
	if _, err := ReadFromTarGz(bytes.NewReader(archive("new", tooLarge)), []string{LockFileName}, 10); !errors.Is(err, ErrFileTooLarge) {
		t.Errorf("a last entry that is too large: %v, want ErrFileTooLarge", err)
	}
}
