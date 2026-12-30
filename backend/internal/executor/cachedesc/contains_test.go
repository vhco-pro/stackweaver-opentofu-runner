// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package cachedesc

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"testing"
)

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// A source archive is read as far as a run's configuration is unpacked, not only as far as the
// compressed upload may be large: the lock file may come after half a gigabyte of other files.
func TestContainsContentOfALargeSource(t *testing.T) {
	const filler = 600 << 20
	lock := []byte("provider lock")
	var archive bytes.Buffer
	gz, err := gzip.NewWriterLevel(&archive, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	files := tar.NewWriter(gz)
	if err := files.WriteHeader(&tar.Header{Name: "assets.bin", Size: filler, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(files, zeroReader{}, filler); err != nil {
		t.Fatal(err)
	}
	if err := files.WriteHeader(&tar.Header{Name: "network.lock.hcl", Size: int64(len(lock)), Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	if _, err := files.Write(lock); err != nil {
		t.Fatal(err)
	}
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	found, err := ContainsContent(&archive, lock)
	if err != nil || !found {
		t.Fatalf("found %v, %v", found, err)
	}
}
