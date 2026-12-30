// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package cachedesc

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
)

// maxSourceUnpackedBytes is how much a run unpacks of its configuration at the most
// (executor.ExtractLimits.Total).
const maxSourceUnpackedBytes = 4 << 30

// ContainsContent reports whether a regular file of the .tar.gz r holds exactly content, under any
// name. It reads the archive as a stream, at most maxSourceUnpackedBytes of it unpacked.
func ContainsContent(r io.Reader, content []byte) (bool, error) {
	compressed, err := gzip.NewReader(r)
	if err != nil {
		return false, fmt.Errorf("opening the archive: %w", err)
	}
	defer func() { _ = compressed.Close() }()
	files := tar.NewReader(io.LimitReader(compressed, maxSourceUnpackedBytes))
	for {
		header, err := files.Next()
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("reading the archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg || header.Size != int64(len(content)) {
			continue
		}
		data, err := io.ReadAll(files)
		if err != nil {
			return false, fmt.Errorf("reading %s of the archive: %w", header.Name, err)
		}
		if bytes.Equal(data, content) {
			return true, nil
		}
	}
}
