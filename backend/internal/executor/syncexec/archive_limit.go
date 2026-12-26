// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// archiveLimits are the largest archives the API stores (UploadSnapshot), so that building a larger
// one stops there. Variables so that a test can lower them.
var archiveLimits = struct{ playbook, repository int }{
	playbook: runnercontract.MaxPlaybookSnapshotBytes, repository: runnercontract.MaxSnapshotBytes,
}

// boundedBuffer is a buffer that refuses what goes past its limit.
type boundedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.limit {
		return 0, archiveTooLargeError{limit: b.limit}
	}
	return b.Buffer.Write(p)
}

// archiveTooLargeError is that of an archive that reached its limit.
type archiveTooLargeError struct{ limit int }

func (e archiveTooLargeError) size() string {
	return fmt.Sprintf("the repository's content is larger than %d MiB once compressed", e.limit>>20)
}

func (e archiveTooLargeError) Error() string {
	return e.size() + "; remove large files from it, or use a smaller repository"
}

// formatSize gives a number of bytes in the largest unit it fills, to one decimal.
func formatSize(n int64) string {
	units := []string{"KiB", "MiB", "GiB"}
	if n < 1<<10 {
		return fmt.Sprintf("%d bytes", n)
	}
	size, unit := float64(n)/(1<<10), 0
	for size >= 1<<10 && unit < len(units)-1 {
		size, unit = size/(1<<10), unit+1
	}
	return strings.TrimSuffix(strconv.FormatFloat(size, 'f', 1, 64), ".0") + " " + units[unit]
}
