// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"fmt"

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
		return 0, fmt.Errorf("the repository's content is larger than %d MiB once compressed; remove large files from it, or use a smaller repository", b.limit>>20)
	}
	return b.Buffer.Write(p)
}
