// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// archiveLimits are the largest archives the API stores (UploadSnapshot), so that building a larger
// one stops there. Variables so that a test can lower them.
var archiveLimits = struct{ playbook, repository int }{
	playbook: runnercontract.MaxPlaybookSnapshotBytes, repository: runnercontract.MaxSnapshotBytes,
}

// playbookCheckoutLimit is what a playbook capture may check out, the repository and its submodules
// together. A variable so that a test can lower it.
var playbookCheckoutLimit int64 = 1 << 30

// fetchOverhead is what Git may store of a capture beyond the content: its trees and framing. A variable
// so that a test can lower it.
var fetchOverhead int64 = 64 << 20

// checkoutBudget is what a capture may still check out, the repository and all its submodules together
// (#1628, D5).
type checkoutBudget struct {
	limitBytes   int64
	limitEntries int
	limitFile    int64 // of one file; 0 is none
	bytes        int64
	entries      int
	// stored is what Git stores of each repository, by its directory. It stays on the disk beside the
	// checkouts until the capture ends.
	stored map[string]int64
}

// newCheckoutBudget is the budget of a capture of that kind: what the consumer of its archive unpacks,
// and less for a playbook.
func newCheckoutBudget(kind string) *checkoutBudget {
	limits := executor.ExtractLimits
	b := &checkoutBudget{limitBytes: limits.Total, limitEntries: limits.Entries, limitFile: limits.PerFile}
	switch kind {
	case models.WorkItemPlaybookSnapshot:
		b.limitBytes = min(b.limitBytes, playbookCheckoutLimit)
	case models.WorkItemModuleTagSnapshot:
		b.limitFile = 0 // what consumes a module does not limit its files
	}
	return b
}

// take counts one more entry of that size, name when it is a file, and fails when the budget does not
// hold it.
func (b *checkoutBudget) take(name string, size int64) error {
	if err := b.fits(name, size); err != nil {
		return err
	}
	if b.entries++; b.entries > b.limitEntries {
		return checkoutLimitError(fmt.Sprintf("the repository and its submodules hold more than %d files, directories and links, which is the most a capture may hold", b.limitEntries))
	}
	if b.bytes += size; b.bytes > b.limitBytes {
		return b.tooLarge()
	}
	return nil
}

// fits fails when a file of that size is larger than any the capture may hold.
func (b *checkoutBudget) fits(name string, size int64) error {
	if b.limitFile > 0 && size > b.limitFile {
		return checkoutLimitError(fmt.Sprintf("%s is %s, and the largest file a capture may hold is %s", name, formatSize(size), formatSize(b.limitFile)))
	}
	return nil
}

// written holds the files of a repository just checked out at dir, which is shown at prefix, to the
// budget, whose bytes were before when its tree was not yet counted. What Git stores of a file says less
// than the file takes when a line ending or an encoding was converted.
func (b *checkoutBudget) written(ctx context.Context, dir, prefix string, before int64) error {
	var total int64
	err := filepath.WalkDir(dir, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			if file != dir && isGitDir(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		name, err := filepath.Rel(dir, file)
		if err != nil {
			return err
		}
		return b.fits(printable(path.Join(prefix, filepath.ToSlash(name))), info.Size())
	})
	if limited, ok := errors.AsType[checkoutLimitError](err); ok {
		return limited
	}
	if err != nil {
		return fmt.Errorf("reading the files checked out: %w", err)
	}
	if b.bytes = max(b.bytes, before+total); b.bytes > b.limitBytes {
		return b.tooLarge()
	}
	return nil
}

// store records what Git stores of the repository at dir now. It fails when that is more than the
// content the budget still holds, or when all that the capture stores is more than the budget.
func (b *checkoutBudget) store(dir string) error {
	if b.stored == nil {
		b.stored = map[string]int64{}
	}
	b.stored[dir] = sizeOf(filepath.Join(dir, ".git", "objects"))
	var all int64
	for _, size := range b.stored {
		all += size
	}
	if b.stored[dir] > b.limitBytes-b.bytes+fetchOverhead || all > b.limitBytes+fetchOverhead {
		return checkoutLimitError(fmt.Sprintf("Git's data of the repository and its submodules is larger than %s, which is the most a capture may hold", formatSize(b.limitBytes)))
	}
	return nil
}

func (b *checkoutBudget) tooLarge() error {
	return checkoutLimitError(fmt.Sprintf("the repository and its submodules are larger than %s once checked out, which is the most a capture may hold", formatSize(b.limitBytes)))
}

// checkoutLimitError is that of a capture that reached its budget.
type checkoutLimitError string

func (e checkoutLimitError) Error() string { return string(e) }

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
