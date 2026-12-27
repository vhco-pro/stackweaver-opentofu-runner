// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/gitargs"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
)

const (
	comparisonDiskLimit    = 512 << 20
	comparisonTimeout      = 12 * time.Minute
	comparisonFetchTimeout = 5 * time.Minute
)

func unknownComparison(reason string) *runnercontract.ComparisonReport {
	return &runnercontract.ComparisonReport{Result: "unknown", Reason: reason}
}

// compare reads only the named branch, with at most one deeper fetch. It never checks out files.
func (c cloner) compare(ctx context.Context, src *runnercontract.CloneSource, request *runnercontract.ComparisonRequest, dir string, mask *outputmask.Mask) (report *runnercontract.ComparisonReport) {
	ctx, cancel := context.WithTimeout(ctx, comparisonTimeout)
	defer cancel()
	defer func() {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			report = unknownComparison("timeout")
		}
	}()

	if src == nil || request == nil || !src.CheckAddress || src.Submodules || !gitargs.RefNameRe.MatchString(src.Branch) {
		return unknownComparison(models.VCSErrorServer)
	}
	base, head := request.BaseCommit, request.HeadCommit
	if (len(head) != 40 && len(head) != 64) || len(base) != len(head) ||
		!gitargs.CommitSHARe.MatchString(base) || !gitargs.CommitSHARe.MatchString(head) {
		return unknownComparison(models.VCSErrorServer)
	}
	c.comparison = true
	remote, closeRemote, err := c.captureRemote(ctx, src)
	if err != nil {
		return unknownComparison(comparisonFailure(err, ""))
	}
	defer closeRemote()

	objectFormat := "sha1"
	if len(head) == 64 {
		objectFormat = "sha256"
	}
	if _, err := c.localGit(ctx, dir, "init", "-q", "--template=", "--object-format="+objectFormat); err != nil {
		return unknownComparison(models.VCSErrorServer)
	}
	for _, setting := range [][2]string{{"remote.origin.url", src.URL}, {"remote.origin.promisor", "true"}} {
		if _, err := c.localGit(ctx, dir, "config", "--local", "--", setting[0], setting[1]); err != nil {
			return unknownComparison(models.VCSErrorServer)
		}
	}
	headFound := false
	for _, depth := range []string{"64", "1024"} {
		fetchCtx, stop := context.WithTimeout(ctx, comparisonFetchTimeout)
		stderr, err := c.fetchGit(fetchCtx, remote, dir, dir, io.Discard,
			"fetch", "--quiet", "--no-tags", "--no-auto-maintenance", "--no-write-fetch-head",
			"--depth="+depth, "--filter=blob:none", "--", "origin", "refs/heads/"+src.Branch)
		expired := errors.Is(fetchCtx.Err(), context.DeadlineExceeded)
		stop()
		if expired {
			return unknownComparison("timeout")
		}
		if err != nil {
			return unknownComparison(comparisonFailure(err, stderr))
		}
		kind, err := c.localGit(ctx, dir, "cat-file", "-t", head)
		headFound = err == nil && string(kind) == "commit\n"
		if headFound {
			if _, err := c.localGit(ctx, dir, "merge-base", "--is-ancestor", base, head); err == nil {
				return c.comparisonDiff(ctx, dir, base, head, mask)
			}
		}
	}
	if !headFound {
		return unknownComparison("head_not_found")
	}
	return unknownComparison("base_not_reachable")
}

func comparisonFailure(err error, stderr string) string {
	if _, ok := errors.AsType[checkoutLimitError](err); ok {
		return "too_large"
	}
	if class := gitremote.Class(err); class != "" {
		return class
	}
	return gitremote.Class(remoteFailure(stderr))
}

func (c *cloner) comparisonDiff(ctx context.Context, dir, base, head string, mask *outputmask.Mask) *runnercontract.ComparisonReport {
	diffCtx, stop := context.WithCancel(ctx)
	defer stop()
	diff := &comparisonPaths{paths: []string{}, stop: stop, mask: mask}
	cmd := executor.AuxiliaryCommand(diffCtx, "git", slices.Concat(gitConfig, []string{
		"diff", "--raw", "--no-renames", "--no-ext-diff", "--no-abbrev", "--ignore-submodules=none", "-z", base, head, "--",
	})...)
	cmd.Dir, cmd.Env, cmd.Stdout = dir, c.gitEnv(), diff
	err := executor.Run(diffCtx, cmd)
	if diff.reason != "" {
		return unknownComparison(diff.reason)
	}
	if err != nil || len(diff.records.rest) != 0 || diff.expectPath {
		return unknownComparison(models.VCSErrorServer)
	}

	author := boundedBuffer{limit: 64 << 10}
	cmd = executor.AuxiliaryCommand(ctx, "git", slices.Concat(gitConfig, []string{"log", "-1", "--no-patch", "--format=%an", head, "--"})...)
	cmd.Dir, cmd.Env, cmd.Stdout = dir, c.gitEnv(), &author
	if err := executor.Run(ctx, cmd); err != nil {
		return unknownComparison(models.VCSErrorServer)
	}
	name := cleanCommitText(author.String(), runnercontract.ComparisonMaxAuthorBytes, mask)
	for len(name) > runnercontract.ComparisonMaxAuthorBytes {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return &runnercontract.ComparisonReport{Result: "complete", Paths: diff.paths, Author: name}
}

// comparisonPaths reads alternating raw-diff headers and paths, separated by NUL.
type comparisonPaths struct {
	records          recordWriter
	paths            []string
	bytes, wireBytes int
	expectPath       bool
	reason           string
	stop             context.CancelFunc
	mask             *outputmask.Mask
}

func (p *comparisonPaths) Write(data []byte) (int, error) {
	p.records.each = p.readRecord
	n, err := p.records.Write(data)
	if len(p.records.rest) > runnercontract.ComparisonMaxPathBytes && p.reason == "" {
		p.reason = "too_many_files"
		p.stop()
	}
	return n, err
}

func (p *comparisonPaths) readRecord(record string) {
	if p.reason != "" {
		return
	}
	defer func() {
		if p.reason != "" {
			p.stop()
		}
	}()
	defer func() { p.expectPath = !p.expectPath }()
	if !p.expectPath {
		fields := strings.Fields(record)
		if len(fields) != 5 || !strings.HasPrefix(fields[0], ":") {
			p.reason = models.VCSErrorServer
		} else if fields[0] == ":160000" || fields[1] == "160000" {
			p.reason = "submodule_changed"
		}
		return
	}
	p.bytes += len(record)
	switch {
	case len(record) == 0:
		p.reason = models.VCSErrorServer
	case !utf8.ValidString(record):
		p.reason = "unrepresentable_path"
	case len(record) > runnercontract.ComparisonMaxPathBytes ||
		len(p.paths) == runnercontract.ComparisonMaxPaths || p.bytes > runnercontract.ComparisonMaxListBytes:
		p.reason = "too_many_files"
	default:
		if holds, _ := p.mask.Holds(record); holds {
			p.reason = models.VCSErrorServer
			return
		}
		// JSON escaping can expand control characters. Keep room for the rest of the completion body.
		encoded, err := json.Marshal(record)
		if err != nil {
			p.reason = models.VCSErrorServer
			return
		}
		p.wireBytes += len(encoded) + 1
		if p.wireBytes > (2<<20)-4096 {
			p.reason = "too_many_files"
			return
		}
		p.paths = append(p.paths, record)
	}
}
