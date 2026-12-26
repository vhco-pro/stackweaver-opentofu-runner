// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/michielvha/stackweaver/backend/internal/executor"
)

// Limits on the commit description a capture reports, in runes; the columns hold no more.
const (
	maxCommitSubject = 500
	maxCommitAuthor  = 255
)

// describeCommit reads the subject line and the author's name of the commit checked out in dir. It
// never reads the author's email.
func describeCommit(ctx context.Context, dir string, env []string) (subject, author string, err error) {
	cmd := executor.AuxiliaryCommand(ctx, "git", slices.Concat(gitConfig, []string{"log", "-1", "--format=%s%x00%an"})...)
	cmd.Dir, cmd.Env = dir, env
	out, err := executor.Output(ctx, cmd)
	if err != nil {
		return "", "", fmt.Errorf("reading the cloned commit's subject and author: %w", err)
	}
	subject, author, _ = strings.Cut(strings.TrimRight(string(out), "\n"), "\x00")
	return cleanCommitText(subject, maxCommitSubject), cleanCommitText(author, maxCommitAuthor), nil
}

// cleanCommitText trims s, drops its control characters and cuts it to limit runes.
func cleanCommitText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit])
	}
	return strings.TrimSpace(s)
}
