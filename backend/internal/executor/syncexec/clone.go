// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/gitargs"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
)

// cloner clones a repository for a work item, holding the connection's credential in memory only
// (#933, D2, decision 18, AC68): a token reaches git through a one-shot GIT_ASKPASS helper that
// asks this process over a socket, and ssh uses an SSH deploy key through an agent socket of this
// process (sshRemote). Neither is in an argument, the environment or a file of the work
// directory.
type cloner struct {
	// askpass is the helper binary git runs: this executable, which answers as AskpassMain when
	// EnvAskpassSocket is set.
	askpass string
	// ssh is the ssh client GIT_SSH_COMMAND runs.
	ssh string
	// env is the capture's environment, of which git gets what gitInherits names.
	env []string
	// secretDir is the job-private directory the askpass socket is created in.
	secretDir string
	// budget is what the capture may still check out; nil is that of an archive's consumer.
	budget *checkoutBudget
	// comparison closes lazy fetching and measures the entire Git directory.
	comparison bool
	// submoduleToken asks the API for the credential of one submodule's repository.
	submoduleToken func(ctx context.Context, host, repository string) (runnercontract.SubmoduleToken, error)
	// resolver looks up the host of a clone whose address is checked; nil is the system's.
	resolver gitremote.Resolver
	// observe receives every git argument list and environment, for a test to read.
	observe func(args, env []string)
}

// clone clones src's branch into dest and returns the commit it resolved. When src names a
// Commit, that commit is checked out instead of the branch head (#938): the clone is shallow and
// the branch may have moved on since the commit was requested, so the commit is fetched by id,
// or, when the host refuses a fetch by id, the fetch ref (or the branch) is fetched with its full
// history; a commit still absent fails the clone.
func (c *cloner) clone(ctx context.Context, src *runnercontract.CloneSource, dest string, out io.Writer) (string, error) {
	commit, _, err := c.cloneTree(ctx, src, dest, out)
	return commit, err
}

// cloneTree is clone that also returns what the commit's tree holds.
func (c *cloner) cloneTree(ctx context.Context, src *runnercontract.CloneSource, dest string, out io.Writer) (string, *treeContent, error) {
	if c.budget == nil {
		c.budget = newCheckoutBudget("")
	}
	if src == nil || src.URL == "" {
		return "", nil, errors.New("the work item names no repository")
	}
	branch := src.Branch
	if branch != "" && !gitargs.RefNameRe.MatchString(branch) {
		return "", nil, fmt.Errorf("refusing branch %q", branch)
	}
	if src.Commit != "" && gitargs.CommitSHARe.FindString(src.Commit) != src.Commit {
		return "", nil, fmt.Errorf("refusing commit %q", src.Commit)
	}
	if src.FetchRef != "" && gitargs.RefNameRe.FindString(src.FetchRef) != src.FetchRef {
		return "", nil, fmt.Errorf("refusing fetch ref %q", src.FetchRef)
	}
	remote, closeRemote, err := c.captureRemote(ctx, src)
	if err != nil {
		return "", nil, err
	}
	defer closeRemote()

	if src.CheckAddress && src.Commit != "" && strings.HasPrefix(src.FetchRef, "refs/tags/") {
		return c.cloneObservedTag(ctx, remote, src, dest, out)
	}

	// No template: one of the machine could bring a configuration and hooks into the clone.
	args := []string{"clone", "--template=", "--no-checkout", "--depth", "1", "--single-branch"}
	if branch != "" {
		args = append(args, "--branch", branch)
	}
	stderr, err := c.fetchGit(ctx, remote, "", dest, out, append(args, "--", src.URL, dest)...)
	if limited, ok := errors.AsType[checkoutLimitError](err); ok {
		return "", nil, limited
	}
	if err != nil {
		if src.CheckAddress && ctx.Err() == nil {
			return "", nil, remoteFailure(stderr)
		}
		return "", nil, fmt.Errorf("cloning %s: %w: %s", src.URL, err, stderr)
	}
	commit, err := c.localGit(ctx, dest, "rev-parse", "HEAD")
	if err != nil {
		return "", nil, fmt.Errorf("reading the cloned commit: %w", err)
	}
	head := strings.TrimSpace(string(commit))
	if src.Commit == "" || src.Commit == head {
		tree, err := c.checkoutTree(ctx, dest, "", "HEAD")
		return head, tree, err
	}
	fetch := func(args ...string) error {
		stderr, err := c.fetchGit(ctx, remote, dest, dest, out, append([]string{"fetch", "-q"}, args...)...)
		if _, limited := errors.AsType[checkoutLimitError](err); err != nil && !limited {
			return fmt.Errorf("git fetch: %w: %s", err, stderr)
		}
		return err
	}
	if err := fetch("--depth", "1", "origin", src.Commit); err != nil {
		if limited, ok := errors.AsType[checkoutLimitError](err); ok {
			return "", nil, limited
		}
		ref := src.FetchRef
		if ref == "" {
			ref = branch
			if ref == "" {
				ref = "HEAD"
			}
		}
		_, _ = fmt.Fprintf(out, "The host refused a fetch of %s by id; fetching %s with its history\n", src.Commit, ref)
		if err := fetch("--unshallow", "origin", ref); err != nil {
			if _, limited := errors.AsType[checkoutLimitError](err); limited {
				return "", nil, fmt.Errorf("fetching the history of %s after the host refused to fetch the single commit %s: %w", ref, src.Commit, err)
			}
			if src.CheckAddress && ctx.Err() == nil {
				return "", nil, remoteFailure(err.Error())
			}
			return "", nil, fmt.Errorf("fetching %s for commit %s: %w", ref, src.Commit, err)
		}
	}
	tree, err := c.checkoutTree(ctx, dest, "", "--detach", src.Commit)
	return src.Commit, tree, err
}

// cloneObservedTag starts with the observed object ID. A host that refuses fetching by ID may
// still serve that object in the tag's history. The exact tag ref is the only fallback.
func (c *cloner) cloneObservedTag(ctx context.Context, remote gitRemote, src *runnercontract.CloneSource, dest string, out io.Writer) (string, *treeContent, error) {
	var objectFormat string
	switch len(src.Commit) {
	case 40:
		objectFormat = "sha1"
	case 64:
		objectFormat = "sha256"
	default:
		return "", nil, errors.New("the observed tag names no full commit ID")
	}
	if _, err := c.localGit(ctx, "", "init", "-q", "--template=", "--object-format="+objectFormat, "--", dest); err != nil {
		return "", nil, fmt.Errorf("initializing the tag capture: %w", err)
	}
	stderr, err := c.fetchGit(ctx, remote, dest, dest, out, "fetch", "--no-tags", "--depth=1", "--", src.URL, src.Commit)
	if _, limited := errors.AsType[checkoutLimitError](err); err != nil && !limited && ctx.Err() == nil {
		stderr, err = c.fetchGit(ctx, remote, dest, dest, out, "fetch", "--no-tags", "--", src.URL, src.FetchRef)
		if _, limited := errors.AsType[checkoutLimitError](err); limited {
			return "", nil, fmt.Errorf("fetching the history of %s after the host refused to fetch the single commit %s: %w", src.FetchRef, src.Commit, err)
		}
	}
	if err != nil {
		if _, limited := errors.AsType[checkoutLimitError](err); limited || ctx.Err() != nil {
			return "", nil, err
		}
		return "", nil, remoteFailure(stderr)
	}
	tree, err := c.checkoutTree(ctx, dest, "", "--detach", src.Commit)
	if err != nil {
		return "", nil, err
	}
	return src.Commit, tree, nil
}

// captureRemote pins the repository once for every Git command that will read it.
func (c *cloner) captureRemote(ctx context.Context, src *runnercontract.CloneSource) (gitRemote, func(), error) {
	pinned, err := c.pin(ctx, src)
	if err != nil {
		return gitRemote{}, nil, err
	}
	closeRemote := pinned.close
	var remote gitRemote
	switch {
	case gitargs.HTTPSCloneURLRe.MatchString(src.URL):
		remote, err = httpsRemote(src.URL, src.Username, src.Token)
	case gitargs.SSHCloneURLRe.MatchString(src.URL):
		var stop func()
		remote, stop, err = c.sshRemote(src, pinned.address)
		if err == nil {
			closeRemote = func() { stop(); pinned.close() }
		}
	default:
		err = fmt.Errorf("refusing repository URL %q", src.URL)
	}
	if err != nil {
		closeRemote()
		return gitRemote{}, nil, err
	}
	remote.config, remote.env = pinned.config, pinned.env
	return remote, closeRemote, nil
}

// requireApproved fails unless the clone in repo was made of the remote's branch of that name and has
// exactly commit checked out, the one the API found on that branch of the approved repository (#1320).
// The commit's id stands for its content, so it does not matter what the repository's name led to when
// the clone was made. A clone of a single branch records refs/heads/<branch> of the remote; one of a tag
// records none. The branch may have moved past commit.
func (c *cloner) requireApproved(ctx context.Context, repo, branch, commit string) error {
	if commit == "" {
		return errors.New("the API named no commit to use the inventory's credential with; upgrade the API to the launcher's version")
	}
	_, err := c.localGit(ctx, repo, "rev-parse", "--verify", "--quiet", "--end-of-options", "refs/remotes/origin/"+branch+"^{commit}")
	if ctx.Err() != nil {
		return fmt.Errorf("reading the cloned branch: %w", ctx.Err())
	}
	if err != nil {
		return errRefNotABranch
	}
	checkedOut, err := c.localGit(ctx, repo, "rev-parse", "--verify", "HEAD")
	if err != nil {
		return fmt.Errorf("reading the cloned commit: %w", err)
	}
	if got := strings.TrimSpace(string(checkedOut)); got != commit {
		return fmt.Errorf("the clone is at commit %s and the inventory's credential is used only at %s", got, commit)
	}
	return nil
}
