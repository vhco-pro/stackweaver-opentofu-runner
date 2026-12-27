// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/sshkey"
)

// gitInherits are the variables a git command of a capture takes from the capture's environment: where
// programs are, the CA bundle the deployment trusts, and its proxy. Everything else, all of Git's and
// SSH's own variables included, is the executor's (#1628, D4).
var gitInherits = []string{
	"PATH",
	"GIT_SSL_CAINFO", "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
	"http_proxy", "https_proxy", "no_proxy", "all_proxy",
}

// gitEnv is the environment of a capture's git commands. HOME names no directory, so neither a
// .netrc nor a configuration or attributes file of a home is read.
func (c *cloner) gitEnv() []string {
	env := []string{
		"HOME=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ATTR_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
	}
	if c.comparison {
		env = append(env, "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1")
	}
	for _, kv := range c.env {
		if name, _, _ := strings.Cut(kv, "="); slices.Contains(gitInherits, name) {
			env = append(env, kv)
		}
	}
	return env
}

// gitConfig is the configuration of every git command of a capture, given on its command line. Only
// HTTPS is spoken, and SSH by the commands that read a captured repository at an SSH address. No redirect is followed, and no program a configuration can name is run: no hook,
// no filesystem monitor, no credential helper and no Git LFS filter.
var gitConfig = []string{
	"-c", "protocol.allow=never",
	"-c", "protocol.https.allow=always",
	"-c", "http.followRedirects=false",
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.fsmonitor=false",
	"-c", "credential.helper=",
	"-c", "submodule.recurse=false",
	"-c", "fetch.recurseSubmodules=false",
	"-c", "filter.lfs.smudge=",
	"-c", "filter.lfs.clean=",
	"-c", "filter.lfs.process=",
	"-c", "filter.lfs.required=false",
}

// gitRemote is how a git command reaches the one repository it talks to. The zero value reaches a
// public repository over HTTPS.
type gitRemote struct {
	// host is the host and port the credential is for; no other is answered with it.
	host            string
	username, token string
	// ssh is GIT_SSH_COMMAND of an SSH clone, and key what serves its key to the running command.
	ssh string
	key *sshkey.Agent
	// config and env hold the command to the address and the authorities of pin.
	config, env []string
}

// httpsRemote is the remote at the HTTPS address repo, read with a credential unless token is empty.
func httpsRemote(repo, username, token string) (gitRemote, error) {
	u, err := url.Parse(repo)
	if err != nil {
		return gitRemote{}, err
	}
	return gitRemote{host: u.Host, username: username, token: token}, nil
}

// remoteGit runs one git command that talks to remote, in dir, writing what it says to out. The
// credential is served to this command alone: its askpass helper answers on a socket of its own that is
// gone when the command returns. The returned text is what git wrote to stderr.
func (c *cloner) remoteGit(ctx context.Context, remote gitRemote, dir string, out io.Writer, args ...string) (string, error) {
	env, config := c.gitEnv(), gitConfig
	if remote.ssh != "" {
		env = append(env, "GIT_SSH_COMMAND="+remote.ssh, "GIT_SSH_VARIANT=ssh")
		config = append(slices.Clone(config), "-c", "protocol.ssh.allow=always")
	}
	if remote.token != "" {
		srv, err := serveAskpass(ctx, c.secretDir, remote.host, remote.username, remote.token)
		if err != nil {
			return "", err
		}
		defer srv.Close()
		env = append(env, "GIT_ASKPASS="+c.askpass, EnvAskpassSocket+"="+srv.path)
	}
	env = append(env, remote.env...)
	args = slices.Concat(config, remote.config, args)
	if c.observe != nil {
		c.observe(args, env)
	}
	cmd := executor.AuxiliaryCommand(ctx, "git", args...)
	cmd.Dir, cmd.Env = dir, env
	var stderr bytes.Buffer
	var bounded boundedBuffer
	var diagnostics io.Writer = &stderr
	if c.comparison {
		bounded.limit = 64 << 10
		diagnostics = &bounded
	}
	cmd.Stdout, cmd.Stderr = out, io.MultiWriter(out, diagnostics)
	var started func(int)
	if remote.key != nil {
		started = remote.key.SetRoot // only what this command starts may use the key
		defer remote.key.SetRoot(0)
	}
	err := executor.RunStarted(ctx, cmd, started)
	if c.comparison {
		return strings.TrimSpace(bounded.String()), err
	}
	return strings.TrimSpace(stderr.String()), err
}

// fetchLook is how often a running fetch is looked at. A variable so that a test can turn that off.
var fetchLook = 200 * time.Millisecond

// fetchGit is remoteGit for a command that brings objects into the repository at repo. What Git stores of
// the capture is held to its budget: the command is stopped when a look at it, every fetchLook,
// finds too much, and what it left is looked at once more.
func (c *cloner) fetchGit(ctx context.Context, remote gitRemote, dir, repo string, out io.Writer, args ...string) (string, error) {
	fetching, cancel := context.WithCancelCause(ctx)
	store := func() error { return c.budget.store(repo) }
	if c.comparison {
		store = func() error {
			if sizeOf(repo) > comparisonDiskLimit {
				return checkoutLimitError("the comparison exceeded its disk limit")
			}
			return nil
		}
	}
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		tick := time.NewTicker(fetchLook)
		defer tick.Stop()
		for {
			select {
			case <-fetching.Done():
				return
			case <-tick.C:
				if err := store(); err != nil {
					cancel(err)
					return
				}
			}
		}
	}()
	stderr, err := c.remoteGit(fetching, remote, dir, out, args...)
	cancel(nil)
	<-watched
	if limited, ok := errors.AsType[checkoutLimitError](context.Cause(fetching)); ok {
		return "", limited
	}
	if limited := store(); limited != nil && ctx.Err() == nil {
		return "", limited
	}
	return stderr, err
}

// sizeOf is the size of the files below dir, as far as they can be read while git writes them.
func sizeOf(dir string) int64 {
	var size int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil //nolint:nilerr // a file that git just renamed or removed
		}
		if info, err := d.Info(); err == nil {
			size += info.Size()
		}
		return nil
	})
	return size
}

// treeContent is what the tree of a commit holds that matters to its submodules.
type treeContent struct {
	gitlinks map[string]string // submodule commits by path
	symlinks []string          // paths of symbolic links
	modules  *treeEntry        // .gitmodules
}

type treeEntry struct {
	mode, id string
	size     int64
}

// errLinkedGitmodules is that of a commit that Git itself does not check out.
var errLinkedGitmodules = errors.New("the .gitmodules file is a symbolic link, which Git refuses")

// checkoutTree checks commit out in the repository at dir, which is shown at prefix, and returns what its
// tree holds. The tree is counted against the capture's budget first, so one that does not fit is never
// written, and what the checkout wrote is counted after it.
func (c *cloner) checkoutTree(ctx context.Context, dir, prefix string, args ...string) (*treeContent, error) {
	commit, before := args[len(args)-1], c.budget.bytes
	tree := &treeContent{gitlinks: map[string]string{}}
	listing, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	cmd := executor.AuxiliaryCommand(listing, "git", slices.Concat(gitConfig, []string{"ls-tree", "-r", "-t", "-l", "-z", commit})...)
	cmd.Dir, cmd.Env = dir, c.gitEnv()
	// A tree can name the same directory again and again, so its listing is read as it comes.
	records := &recordWriter{each: func(record string) {
		if err := c.budget.addEntry(tree, prefix, record); err != nil {
			cancel(err)
		}
	}}
	cmd.Stdout = records
	err := executor.Run(listing, cmd)
	if limited, ok := errors.AsType[checkoutLimitError](context.Cause(listing)); ok {
		return nil, limited
	}
	if err != nil {
		return nil, fmt.Errorf("listing the files of commit %s: %w", commit, err)
	}
	if tree.modules != nil && tree.modules.mode == "120000" {
		return nil, errLinkedGitmodules
	}
	if _, err := c.localGit(ctx, dir, append([]string{"checkout", "-q", "-f"}, args...)...); err != nil {
		return nil, fmt.Errorf("checking out commit %s: %w", commit, err)
	}
	return tree, c.budget.written(ctx, dir, prefix, before)
}

// addEntry counts one record of git ls-tree -l -z, "<mode> <type> <id> <size>\t<path>", and keeps what
// matters to submodules in tree.
func (b *checkoutBudget) addEntry(tree *treeContent, prefix, record string) error {
	meta, name, _ := strings.Cut(record, "\t")
	fields := strings.Fields(meta)
	if len(fields) != 4 {
		return nil
	}
	size, _ := strconv.ParseInt(fields[3], 10, 64) // "-" for all but files and links
	if err := b.take(printable(path.Join(prefix, name)), size); err != nil {
		return err
	}
	switch fields[0] {
	case "160000":
		tree.gitlinks[name] = fields[2]
	case "120000":
		tree.symlinks = append(tree.symlinks, name)
	}
	if name == gitmodulesFile {
		tree.modules = &treeEntry{mode: fields[0], id: fields[2], size: size}
	}
	return nil
}

// recordWriter passes on each record written to it that ends with a NUL.
type recordWriter struct {
	rest []byte
	each func(string)
}

func (w *recordWriter) Write(p []byte) (int, error) {
	w.rest = append(w.rest, p...)
	for {
		i := bytes.IndexByte(w.rest, 0)
		if i < 0 {
			return len(p), nil
		}
		w.each(string(w.rest[:i]))
		w.rest = w.rest[i+1:]
	}
}

// localGit runs one git command on the clone in dir and returns its output.
func (c *cloner) localGit(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := executor.AuxiliaryCommand(ctx, "git", slices.Concat(gitConfig, args)...)
	cmd.Dir, cmd.Env = dir, c.gitEnv()
	return executor.Output(ctx, cmd)
}
