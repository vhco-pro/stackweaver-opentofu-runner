// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/gitargs"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

const (
	gitmodulesFile = ".gitmodules"
	// maxGitmodulesBytes bounds the file read into memory.
	maxGitmodulesBytes = 1 << 20
)

// submoduleError refuses or fails a submodule. Its text is a sentence for the person who reads the
// capture's outcome, names the submodule and never quotes its address or Git's own words.
type submoduleError string

func (e submoduleError) Error() string { return string(e) }

func submoduleErrorf(format string, args ...any) error {
	return submoduleError(fmt.Sprintf(format, args...))
}

// repoAddress is where a repository is read over HTTPS.
type repoAddress struct {
	host string // lower case, with a port other than 443
	path string // as the address spells it, percent-encoded, with a leading slash
	repo string // the decoded path without its leading slash
}

func newRepoAddress(host, escaped string) (repoAddress, bool) {
	repo, ok := gitargs.RepositoryPath(escaped)
	a := repoAddress{host: strings.TrimSuffix(strings.ToLower(host), ":443"), path: "/" + strings.Trim(escaped, "/"), repo: repo}
	return a, ok && gitargs.HTTPSCloneURLRe.MatchString(a.url())
}

func (a repoAddress) url() string { return "https://" + a.host + a.path }

// name is how a repository is shown and recorded.
func (a repoAddress) name() string { return a.host + "/" + strings.TrimSuffix(a.repo, ".git") }

func (a repoAddress) hostname() string {
	name, _, _ := strings.Cut(a.host, ":")
	return name
}

// submodules clones the submodules of one capture (#1628).
type submodules struct {
	*cloner
	home        repoAddress // the captured repository
	publicHosts []string
	out         io.Writer
	cloned      []runnercontract.CapturedSubmodule
	count       int // submodules of the levels started so far
}

// submodule is one submodule of a repository, checked and not fetched yet.
type submodule struct {
	path    string // in its repository
	shown   string // in the captured repository
	commit  string
	address repoAddress
}

// cloneSubmodules clones the submodules of the repository of src, checked out at repo with that tree,
// and returns them. Everything a repository says about its submodules is checked before the first of
// them is fetched. No address in it is trusted: a submodule is read from the captured repository's own
// host, with a token the API issued for that one repository, or from a host the operator listed,
// without a credential.
func (c *cloner) cloneSubmodules(ctx context.Context, src *runnercontract.CloneSource, repo string, tree *treeContent, out io.Writer) ([]runnercontract.CapturedSubmodule, error) {
	u, err := url.Parse(src.URL)
	if err != nil {
		return nil, fmt.Errorf("reading the repository URL: %w", err)
	}
	home, ok := newRepoAddress(u.Host, u.EscapedPath())
	if !ok || u.Scheme != "https" {
		if len(tree.gitlinks) == 0 {
			return []runnercontract.CapturedSubmodule{}, nil
		}
		return nil, submoduleErrorf("Submodules can be cloned only for a repository read over HTTPS.")
	}
	s := &submodules{cloner: c, home: home, publicHosts: src.SubmodulePublicHosts, out: out, cloned: []runnercontract.CapturedSubmodule{}}
	if err := s.level(ctx, home, repo, "", tree, 1); err != nil {
		return nil, err
	}
	return s.cloned, nil
}

// level clones the submodules of the repository at address, checked out at dir and shown at prefix, and
// then theirs.
func (s *submodules) level(ctx context.Context, address repoAddress, dir, prefix string, tree *treeContent, depth int) error {
	found, err := s.check(ctx, address, dir, prefix, tree, depth)
	if err != nil {
		return err
	}
	for _, sub := range found {
		commit, content, err := s.fetch(ctx, sub, dir)
		if err != nil {
			return err
		}
		s.cloned = append(s.cloned, runnercontract.CapturedSubmodule{Path: sub.shown, Repository: sub.address.name(), Commit: commit})
		if err := s.level(ctx, sub.address, filepath.Join(dir, filepath.FromSlash(sub.path)), sub.shown, content, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// check returns the submodules of one repository, in the order of their paths, when every one of them
// may be cloned.
func (s *submodules) check(ctx context.Context, address repoAddress, dir, prefix string, tree *treeContent, depth int) ([]submodule, error) {
	show := func(p string) string { return printable(path.Join(prefix, p)) }
	entries, err := s.entries(ctx, dir, tree, show)
	if err != nil {
		return nil, err
	}
	for _, p := range slices.Sorted(maps.Keys(entries)) {
		if !insideRepository(p) {
			// The path as the file spells it: joined, "../x" would read as another.
			return nil, submoduleErrorf("Submodule `%s` is not a path inside the repository.", printable(p))
		}
	}
	if err := checkPlaces(tree, slices.Collect(maps.Keys(entries)), show); err != nil {
		return nil, err
	}
	paths := slices.Sorted(maps.Keys(tree.gitlinks))
	for _, p := range paths {
		if _, ok := entries[p]; !ok {
			return nil, submoduleErrorf("Submodule `%s` has no entry in .gitmodules, so its repository is not known.", show(p))
		}
	}
	for _, p := range slices.Sorted(maps.Keys(entries)) {
		if _, ok := tree.gitlinks[p]; !ok {
			return nil, submoduleErrorf("Submodule `%s` has an entry in .gitmodules, and the commit records no submodule there. Remove the entry or add the submodule.", show(p))
		}
	}
	if len(paths) == 0 {
		return nil, nil
	}
	if depth > runnercontract.MaxSubmoduleDepth {
		return nil, submoduleErrorf("Submodule `%s` is nested deeper than %d levels, the most a capture clones.", show(paths[0]), runnercontract.MaxSubmoduleDepth)
	}
	if s.count += len(paths); s.count > runnercontract.MaxSubmodules {
		return nil, submoduleErrorf("The repository has more than %d submodules, nested ones included, the most a capture clones.", runnercontract.MaxSubmodules)
	}
	found := make([]submodule, 0, len(paths))
	for _, p := range paths {
		target, err := s.resolve(address, entries[p], show(p))
		if err != nil {
			return nil, err
		}
		found = append(found, submodule{path: p, shown: show(p), commit: tree.gitlinks[p], address: target})
	}
	return found, nil
}

// entries reads the .gitmodules file of the commit checked out at dir: the address each path is given.
func (s *submodules) entries(ctx context.Context, dir string, tree *treeContent, show func(string) string) (map[string]string, error) {
	entries := map[string]string{}
	if tree.modules == nil {
		return entries, nil
	}
	unreadable := submoduleErrorf("The .gitmodules file of `%s` cannot be read; it must be a regular file with Git's configuration syntax.", show(gitmodulesFile))
	if tree.modules.mode != "100644" && tree.modules.mode != "100755" || tree.modules.size > maxGitmodulesBytes {
		if len(tree.gitlinks) == 0 {
			return entries, nil
		}
		return nil, unreadable
	}
	// A file read by its object ID includes no other file.
	listed, err := s.localGit(ctx, dir, "config", "--blob", tree.modules.id, "-z", "--list")
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, unreadable
	}
	paths, addresses := map[string][]string{}, map[string][]string{} // by the entry's name
	for record := range strings.SplitSeq(strings.TrimSuffix(string(listed), "\x00"), "\x00") {
		key, value, _ := strings.Cut(record, "\n")
		rest, ok := strings.CutPrefix(key, "submodule.")
		dot := strings.LastIndexByte(rest, '.')
		if !ok || dot < 0 {
			continue
		}
		switch name := rest[:dot]; rest[dot+1:] {
		case "path":
			paths[name] = append(paths[name], value)
		case "url":
			addresses[name] = append(addresses[name], value)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		for _, p := range paths[name] {
			if _, twice := entries[p]; twice || len(paths[name]) > 1 || len(addresses[name]) > 1 {
				return nil, submoduleErrorf("Submodule `%s` has more than one entry in .gitmodules.", show(p))
			}
			if len(addresses[name]) == 0 {
				return nil, submoduleErrorf("Submodule `%s` has no address in .gitmodules.", show(p))
			}
			entries[p] = addresses[name][0]
		}
	}
	return entries, nil
}

// checkPlaces refuses submodules that a disk could put in one another's place, or behind a symbolic
// link of the repository. A disk may ignore case and the form a letter is encoded in.
func checkPlaces(tree *treeContent, paths []string, show func(string) string) error {
	links := map[string]bool{}
	for _, link := range tree.symlinks {
		links[folded(link)] = true
	}
	slices.Sort(paths)
	places := map[string]string{}
	for _, p := range paths {
		place := folded(p)
		if other, taken := places[place]; taken {
			return submoduleErrorf("Submodule `%s` collides with submodule `%s`.", show(p), show(other))
		}
		places[place] = p
	}
	for _, p := range paths {
		place := folded(p)
		if links[place] {
			return submoduleErrorf("Submodule `%s` passes through a symbolic link.", show(p))
		}
		for dir := path.Dir(place); dir != "."; dir = path.Dir(dir) {
			if links[dir] {
				return submoduleErrorf("Submodule `%s` passes through a symbolic link.", show(p))
			}
			if other, taken := places[dir]; taken {
				return submoduleErrorf("Submodule `%s` collides with submodule `%s`.", show(p), show(other))
			}
		}
	}
	return nil
}

// folded is s as a disk that ignores case and Unicode form compares it.
func folded(s string) string {
	return norm.NFC.String(cases.Fold().String(norm.NFD.String(s)))
}

// insideRepository reports whether p is a relative path that stays in the repository and out of its
// .git directory, in any spelling a disk finds that under.
func insideRepository(p string) bool {
	if strings.ContainsFunc(p, unicode.IsControl) {
		return false
	}
	for part := range strings.SplitSeq(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
		// Format characters are ignored by one disk, trailing dots and spaces by another.
		bare := strings.TrimRight(strings.Map(func(r rune) rune {
			if unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, part), ". ")
		if name := folded(bare); name == ".git" || name == "git~1" {
			return false
		}
	}
	return true
}

// printable is s without control characters, for a message or a record.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}

// resolve reads the address a submodule is given in a repository at base and refuses one that is not on
// the captured repository's host or a listed one. No message quotes the address.
func (s *submodules) resolve(base repoAddress, raw, shown string) (repoAddress, error) {
	unusable := submoduleErrorf("Submodule `%s` has an address that cannot be used. Use an HTTPS address, or one relative to the repository's own.", shown)
	if strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") {
		target, ok := relativeAddress(base, raw)
		if !ok {
			return repoAddress{}, unusable
		}
		return target, s.checkHost(target, shown)
	}
	if gitargs.SSHCloneURLRe.MatchString(raw) {
		host, escaped := sshAddress(raw)
		if !strings.EqualFold(host, s.home.hostname()) {
			return repoAddress{}, s.wrongHost(printable(strings.ToLower(host)), shown)
		}
		target, ok := newRepoAddress(s.home.host, escaped)
		if !ok {
			return repoAddress{}, unusable
		}
		return target, nil
	}
	if scheme, rest, ok := strings.Cut(raw, "://"); ok && strings.EqualFold(scheme, "https") {
		if authority, _, _ := strings.Cut(rest, "/"); strings.Contains(authority, "@") {
			return repoAddress{}, submoduleErrorf("Submodule `%s` has an address with a user name or a password. Remove it: the capture uses the repository's connection.", shown)
		}
	}
	if !gitargs.HTTPSCloneURLRe.MatchString(raw) {
		return repoAddress{}, submoduleErrorf("Submodule `%s` has an unsupported address format. Use an HTTPS address, or one relative to the repository's own.", shown)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return repoAddress{}, unusable
	}
	target, ok := newRepoAddress(u.Host, u.EscapedPath())
	if !ok {
		return repoAddress{}, unusable
	}
	return target, s.checkHost(target, shown)
}

// relativeAddress resolves an address that starts with ./ or ../ against base as git does: each ../
// takes the last part off base's path.
func relativeAddress(base repoAddress, raw string) (repoAddress, bool) {
	parts := strings.Split(strings.Trim(base.path, "/"), "/")
	for {
		if rest, ok := strings.CutPrefix(raw, "./"); ok {
			raw = rest
			continue
		}
		rest, ok := strings.CutPrefix(raw, "../")
		if !ok {
			break
		}
		if len(parts) == 0 {
			return repoAddress{}, false
		}
		raw, parts = rest, parts[:len(parts)-1]
	}
	return newRepoAddress(base.host, strings.Join(append(parts, raw), "/"))
}

// sshAddress splits an address that gitargs.SSHCloneURLRe matches into its host name and path.
func sshAddress(raw string) (host, escaped string) {
	if rest, ok := strings.CutPrefix(raw, "ssh://"); ok {
		authority, p, _ := strings.Cut(rest, "/")
		_, host, _ = strings.Cut(authority, "@")
		host, _, _ = strings.Cut(host, ":")
		return host, p
	}
	_, rest, _ := strings.Cut(raw, "@")
	host, escaped, _ = strings.Cut(rest, ":")
	return host, escaped
}

// checkHost refuses an address on a host a submodule may not be on.
func (s *submodules) checkHost(a repoAddress, shown string) error {
	if a.host == s.home.host || s.listed(a.host) {
		return nil
	}
	return s.wrongHost(a.host, shown)
}

// listed reports whether the operator listed host as one that public submodules may come from.
func (s *submodules) listed(host string) bool {
	return slices.ContainsFunc(s.publicHosts, func(listed string) bool {
		return strings.TrimSuffix(strings.ToLower(listed), ":443") == host
	})
}

func (s *submodules) wrongHost(host, shown string) error {
	allowed := "`" + s.home.host + "`"
	if len(s.publicHosts) > 0 {
		allowed += " or on one of: `" + strings.Join(s.publicHosts, ", ") + "`"
	}
	return submoduleErrorf("Submodule `%s` is on `%s`. Submodules must be on %s.", shown, host, allowed)
}

// fetch clones one submodule into its directory of the repository checked out at dir, at the commit the
// repository records, and returns that commit and what its tree holds.
func (s *submodules) fetch(ctx context.Context, sub submodule, dir string) (string, *treeContent, error) {
	failed := func(reason string) (string, *treeContent, error) {
		return "", nil, submoduleErrorf("Submodule `%s` (`%s`) could not be cloned: %s.", sub.shown, sub.address.name(), reason)
	}
	dest, err := emptyDirectory(dir, sub.path)
	if err != nil {
		return failed("its directory in the repository cannot be used")
	}
	remote := gitRemote{}
	if sub.address.host == s.home.host {
		token, err := s.submoduleToken(ctx, sub.address.host, sub.address.repo)
		if errors.Is(err, executor.ErrSubmoduleRefused) {
			return "", nil, submoduleErrorf("Submodule `%s` (`%s`) cannot be read through this repository's connection. "+
				"Install or grant the connection on that repository, or make it available to this project.", sub.shown, sub.address.name())
		}
		if err != nil {
			return "", nil, fmt.Errorf("cloning submodule %s: %w", sub.shown, err)
		}
		remote = gitRemote{host: sub.address.host, username: token.Username, token: token.Token}
	}
	_, _ = fmt.Fprintf(s.out, "Cloning submodule %s (%s at %s)\n", sub.shown, sub.address.name(), sub.commit)
	format := "sha1"
	if len(sub.commit) == 64 {
		format = "sha256"
	}
	if _, err := s.localGit(ctx, dest, "init", "-q", "--template=", "--object-format="+format); err != nil {
		return "", nil, fmt.Errorf("preparing submodule %s: %w", sub.shown, err)
	}
	// What Git says can quote an address, so it is read here and never passed on.
	stderr, err := s.fetchGit(ctx, remote, dest, dest, io.Discard, "fetch", "-q", "--depth", "1", "--no-tags", "--", sub.address.url(), sub.commit)
	if limited, ok := errors.AsType[checkoutLimitError](err); ok {
		return "", nil, limited
	}
	if ctx.Err() != nil {
		return "", nil, ctx.Err()
	}
	if err != nil {
		switch {
		case strings.Contains(stderr, "unadvertised object"):
			return failed("the host refuses a fetch by commit")
		case strings.Contains(stderr, "not our ref"), strings.Contains(stderr, "did not contain"):
			return failed("its repository does not have the commit " + sub.commit)
		}
		return failed("the repository was not found or cannot be read")
	}
	// The recorded ID names a commit itself, not a tag of one.
	if commit, err := s.localGit(ctx, dest, "rev-parse", "--verify", "--quiet", "--end-of-options", sub.commit+"^{commit}"); err != nil || strings.TrimSpace(string(commit)) != sub.commit {
		return failed("its repository does not have the commit " + sub.commit)
	}
	tree, err := s.checkoutTree(ctx, dest, sub.shown, "--detach", sub.commit)
	if errors.Is(err, errLinkedGitmodules) {
		return failed(err.Error())
	}
	return sub.commit, tree, err
}

// emptyDirectory is the directory a checkout made for the submodule at p of the repository at dir. It
// fails when anything on the way is not a directory, a symbolic link included, or when it holds
// something.
func emptyDirectory(dir, p string) (string, error) {
	at := dir
	for part := range strings.SplitSeq(p, "/") {
		at = filepath.Join(at, part)
		if info, err := os.Lstat(at); err != nil || !info.IsDir() {
			return "", errors.Join(err, errors.New("not a directory"))
		}
	}
	held, err := os.ReadDir(at)
	if err == nil && len(held) != 0 {
		err = errors.New("the directory is not empty")
	}
	return at, err
}
