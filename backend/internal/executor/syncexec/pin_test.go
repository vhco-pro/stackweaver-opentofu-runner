// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"context"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
)

// answers is a resolver whose answers follow one another, the last one repeating.
type answers struct {
	sets  [][]string
	calls int
}

func (a *answers) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	a.calls++
	var out []netip.Addr
	for _, s := range a.sets[min(a.calls, len(a.sets))-1] {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

// lockedLog takes Git's two outputs, which arrive at the same time.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.buf.String() }

func text(s string) *string { return &s }

// pinnedClone clones src with a resolver double and reports the result, Git's arguments and DNS lookups.
func pinnedClone(t *testing.T, src *runnercontract.CloneSource, env []string, sets ...[]string) (string, string, [][]string, *answers, error) {
	t.Helper()
	c, seen := newTestCloner(t, t.TempDir(), env...)
	resolver := &answers{sets: sets}
	c.resolver = resolver
	var out lockedLog
	commit, err := c.clone(t.Context(), src, filepath.Join(t.TempDir(), "repo"), &out)
	left, readErr := os.ReadDir(c.secretDir)
	if readErr != nil || len(left) != 0 {
		t.Errorf("left in the secret directory: %v, %v", left, readErr)
	}
	return commit, out.String(), *seen, resolver, err
}

func failure(t *testing.T, err error, class string) {
	t.Helper()
	if err == nil || gitremote.Class(err) != class || err.Error() != gitremote.Sentence(class) {
		t.Errorf("error %v, want the sentence of %q", err, class)
	}
}

func TestAClonesAddressIsJudgedOnceAndPinned(t *testing.T) {
	server := gitfixture.NewHTTPS(t)
	server.Protect("deploy", "the-token")
	commit := gitfixture.NewRepo(t, server.Root, "team/r.git").Commit(map[string]*string{"main.tf": text("x")})
	source := func() *runnercontract.CloneSource {
		return &runnercontract.CloneSource{
			// The name is in no DNS: only the pin leads to the fixture.
			URL: "https://" + gitfixture.Name + ":" + strconv.Itoa(server.Port) + "/team/r.git", Branch: "main",
			Username: "deploy", Token: "the-token", CheckAddress: true, PrivateHost: true, CACertificate: server.CA,
		}
	}
	got, _, _, resolver, err := pinnedClone(t, source(), nil, []string{"127.0.0.1"}, []string{"192.0.2.1"})
	if err != nil || got != commit || resolver.calls != 1 {
		t.Fatalf("clone = %s, %v after %d lookups, want %s after one", got, err, resolver.calls, commit)
	}
	// What the job's environment holds beside the operator's settings changes nothing.
	config := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(config, []byte("[url \"https://192.0.2.1/\"]\n\tinsteadOf = https://\n[credential]\n\thelper = !false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hostile := []string{
		"GIT_CONFIG_GLOBAL=" + config, "GIT_CONFIG_SYSTEM=" + config, "GIT_SSL_NO_VERIFY=1", "GIT_ALLOW_PROTOCOL=ext:file:http",
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.curloptResolve", "GIT_CONFIG_VALUE_0=" + gitfixture.Name + ":443:192.0.2.1",
	}
	if got, _, _, _, err := pinnedClone(t, source(), hostile, []string{"127.0.0.1"}); err != nil || got != commit {
		t.Fatalf("clone in a hostile environment = %s, %v", got, err)
	}

	before := len(server.Requests())
	for name, answer := range map[string][]string{"private": {"127.0.0.1"}, "mixed": {"192.31.196.7", "127.0.0.1"}, "metadata": {"169.254.169.254"}} {
		src := source()
		src.PrivateHost = false
		_, _, seen, _, err := pinnedClone(t, src, nil, answer)
		failure(t, err, models.VCSErrorAddressRefused)
		if len(seen) != 0 {
			t.Errorf("%s: Git was started: %q", name, seen)
		}
	}
	for _, url := range []string{"https://[::1]/r.git", "https://127.1/r.git", "ext::sh -c id"} {
		src := source()
		src.URL = url
		if _, _, seen, _, err := pinnedClone(t, src, nil, []string{"127.0.0.1"}); err == nil || len(seen) != 0 {
			t.Errorf("%s: %v, Git ran %q", url, err, seen)
		}
	}
	if got := len(server.Requests()); got != before {
		t.Errorf("%d requests for refused addresses", got-before)
	}
}

func TestAFailedCloneSaysOnlyItsClass(t *testing.T) {
	server, other := gitfixture.NewHTTPS(t), gitfixture.NewHTTPS(t)
	server.Protect("git", "right")
	gitfixture.NewRepo(t, server.Root, "r.git").Commit(map[string]*string{"a": text("x")})
	clone := func(repository, token, ca string) error {
		_, log, _, _, err := pinnedClone(t, &runnercontract.CloneSource{
			URL: server.Address + "/" + repository, Branch: "main", Username: "git", Token: token,
			CheckAddress: true, PrivateHost: true, CACertificate: ca,
		}, nil, nil)
		if log == "" && err != nil {
			t.Errorf("the log does not hold Git's own output: %q %v", log, err)
		}
		return err
	}
	if err := clone("r.git", "right", server.CA); err != nil {
		t.Fatal(err)
	}
	failure(t, clone("r.git", "wrong", server.CA), models.VCSErrorAuth)
	failure(t, clone("missing.git", "right", server.CA), models.VCSErrorNotFound)
	failure(t, clone("r.git", "right", ""), models.VCSErrorCertificate)
	failure(t, clone("r.git", "right", other.CA), models.VCSErrorCertificate)
	server.Before(func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, other.Address+r.URL.Path+"?"+r.URL.RawQuery, http.StatusMovedPermanently) //nolint:gosec // the second test server must receive no redirected request
		return true
	})
	failure(t, clone("r.git", "right", server.CA+other.CA), models.VCSErrorServer)
	if got := other.Requests(); len(got) != 0 {
		t.Errorf("the redirect's target got %+v", got)
	}
	for status, class := range map[int]string{http.StatusTooManyRequests: models.VCSErrorRateLimited, http.StatusBadGateway: models.VCSErrorServer} {
		server.Before(func(w http.ResponseWriter, _ *http.Request) bool {
			http.Error(w, "right, said the server", status)
			return true
		})
		err := clone("r.git", "right", server.CA)
		failure(t, err, class)
		if strings.Contains(err.Error(), "said the server") {
			t.Errorf("the reason holds the server's words: %v", err)
		}
	}
	if err := remoteFailure("remote: Host key verification failed\nfatal: x"); gitremote.Class(err) != models.VCSErrorServer {
		t.Errorf("the server's words decided the class: %v", gitremote.Class(err))
	}
}

func TestGenericGitTagCaptureUsesTheObservedCommit(t *testing.T) {
	server := gitfixture.NewHTTPS(t)
	repo := gitfixture.NewRepo(t, server.Root, "team/infra/network.git")
	observed := repo.Commit(map[string]*string{"main.tf": text("observed")})
	repo.Git("tag", "-a", "v1.0.0", "-m", "original")
	repo.Commit(map[string]*string{"main.tf": text("moved")})
	repo.Git("push", "origin", "refs/tags/v1.0.0")
	repo.Git("tag", "-f", "v1.0.0")
	repo.Git("branch", "v1.0.0")
	repo.Git("push", "--force", "origin", "refs/tags/v1.0.0", "refs/heads/v1.0.0")
	source := &runnercontract.CloneSource{
		URL:    "https://" + gitfixture.Name + ":" + strconv.Itoa(server.Port) + "/team/infra/network.git",
		Branch: "v1.0.0", FetchRef: "refs/tags/v1.0.0", Commit: observed, CheckAddress: true,
		PrivateHost: true, CACertificate: server.CA,
	}
	got, _, _, _, err := pinnedClone(t, source, nil, []string{"127.0.0.1"})
	if err != nil || got != observed {
		t.Fatalf("capture = %s, %v with a same-name branch and a moved tag, want %s", got, err, observed)
	}
	// The observed commit can still be fetched even after both names disappear.
	repo.Git("push", "origin", ":refs/tags/v1.0.0", ":refs/heads/v1.0.0")
	got, _, _, resolver, err := pinnedClone(t, source, nil, []string{"127.0.0.1"})
	if err != nil || got != observed || resolver.calls != 1 {
		t.Fatalf("capture = %s, %v after %d lookups, want %s after one", got, err, resolver.calls, observed)
	}
}
