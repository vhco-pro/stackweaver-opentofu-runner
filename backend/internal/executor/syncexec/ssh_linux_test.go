// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package syncexec

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/runenv"
	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/unix"
)

// closingSSH stands in for OpenSSH: it closes every descriptor it inherits before it reads its options,
// as ssh does. It records what the options lead to and whether it can read the key holder's descriptors.
const closingSSH = `#!/bin/sh
for fd in 3 4 5 6 7 8 9; do eval "exec $fd>&-"; done
echo "$@" >"%[1]s"
while [ $# -gt 0 ]; do
  case "$2" in
    UserKnownHostsFile=*) hosts=${2#UserKnownHostsFile=} ;;
    IdentityAgent=*) agent=${2#IdentityAgent=} ;;
    IdentityFile=*) pub=${2#IdentityFile=} ;;
  esac
  shift
done
{ printf 'SOCKET %%s\n' "$agent"; echo AGENT; SSH_AUTH_SOCK=$agent ssh-add -L; echo PUB; cat "$pub"; echo HOSTS; cat "$hosts"
  ls /proc/%[2]d/fd >/dev/null 2>&1 && echo HOLDER-READABLE || echo HOLDER-CLOSED; } >>"%[1]s" 2>&1
exit 255
`

// closed makes this process non-dumpable for a test, as the executor is.
func closed(t *testing.T) {
	t.Helper()
	if err := runenv.DenySameUserInspection(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0) })
}

// sshSource is a source on server under a name that only the pin leads to, with a key it accepts.
func sshSource(t *testing.T, server *gitfixture.SSH) (*runnercontract.CloneSource, string) {
	t.Helper()
	key, err := gitremote.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	server.Authorize(key.Public)
	return &runnercontract.CloneSource{
		URL: fmt.Sprintf("ssh://git@%s:%d/team/r.git", gitfixture.Name, server.Port), Branch: "main",
		SSHPrivateKey: key.Private, KnownHosts: strings.ReplaceAll(server.KnownHosts(), "127.0.0.1", gitfixture.Name),
		CheckAddress: true, PrivateHost: true,
	}, key.Public
}

func TestSSH_TheKeyReachesAnSSHThatClosesDescriptors(t *testing.T) {
	secrets := longTempDir(t)
	closed(t)
	src, public := sshSource(t, gitfixture.NewSSH(t))
	record, fake := filepath.Join(t.TempDir(), "record"), filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(fake, fmt.Appendf(nil, closingSSH, record, os.Getpid()), 0o700); err != nil { //nolint:gosec // G306: a program
		t.Fatal(err)
	}
	c, seen := newTestCloner(t, secrets)
	c.ssh, c.resolver = fake, &answers{sets: [][]string{{"127.0.0.1"}}}
	_, cloneErr := c.clone(t.Context(), src, filepath.Join(t.TempDir(), "repo"), &lockedLog{})
	if cloneErr == nil {
		t.Fatal("the clone through the stand-in ssh succeeded")
	}
	raw, err := os.ReadFile(record) //nolint:gosec // G304: the test's own record
	if err != nil {
		t.Fatalf("ssh was not run: %v (clone: %v)", err, cloneErr)
	}
	got := string(raw)
	if _, socketAndRest, ok := strings.Cut(got, "\nSOCKET "); ok {
		socket, _, _ := strings.Cut(socketAndRest, "\n")
		if _, err := os.Stat(filepath.Dir(socket)); !os.IsNotExist(err) { //nolint:gosec // G703: the path the test's own ssh recorded
			t.Errorf("SSH agent directory remains after the clone: %v", err)
		}
	} else {
		t.Error("ssh did not record the agent socket")
	}
	for _, want := range []string{
		"AGENT\n" + public, "PUB\n" + public, "HOSTS\n" + hostAlias + " ssh-ed25519", "HOLDER-CLOSED",
		"-F /dev/null", "StrictHostKeyChecking=yes", "HostName=127.0.0.1", "HostKeyAlias=" + hostAlias, "ProxyCommand=none",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("ssh saw %q, missing %q", got, want)
		}
	}
	secret := strings.Split(src.SSHPrivateKey, "\n")[2]
	for _, list := range append(*seen, []string{got}) {
		if slices.ContainsFunc(list, func(s string) bool { return strings.Contains(s, secret) || strings.Contains(s, "PRIVATE KEY") }) {
			t.Errorf("the key is in an argument, the environment or what ssh can read: %v", list)
		}
	}
	src.KnownHosts = ""
	if _, err := c.clone(t.Context(), src, filepath.Join(t.TempDir(), "x"), &lockedLog{}); err == nil || !strings.Contains(err.Error(), "pinned host key") {
		t.Errorf("an SSH clone without a pinned host key = %v", err)
	}
}

func TestSSH_RealClone(t *testing.T) {
	server := gitfixture.NewSSH(t)
	repo := gitfixture.NewRepo(t, server.Root, "team/r.git")
	first := repo.Commit(map[string]*string{"main.tf": text("1")})
	repo.Commit(map[string]*string{"main.tf": text("2")})
	src, public := sshSource(t, server)
	src.Commit = first // the fallback fetch uses the key as well
	hostile := []string{"GIT_SSH_COMMAND=false", "GIT_SSH=false", "SSH_AUTH_SOCK=/nowhere", "GIT_PROXY_COMMAND=false", "ALL_PROXY=http://192.0.2.1:1"}
	got, log, _, resolver, err := pinnedClone(t, src, hostile, []string{"127.0.0.1"}, []string{"192.0.2.1"})
	if err != nil || got != first || resolver.calls != 1 {
		t.Fatalf("clone = %s, %v after %d lookups: %s", got, err, resolver.calls, log)
	}
	fail := func(class string, change func(*runnercontract.CloneSource)) {
		t.Helper()
		changed := *src
		change(&changed)
		_, _, _, _, err := pinnedClone(t, &changed, nil, []string{"127.0.0.1"})
		failure(t, err, class)
	}
	connections := server.Connections()
	fail(models.VCSErrorAddressRefused, func(s *runnercontract.CloneSource) { s.PrivateHost = false })
	if got := server.Connections(); got != connections {
		t.Errorf("%d connections to a refused address", got-connections)
	}
	fail(models.VCSErrorNotFound, func(s *runnercontract.CloneSource) { s.URL = strings.Replace(s.URL, "r.git", "missing.git", 1) })
	server.Authorize()
	fail(models.VCSErrorAuth, func(*runnercontract.CloneSource) {})
	server.Authorize(public)
	server.SetHostKeys(gitfixture.NewSigner(t))
	fail(models.VCSErrorHostKey, func(*runnercontract.CloneSource) {})
	fail(models.VCSErrorHostKey, func(s *runnercontract.CloneSource) {
		s.KnownHosts += "@revoked " + strings.ReplaceAll(server.KnownHosts(), "127.0.0.1", gitfixture.Name)
	})
}

// While a clone runs, no process outside Git's own tree gets the agent to answer, also not one that this
// process started; a cancelled clone leaves nothing.
func TestSSH_OnlyTheCloneUsesTheKey(t *testing.T) {
	// Use a short root so the test can inspect the socket inside the job directory.
	t.Setenv("TMPDIR", "/tmp")
	t.Setenv("GOTMPDIR", "/tmp") // t.TempDir prefers it to TMPDIR
	closed(t)
	server := gitfixture.NewSSH(t)
	src, _ := sshSource(t, server)
	server.Stall("listing")
	c, _ := newTestCloner(t, t.TempDir())
	c.resolver = &answers{sets: [][]string{{"127.0.0.1"}}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c.clone(ctx, src, filepath.Join(t.TempDir(), "repo"), &lockedLog{})
		done <- err
	}()
	for wait := 0; len(server.Commands()) == 0; wait++ {
		if wait == 500 {
			t.Fatal("the clone did not reach the server")
		}
		time.Sleep(10 * time.Millisecond)
	}
	sockets, err := filepath.Glob(filepath.Join(c.secretDir, "ssh-*", "agent.sock"))
	if err != nil || len(sockets) != 1 {
		t.Fatalf("agent sockets %v, %v", sockets, err)
	}
	if conn, err := (&net.Dialer{}).DialContext(t.Context(), "unix", sockets[0]); err == nil {
		if keys, err := agent.NewClient(conn).List(); err == nil {
			t.Errorf("the holder's own connection listed %d keys", len(keys))
		}
		_ = conn.Close()
	}
	add := exec.CommandContext(t.Context(), "ssh-add", "-L")
	add.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sockets[0])
	if out, err := add.CombinedOutput(); err == nil || strings.Contains(string(out), "ssh-ed25519") {
		t.Errorf("another process of the same user listed the key: %s, %v", out, err)
	}
	cancel()
	if err := <-done; err == nil {
		t.Error("the cancelled clone succeeded")
	}
	if left, err := os.ReadDir(c.secretDir); err != nil || len(left) != 0 {
		t.Errorf("left after a cancelled clone: %v, %v", left, err)
	}
}

func TestSSHComparisonRefusesChangedAndRevokedKeys(t *testing.T) {
	secrets := longTempDir(t)
	server := gitfixture.NewSSH(t)
	repo := gitfixture.NewRepo(t, server.Root, "team/r.git")
	first := repo.Commit(map[string]*string{"main.tf": text("1")})
	last := repo.Commit(map[string]*string{"main.tf": text("2")})
	src, _ := sshSource(t, server)
	cl, _ := newTestCloner(t, secrets)
	cl.resolver = &answers{sets: [][]string{{"127.0.0.1"}}}
	arts := &runnercontract.WorkItemArtifacts{Clone: src, Comparison: &runnercontract.ComparisonRequest{BaseCommit: first, HeadCommit: last}}
	compare := func() *runnercontract.ComparisonReport {
		return cl.compare(t.Context(), src, arts.Comparison, t.TempDir(), newSyncMask(arts))
	}
	if got := compare(); got.Result != "complete" || !slices.Equal(got.Paths, []string{"main.tf"}) {
		t.Fatalf("comparison with the pinned SSH key: %+v", got)
	}
	trusted := src.KnownHosts
	server.SetHostKeys(gitfixture.NewSigner(t))
	assertRejected := func() {
		t.Helper()
		before := len(server.Commands())
		if got := compare(); got.Reason != models.VCSErrorHostKey || len(server.Commands()) != before {
			t.Fatalf("comparison with untrusted SSH key: %+v", got)
		}
	}
	assertRejected()
	src.KnownHosts = trusted + "@revoked " + strings.ReplaceAll(server.KnownHosts(), "127.0.0.1", gitfixture.Name)
	assertRejected()
}
