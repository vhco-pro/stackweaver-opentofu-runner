// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package gitbroker

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// fakeSSH stands in for OpenSSH. It closes every descriptor it inherits above stderr, as ssh does,
// then records the identities the agent it was named offers, the known hosts and the public key it
// was named, and whether it can read its parent's descriptors. It writes the agent socket's path to
// $OUT.sock and waits for $OUT.go before it exits, so a test can try the socket while it lives.
const fakeSSH = `#!/bin/sh
for fd in 3 4 5 6 7 8 9; do eval "exec $fd>&-"; done
agent=""; hosts=""; pub=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) case "$2" in
          UserKnownHostsFile=*) hosts=${2#UserKnownHostsFile=} ;;
          IdentityAgent=*) agent=${2#IdentityAgent=} ;;
          IdentityFile=*) pub=${2#IdentityFile=} ;;
        esac; shift ;;
  esac
  shift
done
{
  echo "AGENT"; SSH_AUTH_SOCK=$agent ssh-add -L
  echo "PUB"; cat "$pub"
  echo "HOSTS"; cat "$hosts"
  echo "PARENT"; ls /proc/$PPID/fd >/dev/null 2>&1 && echo readable || echo unreadable
  echo "STATUS-OWNER $(stat -c %u /proc/$PPID/status)"
} >"$OUT" 2>&1
echo "$agent" >"$OUT.sock"
i=0; while [ ! -e "$OUT.go" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
`

func testSSHKey(t *testing.T) (string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "canary")
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

type sshRun struct {
	out    string
	stderr bytes.Buffer
	done   chan error
}

// startGitSSH runs git-ssh as a child of this test process, with the fake ssh first on PATH, so it
// makes itself non-dumpable without affecting the test process.
func startGitSSH(t *testing.T, privateKey string) *sshRun {
	t.Helper()
	if _, err := exec.LookPath("ssh-add"); err != nil {
		t.Skip("no ssh-add on this host")
	}
	asker := &fakeAsker{answers: map[string]runnercontract.GitCredentialAnswer{
		"ssh://git.example.com:2222/acme/repo.git": {
			Name: "deploy", PrivateKey: privateKey,
			KnownHosts: "[git.example.com]:2222 ssh-ed25519 AAAAcanaryhost",
		},
	}}
	s, _ := startTestServer(t, asker)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(fakeSSH), 0o700); err != nil { //nolint:gosec // G306: the fake ssh must be executable
		t.Fatal(err)
	}
	r := &sshRun{out: filepath.Join(dir, "out"), done: make(chan error, 1)}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^$") //nolint:gosec // G204: the test binary itself
	cmd.Env = append(os.Environ(),
		"GITBROKER_TEST_SSH_ARGS="+strings.Join([]string{"-p", "2222", "git@git.example.com", "git-upload-pack 'acme/repo.git'"}, "\x1f"),
		EnvSocket+"="+s.SocketPath(), "OUT="+r.out, "PATH="+dir+":"+os.Getenv("PATH"))
	cmd.Stderr = &r.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { r.done <- cmd.Wait() }()
	return r
}

// socket waits for the fake ssh to report the agent socket it was named.
func (r *sshRun) socket(t *testing.T) string {
	t.Helper()
	for range 100 {
		if b, err := os.ReadFile(r.out + ".sock"); err == nil && len(b) > 0 { //nolint:gosec // G304: the test's own temporary file
			return strings.TrimSpace(string(b))
		}
		select {
		case err := <-r.done:
			t.Fatalf("git-ssh exited before reporting its socket: %v: %s", err, r.stderr.String())
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("the fake ssh did not report its socket")
	return ""
}

func (r *sshRun) finish(t *testing.T) string {
	t.Helper()
	if err := os.WriteFile(r.out+".go", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-r.done; err != nil {
		t.Fatalf("git-ssh: %v: %s", err, r.stderr.String())
	}
	got, err := os.ReadFile(r.out) //nolint:gosec // G304: the test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	return string(got)
}

// AC-04: ssh, after it closes inherited descriptors, gets the served key through the agent and the
// known hosts by path, and the private key is written nowhere.
func TestSSHWrapperServesKeyAndKnownHostsToSSH(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), strings.Repeat("x", 120))
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	priv, pub := testSSHKey(t)
	r := startGitSSH(t, priv)
	sock := r.socket(t)
	got := r.finish(t)
	for _, want := range []string{pub, "[git.example.com]:2222 ssh-ed25519 AAAAcanaryhost", "github.com ssh-ed25519"} {
		if !strings.Contains(got, want) {
			t.Fatalf("ssh saw %q, missing %q", got, want)
		}
	}
	if strings.Contains(got, "PRIVATE KEY") {
		t.Fatal("ssh could read the private key from a file")
	}
	if _, err := os.Stat(filepath.Dir(sock)); !os.IsNotExist(err) {
		t.Fatalf("git-ssh left its directory behind: %v", err)
	}
}

// AC-16: the agent answers only git-ssh's own ssh; this test process, its parent, is refused.
func TestSSHAgentServesOnlyItsChild(t *testing.T) {
	priv, pub := testSSHKey(t)
	r := startGitSSH(t, priv)
	sock := r.socket(t)
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "unix", sock)
	if err == nil {
		keys, listErr := agent.NewClient(conn).List()
		_ = conn.Close()
		if listErr == nil {
			t.Fatalf("a process outside git-ssh's descendants listed %d keys", len(keys))
		}
	}
	if got := r.finish(t); !strings.Contains(got, pub) {
		t.Fatalf("git-ssh's own ssh was refused: %q", got)
	}
}

// AC-16: git-ssh is non-dumpable while ssh runs: the kernel changes its /proc/<pid>/status owner,
// and even its own child cannot open its descriptors under /proc.
func TestSSHWrapperIsNotDumpable(t *testing.T) {
	priv, _ := testSSHKey(t)
	r := startGitSSH(t, priv)
	r.socket(t)
	got := r.finish(t)
	if !strings.Contains(got, "PARENT\nunreadable") {
		t.Fatalf("ssh could read git-ssh's descriptors: %q", got)
	}
	// The kernel reports an overflow UID if its chosen owner has no mapping in this namespace.
	if uid := os.Geteuid(); uid != 0 {
		_, statusOwner, _ := strings.Cut(got, "\nSTATUS-OWNER ")
		owner, err := strconv.Atoi(strings.TrimSpace(statusOwner))
		if err != nil {
			t.Fatalf("could not read git-ssh's /proc status owner: %v", err)
		}
		if owner == uid {
			t.Fatalf("git-ssh still owns its /proc status as UID %d", uid)
		}
	}
}
