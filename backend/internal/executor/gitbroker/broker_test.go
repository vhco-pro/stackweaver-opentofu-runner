// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package gitbroker

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

type fakeAsker struct {
	mu      sync.Mutex
	calls   []runnercontract.GitCredentialRequest
	answers map[string]runnercontract.GitCredentialAnswer
}

func (f *fakeAsker) GitCredential(_ context.Context, req runnercontract.GitCredentialRequest) (runnercontract.GitCredentialAnswer, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, req)
	a, ok := f.answers[req.Protocol+"://"+req.Host+"/"+req.Path]
	if !ok {
		return runnercontract.GitCredentialAnswer{Reason: runnercontract.GitCredentialNoGrant}, false, nil
	}
	return a, true, nil
}

type testLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *testLog) appendLine(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.WriteString(line + "\n")
}

func (l *testLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func startTestServer(t *testing.T, asker Asker, opts ...Option) (*Server, *testLog) {
	t.Helper()
	var log testLog
	s, err := Start(t.Context(), t.TempDir(), asker, log.appendLine, append([]Option{WithRoot(os.Getpid())}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, &log
}

func credentialHelper(t *testing.T, s *Server, input string) string {
	t.Helper()
	t.Setenv(EnvSocket, s.SocketPath())
	var out bytes.Buffer
	if code := CredentialMain([]string{"get"}, strings.NewReader(input), &out); code != 0 {
		t.Fatalf("CredentialMain exited %d", code)
	}
	return out.String()
}

// AC-03, AC-09: each Git request is asked of the API, with no cache, and answered in git's format.
func TestCredentialHelperAsksEveryTime(t *testing.T) {
	asker := &fakeAsker{answers: map[string]runnercontract.GitCredentialAnswer{
		"https://git.example.com/acme/modules.git": {Name: "corp", Username: "git", Password: "canary-token-123"},
	}}
	s, log := startTestServer(t, asker)
	in := "protocol=https\nhost=git.example.com\npath=acme/modules.git\n\n"
	for range 2 {
		if out := credentialHelper(t, s, in); out != "username=git\npassword=canary-token-123\n" {
			t.Fatalf("helper printed %q", out)
		}
	}
	if len(asker.calls) != 2 {
		t.Fatalf("the API was asked %d times for two fetches, want 2 (no cache)", len(asker.calls))
	}
	if out := credentialHelper(t, s, "protocol=https\nhost=other.example.com\npath=acme/x\n\n"); out != "" {
		t.Fatalf("an ungranted repository got %q", out)
	}
	if out := credentialHelper(t, s, "protocol=http\nhost=git.example.com\npath=acme/modules.git\n\n"); out != "" {
		t.Fatalf("plain http got %q", out)
	}
	logged := log.String()
	if !strings.Contains(logged, `Git credential "corp" used for git.example.com/acme/modules.git`) ||
		!strings.Contains(logged, "No Git credential is granted for other.example.com/acme/x") {
		t.Fatalf("log lines missing:\n%s", logged)
	}
	if strings.Contains(logged, "canary-token-123") {
		t.Fatal("a secret reached the log")
	}
}

// sharedAsker answers no-grant with a reason and no credential, as the API does for a launcher that
// runs several in-process jobs at once.
type sharedAsker struct{}

func (sharedAsker) GitCredential(context.Context, runnercontract.GitCredentialRequest) (runnercontract.GitCredentialAnswer, bool, error) {
	return runnercontract.GitCredentialAnswer{
		Reason: runnercontract.GitCredentialLauncherShared,
		Detail: "this launcher runs several in-process jobs at once",
	}, false, nil
}

// AC-18: a no-grant answer with a reason and no credential name logs the reason after the repository.
func TestNoGrantLineCarriesTheReason(t *testing.T) {
	s, log := startTestServer(t, sharedAsker{})
	if out := credentialHelper(t, s, "protocol=https\nhost=git.example.com\npath=acme/x\n\n"); out != "" {
		t.Fatalf("a shared launcher's job got %q", out)
	}
	want := "No Git credential is granted for git.example.com/acme/x: this launcher runs several in-process jobs at once\n"
	if got := log.String(); got != want {
		t.Fatalf("logged %q, want %q", got, want)
	}
}

// AC-08: every secret the broker served is scrubbed from output.
func TestScrubRemovesServedSecrets(t *testing.T) {
	asker := &fakeAsker{answers: map[string]runnercontract.GitCredentialAnswer{
		"https://git.example.com/acme/a": {Name: "a", Username: "git", Password: "canary-one"},
		"ssh://git.example.com/acme/b":   {Name: "b", PrivateKey: "-----BEGIN KEY-----\ncanary-two\n-----END KEY-----\n"},
	}}
	s, _ := startTestServer(t, asker)
	credentialHelper(t, s, "protocol=https\nhost=git.example.com\npath=acme/a\n\n")
	if _, _, err := s.ask(t.Context(), runnercontract.GitCredentialRequest{Protocol: "ssh", Host: "git.example.com", Path: "acme/b"}); err != nil {
		t.Fatal(err)
	}
	out := string(s.Scrub([]byte("fatal: https://git:canary-one@git.example.com failed\nkey canary-two")))
	if strings.Contains(out, "canary-one") || strings.Contains(out, "canary-two") || !strings.Contains(out, "***") {
		t.Fatalf("scrubbed output still carries a secret: %q", out)
	}
}

// AC-15: after Close the socket refuses connections and nothing is answered.
func TestBrokerRefusesAfterClose(t *testing.T) {
	asker := &fakeAsker{answers: map[string]runnercontract.GitCredentialAnswer{
		"https://git.example.com/acme/a": {Name: "a", Username: "git", Password: "p"},
	}}
	s, _ := startTestServer(t, asker)
	path := s.SocketPath()
	s.Close()
	t.Setenv(EnvSocket, path)
	var out bytes.Buffer
	CredentialMain([]string{"get"}, strings.NewReader("protocol=https\nhost=git.example.com\npath=acme/a\n\n"), &out)
	if out.Len() != 0 || len(asker.calls) != 0 {
		t.Fatalf("a closed broker answered %q (%d calls)", out.String(), len(asker.calls))
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the socket file survived Close")
	}
}

// AC-16: a process that does not descend from the broker's root is refused.
func TestBrokerRefusesANonDescendant(t *testing.T) {
	sleeper := exec.CommandContext(t.Context(), "sleep", "30")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })
	asker := &fakeAsker{answers: map[string]runnercontract.GitCredentialAnswer{
		"https://git.example.com/acme/a": {Name: "a", Username: "git", Password: "p"},
	}}
	// The root is another process: this test process is not its descendant, as a concurrent job's
	// helper is not a descendant of this job's executor.
	s, log := startTestServer(t, asker, WithRoot(sleeper.Process.Pid))
	if out := credentialHelper(t, s, "protocol=https\nhost=git.example.com\npath=acme/a\n\n"); out != "" {
		t.Fatalf("a non-descendant got %q", out)
	}
	if len(asker.calls) != 0 {
		t.Fatal("the API was asked for a non-descendant")
	}
	if logged := log.String(); !strings.Contains(logged, "refused a connection") {
		t.Fatalf("no refusal logged:\n%s", logged)
	}
}

// The environment points Git at the broker and resets every helper the image could carry.
func TestServerEnvironment(t *testing.T) {
	s, _ := startTestServer(t, &fakeAsker{})
	env := strings.Join(s.Env("/usr/local/bin/stackweaver-launcher"), "\n")
	for _, want := range []string{
		"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=", "GIT_SSH_VARIANT=ssh",
		"GIT_SSH_COMMAND='/usr/local/bin/stackweaver-launcher' git-ssh", EnvSocket + "=" + s.SocketPath(),
	} {
		if !strings.Contains(env, want) {
			t.Errorf("environment lacks %q:\n%s", want, env)
		}
	}
	cfg, err := os.ReadFile(s.Dir() + "/gitconfig")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"helper = \n", "helper = !'/usr/local/bin/stackweaver-launcher' git-credential", "useHttpPath = true"} {
		if !strings.Contains(string(cfg), want) {
			t.Errorf("gitconfig lacks %q:\n%s", want, cfg)
		}
	}
	info, err := os.Stat(s.Dir())
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("broker directory mode %v, %v; want 0700", info.Mode().Perm(), err)
	}
}

// AC-04: git-ssh serves only fetches, and reports a missing SSH client in words.
func TestSSHWrapperRefusesPushAndReportsMissingClient(t *testing.T) {
	asker := &fakeAsker{}
	s, _ := startTestServer(t, asker)
	t.Setenv(EnvSocket, s.SocketPath())
	var stderr bytes.Buffer
	if code := sshMain([]string{"git@git.example.com", "git-receive-pack 'acme/repo.git'"}, &stderr, "ssh"); code == 0 || !strings.Contains(stderr.String(), "only fetches") {
		t.Fatalf("receive-pack: code %d, %q", code, stderr.String())
	}
	if len(asker.calls) != 0 {
		t.Fatal("a push asked the API for a credential")
	}
	stderr.Reset()
	if code := sshMain([]string{"-p", "2222", "git@git.example.com", "git-upload-pack 'acme/repo.git'"}, &stderr, "/nonexistent/ssh"); code == 0 || !strings.Contains(stderr.String(), "no SSH client") {
		t.Fatalf("missing client: code %d, %q", code, stderr.String())
	}
	if len(asker.calls) != 1 || asker.calls[0].Host != "git.example.com:2222" || asker.calls[0].Path != "acme/repo.git" || asker.calls[0].Protocol != "ssh" {
		t.Fatalf("ssh request = %+v", asker.calls)
	}
}

func TestParseSSHArgs(t *testing.T) {
	cases := []struct {
		args             []string
		host, path, port string
		ok               bool
	}{
		{[]string{"git@github.com", "git-upload-pack 'acme/repo.git'"}, "github.com", "acme/repo.git", "", true},
		{[]string{"-o", "SendEnv=GIT_PROTOCOL", "-p", "2222", "git@git.example.com", "git-upload-pack '/group/repo'"}, "git.example.com", "group/repo", "2222", true},
		{[]string{"-4", "github.com", "git-upload-pack 'a/b'"}, "github.com", "a/b", "", true},
		{[]string{"github.com", "git-receive-pack 'a/b'"}, "", "", "", false},
		{[]string{"github.com", "git-upload-pack 'a/b'; rm -rf /"}, "", "", "", false},
		{[]string{"-oProxyCommand=evil", "github.com", "git-upload-pack 'a/b'"}, "", "", "", false},
		{[]string{"github.com"}, "", "", "", false},
	}
	for _, tc := range cases {
		got, err := parseSSHArgs(tc.args)
		if (err == nil) != tc.ok {
			t.Errorf("parseSSHArgs(%q) error %v, want ok=%v", tc.args, err, tc.ok)
			continue
		}
		if tc.ok && (got.host != tc.host || got.path != tc.path || got.port != tc.port) {
			t.Errorf("parseSSHArgs(%q) = %+v", tc.args, got)
		}
	}
}

// TestMain lets a test run the credential helper or the git-ssh wrapper as a separate process: with
// GITBROKER_TEST_HELPER set, the test binary is that helper; with GITBROKER_TEST_SSH_ARGS, git-ssh.
func TestMain(m *testing.M) {
	if os.Getenv("GITBROKER_TEST_HELPER") == "1" {
		os.Exit(CredentialMain([]string{"get"}, os.Stdin, os.Stdout))
	}
	if args := os.Getenv("GITBROKER_TEST_SSH_ARGS"); args != "" {
		os.Exit(SSHMain(strings.Split(args, "\x1f")))
	}
	os.Exit(m.Run())
}

// helperProcess runs the credential helper as a child of this test process and returns what it printed.
func helperProcess(t *testing.T, s *Server, input string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^$") //nolint:gosec // G204: the test binary itself
	cmd.Env = append(os.Environ(), "GITBROKER_TEST_HELPER=1", EnvSocket+"="+s.SocketPath())
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper process: %v", err)
	}
	return string(out)
}

// AC-16: until the run's init has started the broker answers nobody.
func TestBrokerRefusesUntilInitStarts(t *testing.T) {
	asker := &fakeAsker{answers: map[string]runnercontract.GitCredentialAnswer{
		"https://git.example.com/acme/a": {Name: "a", Username: "git", Password: "p"},
	}}
	var log testLog
	s, err := Start(t.Context(), t.TempDir(), asker, log.appendLine)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	in := "protocol=https\nhost=git.example.com\npath=acme/a\n\n"
	if out := helperProcess(t, s, in); out != "" || len(asker.calls) != 0 {
		t.Fatalf("before init started the helper got %q (%d calls)", out, len(asker.calls))
	}
	if logged := log.String(); !strings.Contains(logged, "init has not started") {
		t.Fatalf("no refusal logged: %q", logged)
	}
	s.SetRoot(os.Getpid()) // this test process plays init; its child helper now descends from it
	if out := helperProcess(t, s, in); out != "username=git\npassword=p\n" {
		t.Fatalf("a descendant of init got %q", out)
	}
}

// AC-16: on the in-process driver several jobs share the launcher process. A helper that is a sibling
// of this run's init, a child of the same parent, is refused.
func TestBrokerRefusesASiblingOfInit(t *testing.T) {
	initProc := exec.CommandContext(t.Context(), "sleep", "30") // init: a child of this test process
	if err := initProc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = initProc.Process.Kill(); _ = initProc.Wait() })
	asker := &fakeAsker{answers: map[string]runnercontract.GitCredentialAnswer{
		"https://git.example.com/acme/a": {Name: "a", Username: "git", Password: "p"},
	}}
	s, _ := startTestServer(t, asker, WithRoot(initProc.Process.Pid))
	// The helper is another child of this test process: a sibling of init, as another job's helper
	// is under one launcher.
	if out := helperProcess(t, s, "protocol=https\nhost=git.example.com\npath=acme/a\n\n"); out != "" || len(asker.calls) != 0 {
		t.Fatalf("a sibling of init got %q (%d calls)", out, len(asker.calls))
	}
}
