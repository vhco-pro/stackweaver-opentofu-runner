// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package gitbroker gives tofu init a git credential for each private module repository it fetches
// (#1384). The executor runs a Server on a unix socket in its secret directory for the length of
// init. Git calls the launcher binary as its credential helper (git-credential) and SSH command
// (git-ssh); those ask the socket, the Server asks the API with the job token, and the answer goes
// to Git alone. Nothing is cached, put in the environment or written to a file Git keeps.
package gitbroker

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// EnvSocket names the broker's socket for the helper modes.
const EnvSocket = "STACKWEAVER_GIT_BROKER_SOCKET"

//go:embed known_hosts
var pinnedKnownHosts string

// PinnedKnownHosts is the host keys of github.com, gitlab.com, bitbucket.org and ssh.dev.azure.com,
// as their providers publish them. Any other SSH host needs keys from its credential.
func PinnedKnownHosts() string { return pinnedKnownHosts }

// Asker asks the API for the credential of one repository fetch; the executor client is one.
type Asker interface {
	GitCredential(ctx context.Context, req runnercontract.GitCredentialRequest) (runnercontract.GitCredentialAnswer, bool, error)
}

// Option configures a Server.
type Option func(*Server)

// WithRoot sets the process whose descendants may connect, as SetRoot does later.
func WithRoot(pid int) Option { return func(s *Server) { s.root.Store(int64(pid)) } }

// Server answers credential requests from Git's helpers while tofu init runs.
type Server struct {
	dir    string
	ln     *net.UnixListener
	asker  Asker
	logf   func(string)
	root   atomic.Int64 // the init process; 0 until known, when every connection is refused
	wg     sync.WaitGroup
	mu     sync.Mutex
	served []string
	once   sync.Once
}

// wire is one helper request and its answer on the socket.
type wire struct {
	Request runnercontract.GitCredentialRequest `json:"request"`
}

type wireAnswer struct {
	OK     bool                               `json:"ok"`
	Answer runnercontract.GitCredentialAnswer `json:"answer"`
}

// Start creates a fresh 0700 directory under parent, writes the Git configuration there and listens
// on a socket in it. logf receives one line per request; it never receives a secret.
func Start(ctx context.Context, parent string, asker Asker, logf func(string), opts ...Option) (*Server, error) {
	dir, err := os.MkdirTemp(parent, "gb-")
	if err != nil {
		return nil, fmt.Errorf("creating the git broker directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory needs its search bit; only the owner has any access
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("restricting the git broker directory: %w", err)
	}
	// A unix socket path is limited to 108 bytes; under a long temporary root the broker falls back
	// to a private directory in /tmp.
	if len(filepath.Join(dir, "s.sock")) > 100 {
		_ = os.RemoveAll(dir)
		if dir, err = os.MkdirTemp("/tmp", "gb-"); err != nil {
			return nil, fmt.Errorf("creating the git broker directory: %w", err)
		}
	}
	s := &Server{dir: dir, asker: asker, logf: logf}
	for _, o := range opts {
		o(s)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s.sock"), Net: "unix"})
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("listening for git credential requests: %w", err)
	}
	s.ln = ln
	s.wg.Add(1)
	go s.serve(ctx)
	return s, nil
}

// SetRoot names the run's init process once it has started: only its descendants are answered. On
// the in-process driver the executor is the launcher itself, so rooting at the executor would admit
// every job of that launcher and whatever earlier jobs left running.
func (s *Server) SetRoot(pid int) { s.root.Store(int64(pid)) }

// SocketPath is the socket the helpers ask.
func (s *Server) SocketPath() string { return filepath.Join(s.dir, "s.sock") }

// Dir is the broker's directory, which holds the socket and the Git configuration.
func (s *Server) Dir() string { return s.dir }

// Env is what init's environment needs, appended after the workspace's variables so it wins. binary
// is the launcher executable Git runs as its credential helper and SSH command.
func (s *Server) Env(binary string) []string {
	cfg := filepath.Join(s.dir, "gitconfig")
	q := shellQuote(binary)
	content := "[credential]\n\thelper = \n\thelper = !" + q + " git-credential\n\tuseHttpPath = true\n"
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil && s.logf != nil {
		s.logf("Could not write the Git configuration for private module credentials: " + err.Error())
	}
	return []string{
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + cfg,
		"GIT_SSH_VARIANT=ssh",
		"GIT_SSH_COMMAND=" + q + " git-ssh",
		EnvSocket + "=" + s.SocketPath(),
	}
}

// Close stops answering, removes the socket and waits for requests in flight.
func (s *Server) Close() {
	s.once.Do(func() {
		_ = s.ln.Close()
		s.wg.Wait()
		_ = os.RemoveAll(s.dir)
	})
}

// Scrub replaces every secret the Server handed out with ***.
func (s *Server) Scrub(b []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, secret := range s.served {
		b = bytes.ReplaceAll(b, []byte(secret), []byte("***"))
	}
	return b
}

func (s *Server) remember(secrets ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range secrets {
		if v == "" {
			continue
		}
		s.served = append(s.served, v)
		// A key is matched line by line too, so a partial echo is scrubbed.
		for _, line := range strings.Split(v, "\n") {
			if len(strings.TrimSpace(line)) >= 8 && !strings.HasPrefix(line, "-----") {
				s.served = append(s.served, line)
			}
		}
	}
}

func (s *Server) serve(ctx context.Context) {
	defer s.wg.Done()
	for {
		conn, err := s.ln.AcceptUnix()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { _ = conn.Close() }()
			s.handle(ctx, conn)
		}()
	}
}

func (s *Server) handle(ctx context.Context, conn *net.UnixConn) {
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	root := int(s.root.Load())
	if root <= 0 {
		s.log("The Git credential broker refused a connection: the run's init has not started")
		return
	}
	if err := descendsFrom(conn, root); err != nil {
		s.log("The Git credential broker refused a connection: " + err.Error())
		return
	}
	var w wire
	if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&w); err != nil {
		return
	}
	answer, ok, err := s.ask(ctx, w.Request)
	if err != nil {
		s.log("Could not ask for a Git credential for " + w.Request.Host + "/" + w.Request.Path + ": " + err.Error())
	}
	if err := json.NewEncoder(conn).Encode(wireAnswer{OK: ok, Answer: answer}); err != nil {
		s.log("Could not answer Git's credential request for " + w.Request.Host + "/" + w.Request.Path)
	}
}

// ask asks the API, remembers what it served and logs one line without a secret.
func (s *Server) ask(ctx context.Context, req runnercontract.GitCredentialRequest) (runnercontract.GitCredentialAnswer, bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	answer, ok, err := s.asker.GitCredential(ctx, req)
	if err != nil {
		return runnercontract.GitCredentialAnswer{}, false, err
	}
	where := req.Host + "/" + req.Path
	if !ok {
		line := "No Git credential is granted for " + where
		switch {
		case answer.Reason == runnercontract.GitCredentialWindowClosed:
			line = "No Git credential for " + where + ": the credential window of this run is closed"
		case answer.Detail != "" && answer.Name != "":
			line += " (" + answer.Name + ": " + answer.Detail + ")"
		case answer.Detail != "":
			line += ": " + answer.Detail
		}
		s.log(line)
		return answer, false, nil
	}
	s.remember(answer.Password, answer.PrivateKey)
	s.log(fmt.Sprintf("Git credential %q used for %s", answer.Name, where))
	return answer, true, nil
}

func (s *Server) log(line string) {
	if s.logf != nil {
		s.logf(line)
	}
}

// request asks the socket named by EnvSocket; a missing or refusing broker is no credential.
func request(req runnercontract.GitCredentialRequest) (runnercontract.GitCredentialAnswer, bool) {
	path := os.Getenv(EnvSocket)
	if path == "" {
		return runnercontract.GitCredentialAnswer{}, false
	}
	dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "unix", path) //nolint:gosec // G704: a local unix socket the executor named, not a network address
	if err != nil {
		return runnercontract.GitCredentialAnswer{}, false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	if err := json.NewEncoder(conn).Encode(wire{Request: req}); err != nil {
		return runnercontract.GitCredentialAnswer{}, false
	}
	var a wireAnswer
	if err := json.NewDecoder(conn).Decode(&a); err != nil {
		return runnercontract.GitCredentialAnswer{}, false
	}
	return a.Answer, a.OK
}

// shellQuote quotes s for the shell Git runs helper and SSH commands with.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var errNotDescendant = errors.New("the peer does not descend from this run's init process")
