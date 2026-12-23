// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor/gitbroker"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

const canary = "canary-secret-7f3a9c"

type fakeWindow struct {
	mu     sync.Mutex
	closed int
	order  []string
}

func (f *fakeWindow) GitCredential(context.Context, runnercontract.GitCredentialRequest) (runnercontract.GitCredentialAnswer, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.order = append(f.order, "ask")
	return runnercontract.GitCredentialAnswer{Name: "corp", Username: "git", Password: canary}, true, nil
}

func (f *fakeWindow) CloseGitCredentialWindow(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed++
	f.order = append(f.order, "close")
	return nil
}

func envValue(env []string, name string) string {
	v := ""
	for _, e := range env {
		if k, val, ok := strings.Cut(e, "="); ok && k == name {
			v = val // the last one wins, as for exec
		}
	}
	return v
}

// fakeInit stands in for tofu init: Git asks the broker through the helper, and init prints the
// secret back, as a careless error message would.
func fakeInit(t *testing.T, fail bool, seen *[]string) func([]string, func(int)) ([]byte, error) {
	return func(env []string, started func(int)) ([]byte, error) {
		*seen = slices.Clone(env)
		started(os.Getpid()) // the test process plays init: the helper below runs inside it
		t.Setenv(gitbroker.EnvSocket, envValue(env, gitbroker.EnvSocket))
		var out bytes.Buffer
		gitbroker.CredentialMain([]string{"get"}, strings.NewReader("protocol=https\nhost=git.example.com\npath=acme/m\n\n"), &out)
		printed := "fetched with " + out.String()
		if fail {
			return []byte(printed), errors.New("exit status 1")
		}
		return []byte(printed), nil
	}
}

// AC-08, AC-15: init gets the broker, its output loses the secret, the socket and the API window
// close before the next phase, and the plan's environment never carries the broker.
func TestInitWithGitCredentials(t *testing.T) {
	for _, fail := range []bool{false, true} {
		window := &fakeWindow{}
		var logs bytes.Buffer
		planEnv := []string{"TF_IN_AUTOMATION=1", "GIT_TERMINAL_PROMPT=1"}
		before := slices.Clone(planEnv)
		var seen []string
		out, err := initWithGitCredentials(context.Background(), window, t.TempDir(), "/usr/local/bin/stackweaver-launcher", planEnv,
			func(l string) { logs.WriteString(l + "\n") }, fakeInit(t, fail, &seen))
		if fail != (err != nil) {
			t.Fatalf("fail=%v: err %v", fail, err)
		}
		if strings.Contains(string(out), canary) || !strings.Contains(string(out), "***") {
			t.Fatalf("init output was not scrubbed: %q", out)
		}
		if strings.Contains(logs.String(), canary) || !strings.Contains(logs.String(), `Git credential "corp" used for git.example.com/acme/m`) {
			t.Fatalf("log: %q", logs.String())
		}
		if envValue(seen, "GIT_TERMINAL_PROMPT") != "0" || envValue(seen, gitbroker.EnvSocket) == "" {
			t.Fatalf("the broker's settings did not win in init's environment: %v", seen)
		}
		if !slices.Equal(planEnv, before) {
			t.Fatalf("the plan environment changed: %v", planEnv)
		}
		for _, e := range planEnv {
			if strings.Contains(e, gitbroker.EnvSocket) || strings.Contains(e, canary) {
				t.Fatalf("the plan environment carries %q", e)
			}
		}
		if window.closed != 1 || window.order[len(window.order)-1] != "close" {
			t.Fatalf("window closed %d times, order %v; want once, after init", window.closed, window.order)
		}
		sock := envValue(seen, gitbroker.EnvSocket)
		if _, err := (&net.Dialer{}).DialContext(t.Context(), "unix", sock); err == nil {
			t.Fatal("the broker socket still accepts after init")
		}
		if _, err := os.Stat(sock); err == nil {
			t.Fatal("the broker socket file survived init")
		}
	}
}

// A window that cannot be closed fails the run rather than letting plan start with it open.
func TestInitWithGitCredentialsFailsWhenTheWindowStaysOpen(t *testing.T) {
	var seen []string
	_, err := initWithGitCredentials(context.Background(), &stuckWindow{}, t.TempDir(), "/bin/launcher", nil, func(string) {}, fakeInit(t, false, &seen))
	if err == nil || !strings.Contains(err.Error(), "credential window") {
		t.Fatalf("err = %v, want a credential window failure", err)
	}
}

type stuckWindow struct{ fakeWindow }

func (s *stuckWindow) CloseGitCredentialWindow(context.Context) error {
	return errors.New("api unreachable")
}

// AC-08: after an init that was served a credential, the plan and apply phases run with an
// environment that carries no secret, and nothing in the working tree or the secret directory holds it.
func TestNoGitCredentialReachesPlanApplyOrTheTree(t *testing.T) {
	for _, fail := range []bool{false, true} {
		work, secrets := t.TempDir(), t.TempDir()
		window := &fakeWindow{}
		planEnv := []string{"TF_IN_AUTOMATION=1", "TF_DATA_DIR=" + filepath.Join(work, ".data")}
		var seen []string
		initOut, _ := initWithGitCredentials(context.Background(), window, secrets, "/usr/local/bin/stackweaver-launcher", planEnv, func(string) {},
			func(env []string, started func(int)) ([]byte, error) {
				out, err := fakeInit(t, fail, &seen)(env, started)
				// init installs the module source, which is not secret, into the data directory.
				if werr := os.MkdirAll(filepath.Join(work, ".data", "modules", "m"), 0o750); werr != nil {
					t.Fatal(werr)
				}
				if werr := os.WriteFile(filepath.Join(work, ".data", "modules", "m", "main.tf"), []byte("output \"v\" { value = 1 }\n"), 0o600); werr != nil {
					t.Fatal(werr)
				}
				return out, err
			})
		if strings.Contains(string(initOut), canary) {
			t.Fatalf("init output carries the secret: %q", initOut)
		}
		// The plan and apply phases: each dumps the environment it was given into the working tree,
		// as a provider could.
		for _, phase := range []string{"plan", "apply"} {
			if err := os.WriteFile(filepath.Join(work, phase+".env"), []byte(strings.Join(planEnv, "\n")), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, root := range []string{work, secrets} {
			if err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				b, err := os.ReadFile(p) //nolint:gosec // G304: the test's own temporary directories
				if err != nil {
					return err
				}
				if bytes.Contains(b, []byte(canary)) {
					t.Errorf("fail=%v: %s holds the secret", fail, p)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		entries, err := os.ReadDir(secrets)
		if err != nil || len(entries) != 0 {
			t.Errorf("fail=%v: the broker left %d entries in the secret directory (%v)", fail, len(entries), err)
		}
	}
}
