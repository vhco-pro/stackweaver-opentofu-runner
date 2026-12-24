// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"golang.org/x/sys/unix"
)

// countingAPI counts registration requests. With accept it answers a registration as the API does,
// with a runner ID; otherwise it answers 503, as the API does while it is unavailable.
type countingAPI struct {
	registrations atomic.Int32
	srv           *httptest.Server
}

func newCountingAPI(t *testing.T, accept bool) *countingAPI {
	t.Helper()
	a := &countingAPI{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/runner/register" {
			http.NotFound(w, r)
			return
		}
		a.registrations.Add(1)
		if !accept {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(runnercontract.RegisterResponse{
			RunnerID: "runner-test", RunnerAPIKey: "swr-test", PollIntervalSeconds: 1,
			Capabilities: runnercontract.APICapabilities,
		})
	}))
	t.Cleanup(a.srv.Close)
	return a
}

// launcherRun is one run of the built binary: its combined output and how it ended.
type launcherRun struct {
	output   string
	err      error
	stopped  bool // the test stopped it after seeing stopOn
	deadline bool // the 30-second deadline ended it
}

// runLauncher starts the built binary with exactly env (nothing inherited) under a 30-second
// deadline. The binary is built before the deadline starts, so a cold build cannot spend it.
func runLauncher(t *testing.T, env []string, stopOn string) launcherRun {
	t.Helper()
	return runChild(t, child{path: binary(t), env: env, stopOn: stopOn, deadline: 30 * time.Second, drain: 5 * time.Second})
}

// child is one process under test: deadline bounds its execution, drain bounds the wait for its
// output after it exits, and disarmed, when set, sees the process ID once signalling has stopped.
type child struct {
	path     string
	args     []string
	env      []string
	stopOn   string
	deadline time.Duration
	drain    time.Duration
	disarmed func(pid int)
}

// processGroup signals a child's group only while the child has not been reaped. An exited child
// that has not been reaped still holds its process group ID, so no other group can have it.
type processGroup struct {
	mu    sync.Mutex
	pid   int
	ended bool
}

func (g *processGroup) kill() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pid == 0 || g.ended {
		return nil
	}
	return syscall.Kill(-g.pid, syscall.SIGKILL)
}

// awaitExit waits for the child to exit without reaping it, kills what is left of its group and
// stops signalling, so the reap that follows is never followed by a signal.
func (g *processGroup) awaitExit() error {
	for {
		err := unix.Waitid(unix.P_PID, g.pid, nil, unix.WEXITED|unix.WNOWAIT, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		_ = syscall.Kill(-g.pid, syscall.SIGKILL)
		g.ended = true
		return err
	}
}

// lines collects a child's output and closes hit at the first line holding want.
type lines struct {
	mu   sync.Mutex
	buf  strings.Builder
	want string
	hit  chan struct{}
	once sync.Once
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.Write(p)
	if l.want != "" && strings.Contains(l.buf.String(), l.want) {
		l.once.Do(func() { close(l.hit) })
	}
	return len(p), nil
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// runChild runs c in a process group of its own. The deadline, or stopOn appearing in its output,
// cancels the command, whose cancel function kills the group; WaitDelay bounds the drain of its
// output, so a process that keeps the pipe open cannot hang the test.
func runChild(t *testing.T, c child) launcherRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), c.deadline)
	defer cancel()
	out := &lines{want: c.stopOn, hit: make(chan struct{})}
	group := &processGroup{}
	cmd := exec.CommandContext(ctx, c.path, c.args...) //nolint:gosec // G204: a binary or script this test provides
	cmd.Env = c.env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Cancel = group.kill
	cmd.WaitDelay = c.drain
	group.mu.Lock()
	err := cmd.Start()
	if err == nil {
		group.pid = cmd.Process.Pid
	}
	group.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = group.kill() })

	run := launcherRun{}
	exited := make(chan error, 1)
	go func() { exited <- group.awaitExit() }()
	var waitErr error
	select {
	case <-out.hit:
		run.stopped = true
		cancel()
		waitErr = <-exited
	case waitErr = <-exited:
	}
	if waitErr != nil {
		t.Fatalf("waiting for the child to exit: %v", waitErr)
	}
	run.deadline = errors.Is(ctx.Err(), context.DeadlineExceeded) && !run.stopped
	if c.disarmed != nil {
		c.disarmed(group.pid)
	}
	run.err = cmd.Wait()
	run.output = out.String()
	return run
}

// A process that leaves a descendant in a session of its own holding its output open, out of reach
// of the group kill, ends the run within the drain bound.
func TestRunChildBoundsAHeldPipe(t *testing.T) {
	// The detached child runs while this file exists, at most 20 seconds, so removing it ends the
	// child without signalling a process ID that could by then belong to another process.
	alive := filepath.Join(t.TempDir(), "alive")
	if err := os.WriteFile(alive, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(alive) })
	script := `setsid sh -c 'echo x > "$0.up"; i=0; while [ -e "$0" ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i+1)); done' "$0" & while [ ! -e "$0.up" ]; do sleep 0.05; done; echo detached; exit 3`
	start := time.Now()
	run := runChild(t, child{
		path: "/bin/sh", args: []string{"-c", script, alive},
		env: []string{"PATH=" + os.Getenv("PATH")}, deadline: 15 * time.Second, drain: 500 * time.Millisecond,
	})
	took := time.Since(start)
	if took < 500*time.Millisecond {
		t.Errorf("the run took %s, less than the drain bound, so nothing held the pipe", took)
	}
	if took > 5*time.Second {
		t.Errorf("the run took %s with a held pipe, want it bounded by the drain", took)
	}
	if run.deadline || run.err == nil || !strings.Contains(run.output, "detached") {
		t.Errorf("run = deadline %v, err %v, output %q; want the exit error and the output before it", run.deadline, run.err, run.output)
	}
}

// Signalling stops while the exited child is still unreaped, so its group ID cannot be reused.
func TestRunChildStopsSignallingBeforeTheReap(t *testing.T) {
	var state string
	runChild(t, child{
		path: "/bin/sh", args: []string{"-c", "exit 0"}, deadline: 15 * time.Second, drain: time.Second,
		disarmed: func(pid int) {
			stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
			if err != nil {
				state = "reaped"
				return
			}
			state = strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))[0]
		},
	})
	if state != "Z" {
		t.Errorf("the child was %q when signalling stopped, want Z: exited and not reaped", state)
	}
}

// A child past its deadline is killed with its group and reported as such.
func TestRunChildKillsAtTheDeadline(t *testing.T) {
	run := runChild(t, child{
		path: "/bin/sh", args: []string{"-c", "sleep 20"}, env: []string{"PATH=" + os.Getenv("PATH")},
		deadline: 300 * time.Millisecond, drain: time.Second,
	})
	if !run.deadline {
		t.Errorf("run = %+v, want the deadline to have ended it", run)
	}
}

// baseEnv is a child's whole environment: no KUBERNETES_SERVICE_* variable, no health listener and
// a temporary HOME, so only the configuration under test decides the outcome.
func baseEnv(t *testing.T, server string, extra ...string) []string {
	t.Helper()
	return append([]string{
		"PATH=" + stubPath(t), "HOME=" + t.TempDir(),
		launcher.EnvServer + "=" + server,
		launcher.EnvHealthAddr + "=off", launcher.EnvCacheDir + "=off",
		launcher.EnvSocket + "=" + filepath.Join(t.TempDir(), "no-docker.sock"),
	}, extra...)
}

const notInCluster = "not running in a cluster: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are unset"

func poolEnv() []string {
	return []string{launcher.EnvToken + "=swa-agent", launcher.EnvPoolID + "=pool-1"}
}

func strictHostedEnv() []string {
	return []string{launcher.EnvHosted + "=1", launcher.EnvHostedSecret + "=s", launcher.EnvHostedStrict + "=1"}
}

func requireRefused(t *testing.T, run launcherRun, api *countingAPI, names ...string) {
	t.Helper()
	if run.deadline {
		t.Fatalf("the launcher was still running at the deadline:\n%s", run.output)
	}
	if run.err == nil || errors.Is(run.err, exec.ErrWaitDelay) {
		t.Fatalf("the launcher exited 0 (%v):\n%s", run.err, run.output)
	}
	for _, n := range names {
		if !strings.Contains(run.output, n) {
			t.Errorf("output does not name %s:\n%s", n, run.output)
		}
	}
	if got := api.registrations.Load(); got != 0 {
		t.Errorf("%d registration requests reached the API, want none", got)
	}
}

// A Kubernetes-driver launcher with an invalid resource value exits before registering, naming the
// variable; without it, it gets past configuration and fails building the in-cluster client
// (hosted job pod resources, AC-06).
func TestLauncherRefusesAnInvalidResourceSetting(t *testing.T) {
	api := newCountingAPI(t, false)
	env := append(baseEnv(t, api.srv.URL, launcher.EnvDriver+"=kubernetes"), poolEnv()...)
	requireRefused(t, runLauncher(t, append(env, launcher.EnvJobCPULimit+"=0.0001"), ""), api, launcher.EnvJobCPULimit)
	control := runLauncher(t, env, "")
	requireRefused(t, control, api, notInCluster)
}

// An effective hosted strict Kubernetes-driver launcher with no limits exits before registering,
// naming all three; with all three it gets past configuration (AC-07).
func TestStrictLauncherRefusesWithoutLimits(t *testing.T) {
	api := newCountingAPI(t, false)
	env := append(baseEnv(t, api.srv.URL, launcher.EnvDriver+"=kubernetes"), strictHostedEnv()...)
	requireRefused(t, runLauncher(t, env, ""), api,
		launcher.EnvJobCPULimit, launcher.EnvJobMemoryLimit, launcher.EnvJobEphemeralStorageLimit)
	withLimits := slices.Concat(env, []string{launcher.EnvJobCPULimit + "=2", launcher.EnvJobMemoryLimit + "=2Gi", launcher.EnvJobEphemeralStorageLimit + "=8Gi"})
	requireRefused(t, runLauncher(t, withLimits, ""), api, notInCluster)
}

// A container-driver launcher with a resource request exits before registering, naming it; without
// it, it registers with the API (AC-16).
func TestContainerLauncherRefusesResourceRequests(t *testing.T) {
	refusing := newCountingAPI(t, true)
	env := append(baseEnv(t, refusing.srv.URL, launcher.EnvDriver+"=container"), poolEnv()...)
	// The launcher logs JSON, so the value's quotes arrive escaped.
	requireRefused(t, runLauncher(t, append(env, launcher.EnvJobMemoryRequest+"=1Gi"), ""), refusing, launcher.EnvJobMemoryRequest+`=\"1Gi\"`)

	accepting := newCountingAPI(t, true)
	env = append(baseEnv(t, accepting.srv.URL, launcher.EnvDriver+"=container"), poolEnv()...)
	run := runLauncher(t, env, "Launcher registered with ID")
	if !run.stopped {
		t.Fatalf("the launcher never logged its registration (deadline %v, err %v):\n%s", run.deadline, run.err, run.output)
	}
	if accepting.registrations.Load() == 0 {
		t.Error("no registration request reached the API")
	}
}
