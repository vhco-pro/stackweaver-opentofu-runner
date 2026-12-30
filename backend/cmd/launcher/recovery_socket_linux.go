// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/backend/internal/executor/tofuexec"
	"github.com/michielvha/stackweaver/backend/internal/launcher"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"golang.org/x/sys/unix"
)

const recoverySocketMessageLimit = 64 << 10

var recoveryRunID = regexp.MustCompile(`^run-[A-Za-z0-9]{16}$`)

type recoveryCall struct {
	JobID       string                                `json:"job_id,omitempty"`
	RunType     string                                `json:"run_type,omitempty"`
	Reporter    string                                `json:"reporter,omitempty"`
	RunnerID    string                                `json:"runner_id,omitempty"`
	Notices     executor.PreflightNotices             `json:"notices,omitzero"`
	Placement   *runnercontract.Placement             `json:"placement,omitempty"`
	Attempt     int                                   `json:"attempt,omitempty"`
	PlacementID string                                `json:"placement_id,omitempty"`
	HoldID      string                                `json:"hold_id,omitempty"`
	Disposal    retention.SignedDisposalAuthorization `json:"disposal,omitzero"`
}

type recoveryReply struct {
	ExitCode  int                                     `json:"exit_code,omitempty"`
	Placement runnercontract.MutationPlacement        `json:"placement,omitzero"`
	Isolation runnercontract.MutationIsolationRequest `json:"isolation,omitzero"`
	Disposal  retention.DisposalReceipt               `json:"disposal,omitzero"`
}

type recoverySocket struct {
	client *http.Client
}

func connectInstalledRecovery(path string) (recoveryExecutor, error) {
	if path == "" {
		return nil, nil //nolint:nilnil // Ordinary launchers do not configure a native recovery supervisor.
	}
	mode := os.Getenv(launcher.EnvDriver)
	if !filepath.IsAbs(path) || (mode != "" && mode != driver.NameInProcess) {
		return nil, errors.New("the native recovery socket requires an absolute path and an in-process launcher")
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, "unix", path)
			if err != nil {
				return nil, err
			}
			if err := verifyUnixPeer(conn, 0); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		},
	}
	socket := &recoverySocket{client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := socket.call(ctx, "/ready", recoveryCall{}); err != nil {
		return nil, err
	}
	return socket, nil
}

func (s *recoverySocket) Execute(ctx context.Context, inv driver.Invocation, notices executor.PreflightNotices) (int, error) {
	info, err := s.call(ctx, "/execute", recoveryCall{
		JobID: inv.JobID, RunType: inv.RunType, Reporter: inv.Token, RunnerID: inv.RunnerID,
		Notices: notices, Placement: inv.Placement,
	})
	if err != nil {
		return executor.ExitUnreported, err
	}
	return info.ExitCode, nil
}

func (s *recoverySocket) Placement(ctx context.Context, jobID string, attempt int, p driver.Placement) (runnercontract.MutationPlacement, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	info, err := s.call(ctx, "/placement", recoveryCall{JobID: jobID, Attempt: attempt, PlacementID: p.ID})
	return info.Placement, err
}

func (s *recoverySocket) Isolation(ctx context.Context, p driver.Placement, holdID string) (runnercontract.MutationIsolationRequest, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	info, err := s.call(ctx, "/isolation", recoveryCall{HoldID: holdID, PlacementID: p.ID})
	return info.Isolation, err
}

func (s *recoverySocket) call(ctx context.Context, endpoint string, content recoveryCall) (recoveryReply, error) {
	var reply recoveryReply
	raw, err := json.Marshal(content)
	if err != nil {
		return reply, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://recovery.invalid"+endpoint, bytes.NewReader(raw))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req) //nolint:gosec // the only connection is the verified installation Unix socket
	if err != nil {
		return reply, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return reply, fmt.Errorf("recovery supervisor returned status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, recoverySocketMessageLimit)).Decode(&reply); err != nil {
		return recoveryReply{}, err
	}
	return reply, nil
}

type protectedRecoveryListener struct {
	*net.UnixListener
	allowedUID uint32
}

func (l protectedRecoveryListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if err := verifyUnixPeer(conn, l.allowedUID); err == nil {
			return conn, nil
		}
		_ = conn.Close()
	}
}

func verifyUnixPeer(conn net.Conn, expected uint32) error {
	socket, ok := conn.(syscall.Conn)
	if !ok {
		return errors.New("recovery supervisor requires a Unix peer")
	}
	file, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	var credentials *unix.Ucred
	var credErr error
	if err := file.Control(func(fd uintptr) {
		credentials, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if credErr != nil || credentials == nil || credentials.Uid != expected {
		return errors.New("recovery supervisor peer has a different installation identity")
	}
	return nil
}

func serveRecoverySocket(ctx context.Context, config linuxRecoveryConfig, supervisor *tofuexec.LinuxSupervisor) error {
	for dir := filepath.Dir(config.SocketPath); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		status, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || status.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return errors.New("the recovery supervisor socket requires a root-owned runtime directory")
		}
		if dir == "/" {
			break
		}
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.SocketPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close() }()
	if err := os.Chown(config.SocketPath, 0, int(config.LauncherGID)); err != nil {
		return err
	}
	if err := os.Chmod(config.SocketPath, 0o660); err != nil { //nolint:gosec // the socket also checks the configured launcher UID
		return err
	}
	permit := make(chan struct{}, config.Scopes)
	mux := http.NewServeMux()
	mount := func(route string, action func(context.Context, recoveryCall) (recoveryReply, error)) {
		mux.HandleFunc("POST "+route, func(w http.ResponseWriter, r *http.Request) {
			var data recoveryCall
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, recoverySocketMessageLimit))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&data); err != nil || !errors.Is(dec.Decode(new(any)), io.EOF) {
				http.Error(w, "invalid recovery supervisor request", http.StatusBadRequest)
				return
			}
			result, err := action(r.Context(), data)
			if err != nil {
				http.Error(w, "recovery supervisor operation unavailable", http.StatusConflict)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(result) //nolint:errchkjson // the status is already sent; the caller fails to decode a short reply
		})
	}
	mount("/execute", func(_ context.Context, in recoveryCall) (recoveryReply, error) {
		if in.Reporter == "" || in.RunnerID == "" || !recoveryRunID.MatchString(in.JobID) || (in.RunType != "apply" && in.RunType != "apply-destroy") {
			return recoveryReply{}, errors.New("invalid guarded execution")
		}
		select {
		case permit <- struct{}{}:
			defer func() { <-permit }()
		default:
			return recoveryReply{}, errors.New("guarded execution capacity exhausted")
		}
		return recoveryReply{ExitCode: executeRecoveryJob(ctx, config.ServerURL, in, supervisor)}, nil
	})
	mount("/placement", func(ctx context.Context, in recoveryCall) (recoveryReply, error) {
		original, err := supervisor.Placement(ctx, in.JobID, in.Attempt, in.PlacementID)
		return recoveryReply{Placement: original}, err
	})
	mount("/ready", func(context.Context, recoveryCall) (recoveryReply, error) {
		return recoveryReply{}, supervisor.Ready()
	})
	mount("/dispose", func(ctx context.Context, in recoveryCall) (recoveryReply, error) {
		disposed, err := supervisor.Dispose(ctx, in.Disposal)
		return recoveryReply{Disposal: disposed}, err
	})
	mount("/isolation", func(ctx context.Context, in recoveryCall) (recoveryReply, error) {
		evidence, err := supervisor.Isolation(ctx, in.PlacementID, in.HoldID)
		return recoveryReply{Isolation: evidence}, err
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	shutdownDone := make(chan struct{})
	stopShutdown := context.AfterFunc(ctx, func() {
		defer close(shutdownDone)
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
	})
	defer stopShutdown()
	err = server.Serve(protectedRecoveryListener{listener, config.LauncherUID})
	if errors.Is(err, http.ErrServerClosed) {
		<-shutdownDone
		return nil
	}
	return err
}

// The supervisor owns execution through a launcher restart and observes cancellation through the job token.
func executeRecoveryJob(ctx context.Context, serverURL string, call recoveryCall, supervisor tofuexec.MutationSupervisor) int {
	runCtx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	client := executor.NewClient(serverURL, call.Reporter, call.RunnerID)
	client.SetPlacement(call.Placement)
	go client.WatchCancellation(runCtx, call.JobID, 2*time.Second, stop)
	client.ReportPreflight(runCtx, call.JobID, "apply", call.Notices)
	result := tofuexec.Execute(runCtx, client, tofuexec.Job{ID: call.JobID, RunType: call.RunType}, tofuexec.Options{MutationSupervisor: supervisor})
	return client.ExitCode(result.Status)
}
