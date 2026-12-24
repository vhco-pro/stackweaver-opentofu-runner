// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// waitingEngine is a container driver on an engine whose wait calls are answered by answers in turn,
// the last one for good.
func waitingEngine(t *testing.T, answers ...http.HandlerFunc) (*Container, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/wait") {
			_, _ = io.WriteString(w, `{}`)
			return
		}
		n := int(calls.Add(1))
		answers[min(n, len(answers))-1](w, r)
	}))
	socket := engineSocketPath(t)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return &Container{Socket: socket, waitBackoff: time.Millisecond}, calls
}

func answer(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

// cut ends the connection, before the answer or, as an engine that restarts does, after its headers.
func cut(afterHeaders bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if afterHeaders {
			w.WriteHeader(http.StatusOK)
			_ = http.NewResponseController(w).Flush()
		}
		panic(http.ErrAbortHandler)
	}
}

// An engine that restarts or drops the connection says nothing about the job: Wait asks again.
func TestContainerWaitOutlivesTheConnection(t *testing.T) {
	for name, failure := range map[string]http.HandlerFunc{
		"cut before the answer":   cut(false),
		"cut inside the answer":   cut(true),
		"the engine is not ready": answer(http.StatusServiceUnavailable, `{"message":"starting"}`),
	} {
		t.Run(name, func(t *testing.T) {
			d, calls := waitingEngine(t, failure, failure, answer(http.StatusOK, `{"StatusCode":3}`))
			exit, err := d.Wait(t.Context(), Placement{ID: "c"})
			if err != nil || exit.Code != 3 || calls.Load() != 3 {
				t.Errorf("Wait = %+v, %v after %d calls, want the exit code of the third", exit, err, calls.Load())
			}
		})
	}
}

// What the engine says about the container ends the wait, and so does the caller.
func TestContainerWaitEnds(t *testing.T) {
	d, _ := waitingEngine(t, cut(true), answer(http.StatusNotFound, `{"message":"no such container"}`))
	if _, err := d.Wait(t.Context(), Placement{ID: "c"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a removed container = %v, want ErrNotFound", err)
	}
	d, calls := waitingEngine(t, answer(http.StatusBadRequest, `{"message":"bad"}`))
	if _, err := d.Wait(t.Context(), Placement{ID: "c"}); err == nil || calls.Load() != 1 {
		t.Errorf("a refused request = %v after %d calls, want its error at once", err, calls.Load())
	}
	d, _ = waitingEngine(t, cut(false))
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := d.Wait(ctx, Placement{ID: "c"}); err == nil {
		t.Error("Wait returned no error when its caller gave up")
	}
}

// engineSocketPath is a path for a fake engine's socket. A socket's path has a length limit, which a
// test's own directory passes when the test has a long name.
func engineSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "s")
}
