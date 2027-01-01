// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
)

// TestEngineOutputConcurrentStreams pins AUD-028: os/exec copies stdout and stderr on two
// goroutines when the writers differ, so both must be able to write the shared streamer and
// output buffer at once. Run with -race to catch a regression; without it the byte counts below
// still catch lost writes.
func TestEngineOutputConcurrentStreams(t *testing.T) {
	var (
		mu       sync.Mutex
		received strings.Builder
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decoding output payload: %v", err)
		}
		mu.Lock()
		out, _ := body["output"].(string)
		received.WriteString(out)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	streamer := newStreamWriter(t.Context(), executor.NewClient(srv.URL, "token", "runner-1"), "run-1", "plan", nil)
	fullOutput := &bytes.Buffer{}

	out := newEngineOutput(nil, streamer, fullOutput, io.Discard, io.Discard)

	const writesPerStream = 500
	line := strings.Repeat("x", 63) + "\n" // 64 bytes: crosses the 4KB flush threshold repeatedly

	var wg sync.WaitGroup
	for _, w := range []io.Writer{out.stdout, out.stderr} {
		wg.Go(func() {
			for range writesPerStream {
				if _, err := w.Write([]byte(line)); err != nil {
					t.Errorf("Write() error = %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
	streamer.close()

	want := 2 * writesPerStream * len(line)
	if fullOutput.Len() != want {
		t.Fatalf("full output has %d bytes, want %d", fullOutput.Len(), want)
	}
	mu.Lock()
	defer mu.Unlock()
	if received.Len() != want {
		t.Fatalf("server received %d bytes, want %d", received.Len(), want)
	}
}

func TestStreamWriter_DrainsLargeBacklog(t *testing.T) {
	t.Parallel()
	first := make(chan struct{})
	release := make(chan struct{})
	var received strings.Builder
	var lastState *runnercontract.PhaseState
	var firstBatch sync.Once
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req runnercontract.JobOutputRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		firstBatch.Do(func() {
			close(first)
			<-release
		})
		mu.Lock()
		defer mu.Unlock()
		received.WriteString(req.Output)
		if req.Output != "" && !strings.HasSuffix(req.Output, "\n") {
			// The run log store adds a newline to a chunk that lacks one.
			received.WriteByte('\n')
		}
		if req.PhaseState != nil {
			lastState = req.PhaseState
		}
	}))
	defer srv.Close()

	streamer := newStreamWriter(t.Context(), executor.NewClient(srv.URL, "token", "runner-1"), "run-1", "apply", nil)
	const line = "resource provisioner output "
	block := strings.Repeat(line, 146) + "\n"
	_, _ = io.WriteString(streamer, block+"started\n")
	select {
	case <-first:
	case <-time.After(5 * time.Second):
		close(release)
		streamer.close()
		t.Fatal("the API did not receive the first batch")
	}
	burst := strings.Repeat(block, (18<<20)/len(block))
	longLine := strings.Repeat("<", 600<<10) + "\n"
	const summary = "Apply complete! Resources: 1 added, 0 changed, 0 destroyed.\n"
	_, _ = io.WriteString(streamer, burst+longLine+summary)
	close(release)
	streamer.close()

	mu.Lock()
	defer mu.Unlock()
	if got, want := received.String(), block+"started\n"+burst+longLine+summary; got != want {
		t.Errorf("received %d of %d log bytes or the bytes were out of order", len(got), len(want))
	}
	if lastState == nil || lastState.Summary.Additions != 1 {
		t.Errorf("final phase state missing the apply summary: %+v", lastState)
	}
}

func TestStreamWriter_ReportsFinalStateAfterOutputFailure(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var final runnercontract.JobOutputRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req runnercontract.JobOutputRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.Contains(req.Output, "Apply complete!") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		final = req
	}))
	defer srv.Close()

	streamer := newStreamWriter(t.Context(), executor.NewClient(srv.URL, "token", "runner-1"), "run-1", "apply", nil)
	_, _ = io.WriteString(streamer, "Apply complete! Resources: 1 added, 0 changed, 0 destroyed.\n")
	streamer.close()

	mu.Lock()
	defer mu.Unlock()
	if final.PhaseState == nil || final.PhaseState.Summary.Additions != 1 {
		t.Errorf("final phase state missing the apply summary: %+v", final.PhaseState)
	}
	if !strings.Contains(final.Output, "omitted") {
		t.Errorf("final log report lacks an omission marker: %q", final.Output)
	}
}

func TestStreamWriter_DrainsPastOneFailedBatch(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		code int
	}{
		{"rate limit", http.StatusTooManyRequests},
		{"internal error", http.StatusInternalServerError},
		{"bad gateway", http.StatusBadGateway},
		{"gateway timeout", http.StatusGatewayTimeout},
		{"malformed chunk", http.StatusBadRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			first, release := make(chan struct{}), make(chan struct{})
			head := strings.Repeat("a", 300<<10) + "\n"
			middle := strings.Repeat("b", 300<<10) + "\n"
			tail := strings.Repeat("c", 300<<10) + "\n"
			var mu sync.Mutex
			var received strings.Builder
			attempts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req runnercontract.JobOutputRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				defer mu.Unlock()
				switch req.Output {
				case head:
					close(first)
					<-release
				case middle:
					attempts++
					if req.Offset == nil || *req.Offset != int64(len(head)) {
						t.Errorf("middle batch offset = %v, want %d", req.Offset, len(head))
					}
					if attempts == 1 {
						w.WriteHeader(tt.code)
						return
					}
				}
				received.WriteString(req.Output)
			}))
			defer srv.Close()

			streamer := newStreamWriter(t.Context(), executor.NewClient(srv.URL, "token", "runner-1"), "run-1", "apply", nil)
			_, _ = io.WriteString(streamer, head)
			select {
			case <-first:
			case <-time.After(5 * time.Second):
				close(release)
				streamer.close()
				t.Fatal("the API did not receive the first batch")
			}
			_, _ = io.WriteString(streamer, middle+tail)
			close(release)
			streamer.close()

			mu.Lock()
			defer mu.Unlock()
			want := head + middle + tail
			wantAttempts := 2
			if tt.code == http.StatusBadRequest {
				want = head + sendOmission + tail
				wantAttempts = 1
			}
			if received.String() != want || attempts != wantAttempts {
				t.Errorf("received %d bytes in %d attempts of the middle batch, want %d bytes in order and %d attempts",
					received.Len(), attempts, len(want), wantAttempts)
			}
		})
	}
}

type outputRoundTrip func(*http.Request) (*http.Response, error)

func (fn outputRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func TestStreamWriter_DrainsSlowBatches(t *testing.T) {
	transport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = transport })
	synctest.Test(t, func(t *testing.T) {
		var received strings.Builder
		var final *runnercontract.PhaseState
		http.DefaultTransport = outputRoundTrip(func(r *http.Request) (*http.Response, error) {
			defer func() { _ = r.Body.Close() }()
			var req runnercontract.JobOutputRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				return nil, err
			}
			if req.Output != "" {
				select {
				case <-time.After(4 * time.Second):
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
				received.WriteString(req.Output)
			}
			if req.PhaseState != nil {
				final = req.PhaseState
			}
			return httptest.NewRecorder().Result(), nil
		})

		streamer := newStreamWriter(t.Context(), executor.NewClient("http://control.example.test", "token", "runner-1"), "run-1", "apply", nil)
		// Even if the first batch goes out before close, the remaining three need 12 seconds.
		line := strings.Repeat("x", logRequestBytes/2) + "\n"
		want := strings.Repeat(line, 4) + "Apply complete! Resources: 1 added, 0 changed, 0 destroyed.\n"
		_, _ = io.WriteString(streamer, want)
		streamer.close()

		if got := received.String(); got != want {
			t.Errorf("received %d of %d log bytes or the bytes were out of order", len(got), len(want))
		}
		if final == nil || final.Summary.Additions != 1 {
			t.Errorf("final phase state missing the apply summary: %+v", final)
		}
	})
}

func TestStreamWriter_DrainDeadlineLeavesTimeForFinalReport(t *testing.T) {
	transport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = transport })
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var final runnercontract.JobOutputRequest
		http.DefaultTransport = outputRoundTrip(func(r *http.Request) (*http.Response, error) {
			defer func() { _ = r.Body.Close() }()
			var req runnercontract.JobOutputRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				return nil, err
			}
			if req.PhaseState == nil {
				<-r.Context().Done()
				if got := time.Since(start); got != 40*time.Second {
					t.Errorf("log request canceled %s after placement stop, want 40s", got)
				}
				return nil, r.Context().Err()
			}
			synctest.Sleep(4 * time.Second)
			if err := r.Context().Err(); err != nil {
				return nil, err
			}
			final = req
			return httptest.NewRecorder().Result(), nil
		})
		ctx, cancel := context.WithCancel(t.Context())
		streamer := newStreamWriter(ctx, executor.NewClient("http://control.example.test", "token", "runner-1"), "run-1", "apply", nil)
		cancel()
		// The engine finishes late in the placement's grace period.
		synctest.Sleep(39 * time.Second)
		_, _ = io.WriteString(streamer, "Apply complete! Resources: 1 added, 0 changed, 0 destroyed.\n")
		streamer.close()

		if got := time.Since(start); got != 44*time.Second {
			t.Errorf("sender finished %s after placement stop, want 44s within the 60-second kill grace", got)
		}
		if final.Output != sendOmission || final.PhaseState == nil || final.PhaseState.Summary.Additions != 1 {
			t.Errorf("final request = %+v, want the gap marker and one addition", final)
		}
	})
}

func TestStreamWriter_DrainsAfterTemporaryRefusals(t *testing.T) {
	t.Parallel()
	const summary = "Apply complete! Resources: 1 added, 0 changed, 0 destroyed.\n"
	var mu sync.Mutex
	var received string
	var final *runnercontract.PhaseState
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req runnercontract.JobOutputRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if req.PhaseState == nil {
			attempts++
		}
		if attempts <= 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		received += req.Output
		if req.PhaseState != nil {
			final = req.PhaseState
		}
	}))
	defer srv.Close()

	streamer := newStreamWriter(t.Context(), executor.NewClient(srv.URL, "token", "runner-1"), "run-1", "apply", nil)
	_, _ = io.WriteString(streamer, summary)
	streamer.close()

	mu.Lock()
	defer mu.Unlock()
	if received != summary || attempts != 4 {
		t.Errorf("received %q in %d attempts, want the whole batch after three refusals", received, attempts)
	}
	if final == nil || final.Summary.Additions != 1 {
		t.Errorf("final phase state = %+v, want one added resource", final)
	}
}

func TestStreamWriter_EndsDrainAfterRefusalDeadline(t *testing.T) {
	transport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = transport })
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var final runnercontract.JobOutputRequest
		http.DefaultTransport = outputRoundTrip(func(r *http.Request) (*http.Response, error) {
			defer func() { _ = r.Body.Close() }()
			rec := httptest.NewRecorder()
			var req runnercontract.JobOutputRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				return nil, err
			}
			if req.PhaseState != nil {
				final = req
			} else if time.Since(start) < 12*time.Second {
				rec.WriteHeader(http.StatusTooManyRequests)
			}
			return rec.Result(), nil
		})
		streamer := newStreamWriter(t.Context(), executor.NewClient("http://control.example.test", "token", "runner-1"), "run-1", "apply", nil)
		_, _ = io.WriteString(streamer, "Apply complete! Resources: 1 added, 0 changed, 0 destroyed.\n")
		streamer.close()

		if got := time.Since(start); got != 10*time.Second {
			t.Errorf("drain took %s, want a 10-second refusal retry window", got)
		}
		if final.Output != sendOmission || final.PhaseState == nil || final.PhaseState.Summary.Additions != 1 {
			t.Errorf("final request = %+v, want the gap marker and one addition", final)
		}
	})
}

func TestStreamWriter_StartsDrainWithFreshFailureBudget(t *testing.T) {
	t.Parallel()
	second, release := make(chan struct{}), make(chan struct{})
	line := strings.Repeat("x", 300<<10) + "\n"
	var mu sync.Mutex
	attempts := 0
	var received string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req runnercontract.JobOutputRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(req.Output, line) {
			attempts++
			if attempts == 2 {
				close(second)
				<-release
			}
			if attempts <= 3 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		received += req.Output
	}))
	defer srv.Close()

	streamer := newStreamWriter(t.Context(), executor.NewClient(srv.URL, "token", "runner-1"), "run-1", "apply", nil)
	_, _ = io.WriteString(streamer, strings.Repeat(line, 4))
	select {
	case <-second:
	case <-time.After(5 * time.Second):
		close(release)
		streamer.close()
		t.Fatal("the second live log request did not reach the API")
	}
	closed := make(chan struct{})
	go func() {
		streamer.close()
		close(closed)
	}()
	<-streamer.stop
	close(release)
	<-closed

	mu.Lock()
	defer mu.Unlock()
	if attempts != 4 || received != sendOmission+line {
		t.Errorf("sent %d batches and delivered %d bytes, want four attempts and the last batch with an omission marker", attempts, len(received))
	}
}

func TestStreamWriter_EvictionPreservesWholeLines(t *testing.T) {
	const first, second = "old line\n", "another old line\n"
	batch := strings.Repeat("x", logRequestBytes) + "\n"
	for _, tt := range []struct {
		name   string
		head   string
		excess int
		want   string
		next   string
	}{
		{"inside first line", first + second, len(first) - 1, second, batch},
		{"inside last line", first + second, len(first+second) - 1, batch, batch},
		{"unterminated head", "diagnostic", 1, batch, batch},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := &streamWriter{ready: make(chan struct{}, 1)}
			w.queueLine(tt.head)
			for w.pendingBytes+len(batch) < settings.DefaultJobLogMaxBytes {
				w.queueLine(batch)
			}
			fill := settings.DefaultJobLogMaxBytes - w.pendingBytes + tt.excess
			w.queueLine(strings.Repeat("z", fill-1) + "\n")
			if got := w.takeOutput(); got != bufferOmission+tt.want {
				t.Fatalf("first output has %d bytes, want omission marker followed by %d bytes of retained lines", len(got), len(tt.want))
			}
			if got := w.takeOutput(); got != tt.next {
				t.Errorf("next output has %d bytes, want %d bytes with no second omission marker", len(got), len(tt.next))
			}
		})
	}
}

func TestStreamWriter_OmitsLineThatExceedsJSONLimit(t *testing.T) {
	w := &streamWriter{ready: make(chan struct{}, 1)}
	// Each '<' becomes six bytes in the JSON string.
	w.queueLine(strings.Repeat("<", longLineJSONLimit/6+1) + "\n")
	const last = "last line\n"
	w.queueLine(last)
	const marker = "[An OpenTofu line was omitted because it exceeded the API request limit]\n"
	if got := w.takeOutput(); got != marker {
		t.Errorf("received %d bytes, want the oversized-line omission marker", len(got))
	}
	if got := w.takeOutput(); got != last {
		t.Errorf("next output = %q, want %q", got, last)
	}
}

func TestStreamWriter_ReportsPhaseStateWhileEngineIsQuiet(t *testing.T) {
	t.Parallel()
	initial := make(chan struct{}, 1)
	updated := make(chan struct{}, 1)
	partial := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req runnercontract.JobOutputRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.PhaseState != nil {
			for _, resource := range req.PhaseState.Resources {
				if strings.Contains(resource.ErrorMessage, "unfinished message") {
					select {
					case partial <- struct{}{}:
					default:
					}
					return
				}
			}
			if req.PhaseState.Summary.Additions == 0 {
				initial <- struct{}{}
			} else {
				select {
				case updated <- struct{}{}:
				default:
				}
			}
		}
	}))
	defer srv.Close()
	streamer := newStreamWriter(t.Context(), executor.NewClient(srv.URL, "token", "runner-1"), "run-1", "apply", nil)
	defer streamer.close()
	_, _ = io.WriteString(streamer, "null_resource.a: Creating...\n")
	select {
	case <-initial:
	case <-time.After(5 * time.Second):
		t.Fatal("the API did not receive the initial phase state")
	}
	_, _ = io.WriteString(streamer, strings.Repeat(" ", logFlushBytes)+"\nnull_resource.a: Creation complete after 0s [id=1]\nError: unfinished message on null_resource.a")
	select {
	case <-updated:
	case <-partial:
		t.Fatal("the API received an error from a partial line while the engine was quiet")
	case <-time.After(5 * time.Second):
		t.Fatal("the API did not receive the new phase state before the engine wrote again or exited")
	}
}

func TestStreamWriter_ReplaysTheSameOffsetAfterStorageOutage(t *testing.T) {
	var offsets []int64
	var chunks []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Output string
			Offset *int64
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Output == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		chunks = append(chunks, req.Output)
		if req.Offset != nil {
			offsets = append(offsets, *req.Offset)
		}
		if len(chunks) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	streamer := newStreamWriter(t.Context(), executor.NewClient(srv.URL, "token", "runner-1"), "run-1", "apply", nil)
	line := strings.Repeat("x", logRequestBytes-2) + "\xff\n"
	decodedLine := strings.ToValidUTF8(line, "\uFFFD")
	_, _ = io.WriteString(streamer, line+"after\n")
	streamer.close()

	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(offsets, []int64{0, 0, int64(len(decodedLine))}) {
		t.Errorf("offsets = %v, want [0 0 %d]", offsets, len(decodedLine))
	}
	if len(chunks) != 3 || chunks[0] != decodedLine || chunks[1] != decodedLine || chunks[2] != "after\n" {
		t.Errorf("sent %d chunks, want two identical attempts followed by the next batch", len(chunks))
	}
}

func TestStreamWriter_ReplaysUnacknowledgedDiagnosticsBeforeEngineOutput(t *testing.T) {
	transport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = transport })
	synctest.Test(t, func(t *testing.T) {
		var recovered bool
		var received []runnercontract.JobOutputRequest
		http.DefaultTransport = outputRoundTrip(func(r *http.Request) (*http.Response, error) {
			defer func() { _ = r.Body.Close() }()
			var req runnercontract.JobOutputRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				return nil, err
			}
			rec := httptest.NewRecorder()
			if !recovered {
				rec.WriteHeader(http.StatusServiceUnavailable)
			} else if req.Output != "" {
				received = append(received, req)
			}
			return rec.Result(), nil
		})
		client := executor.NewClient("http://control.example.test", "token", "runner-1")
		client.ReportPreflight(t.Context(), "run-1", "apply", executor.PreflightNotices{LimitsReport: "launcher notice"})
		opening := "OpenTofu engine source\n"
		writeLogLine(t.Context(), client, Job{ID: "run-1"}, "apply", opening, io.Discard)
		recovered = true
		streamer := newStreamWriter(t.Context(), client, "run-1", "apply", nil)
		const engine = "engine output\n"
		_, _ = io.WriteString(streamer, engine)
		streamer.close()

		want := []string{"OpenTofu\nStackweaver apply\n\nStackweaver: launcher notice\n", opening, engine}
		if len(received) != len(want) {
			t.Fatalf("received %d chunks, want %d: %+v", len(received), len(want), received)
		}
		var offset int64
		for i, req := range received {
			if req.Output != want[i] || req.Offset == nil || *req.Offset != offset {
				t.Errorf("chunk %d = %+v, want %q at offset %d", i, req, want[i], offset)
			}
			offset += int64(len(want[i]))
		}
	})
}
