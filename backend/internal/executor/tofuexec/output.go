// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/logparser"
	"github.com/michielvha/stackweaver/core/settings"
)

const (
	logFlushInterval = time.Second
	logFlushBytes    = 4 << 10
	logRequestTime   = 10 * time.Second
	// The API accepts 4 MiB of JSON. A 512 KiB batch fits even at six encoded bytes per input byte.
	logRequestBytes   = 512 << 10
	longLineJSONLimit = (4 << 20) - (4 << 10) // Leave room for placement and request fields.
	phaseStateEvery   = 2 * time.Second

	// A refused batch can be replayed. An unconfirmed write consumes the failure count.
	logDrainFailures    = 3
	logDrainRefusalTime = 10 * time.Second

	bufferOmission = "[Some OpenTofu output was omitted because the log buffer filled]\n"
	sendOmission   = "[Some OpenTofu output may have been omitted after a failed log request]\n"
)

// Budget from the stop signal, including any log requests running during state upload.
// Leave time for the final phase state and for the outcome within the stop grace, also when OpenTofu ends at once.
var (
	logDrainAfterStop = 40 * time.Second
	logFinalAfterStop = 45 * time.Second
)

// streamWriter collects output from the engine's pipes while one sender posts it in order.
type streamWriter struct {
	client  *executor.Client
	jobID   string
	phase   string
	planned []logparser.PlannedResource

	mu           sync.Mutex
	lines        executor.LineSplitter
	pending      []string
	pendingBytes int
	tail         bytes.Buffer
	dropped      bool
	log          phaseLog

	ready     chan struct{}
	stop      chan struct{}
	done      chan struct{}
	nextState time.Time
}

func newStreamWriter(ctx context.Context, client *executor.Client, jobID, phase string, planned []logparser.PlannedResource) *streamWriter {
	w := &streamWriter{
		client: client, jobID: jobID, phase: phase, planned: planned,
		ready: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}),
	}
	w.lines.Line = w.queueLine
	go w.send(ctx, client.TakePendingOutput(phase))
	return w
}

// Write queues output that holds nothing to mask.
func (w *streamWriter) Write(p []byte) (int, error) {
	w.writeMasked(string(p), string(p))
	return len(p), nil
}

// writeMasked queues masked. The resources' states are read from both texts: a masked value can be a part of
// the engine's own words.
func (w *streamWriter) writeMasked(raw, masked string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log.write(raw, masked)
	_, _ = w.lines.Write([]byte(masked))
}

// writeDiagnostic queues an executor message after the engine's output, including any last fragment.
func (w *streamWriter) writeDiagnostic(line string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lines.Line = func(fragment string) { w.queueLine(fragment + "\n") }
	w.lines.Flush()
	w.lines.Line = w.queueLine
	w.queueLine(line)
}

// queueLine runs with mu held. Keep the latest lines if output outruns the API.
func (w *streamWriter) queueLine(line string) {
	if w.tail.Len()+len(line) > logRequestBytes {
		w.sealTail()
	}
	if len(line) > logRequestBytes {
		w.pending = append(w.pending, line)
	} else {
		if w.tail.Cap() == 0 {
			w.tail.Grow(logRequestBytes)
		}
		w.tail.WriteString(line)
	}
	w.pendingBytes += len(line)

	for w.pendingBytes > settings.DefaultJobLogMaxBytes {
		excess := w.pendingBytes - settings.DefaultJobLogMaxBytes
		head := w.pending[0]
		if excess >= len(head) {
			w.popPending()
		} else {
			// Evict through the next newline, or discard the batch if none remains.
			newline := strings.IndexByte(head[excess-1:], '\n')
			size := excess + newline
			if newline < 0 || size >= len(head) {
				w.popPending()
			} else {
				w.pending[0] = head[size:]
				w.pendingBytes -= size
			}
		}
		w.dropped = true
	}
	w.notifySender()
}

func (w *streamWriter) sealTail() {
	if w.tail.Len() != 0 {
		w.pending = append(w.pending, w.tail.String())
		w.tail.Reset()
	}
}

func (w *streamWriter) popPending() string {
	batch := w.pending[0]
	w.pending[0] = ""
	w.pending = w.pending[1:]
	w.pendingBytes -= len(batch)
	return batch
}

func (w *streamWriter) notifySender() {
	if w.pendingBytes >= logFlushBytes {
		select {
		case w.ready <- struct{}{}:
		default:
		}
	}
}

// close runs after the engine's pipes have drained.
func (w *streamWriter) close() {
	w.mu.Lock()
	w.lines.Flush()
	w.mu.Unlock()
	close(w.stop)
	<-w.done
}

func (w *streamWriter) send(ctx context.Context, diagnostics []runnercontract.JobOutputRequest) {
	defer close(w.done)
	drain, cancelDrain := executor.WithStopGrace(ctx, logDrainAfterStop)
	defer cancelDrain()
	final, cancelFinal := executor.WithStopGrace(ctx, logFinalAfterStop)
	defer cancelFinal()
	w.sendBatches(drain, final, diagnostics)
}

func (w *streamWriter) sendBatches(drain, final context.Context, diagnostics []runnercontract.JobOutputRequest) {
	ticker := time.NewTicker(logFlushInterval)
	defer ticker.Stop()
	var pending runnercontract.JobOutputRequest
	var refusalDeadline time.Time
	var draining, retry, stateDue, unacknowledged bool
	failures := 0
	for {
		if retry {
			ticker.Reset(logFlushInterval)
			select {
			case <-ticker.C:
			case <-drain.Done():
			}
		} else if !draining {
			select {
			case <-w.stop:
			case <-w.ready:
			case <-ticker.C:
			case <-drain.Done():
			}
		}
		if !draining {
			select {
			case <-w.stop:
				draining = true
				failures = 0
			default:
			}
		}
		if drain.Err() != nil {
			<-w.stop
			_ = w.reportState(final, unacknowledged || pending.Output != "" || len(diagnostics) != 0 || w.pendingBytes != 0)
			return
		}
		if !refusalDeadline.IsZero() && !time.Now().Before(refusalDeadline) {
			_ = w.reportState(final, true)
			return
		}
		if pending.Output == "" && len(diagnostics) != 0 {
			pending = diagnostics[0]
			diagnostics[0] = runnercontract.JobOutputRequest{}
			diagnostics = diagnostics[1:]
		}
		if pending.Output == "" {
			output := w.takeOutput()
			if output != "" && unacknowledged {
				output = sendOmission + output
			}
			pending = w.client.PositionOutput(w.jobID, runnercontract.JobOutputRequest{Output: output, Stream: w.phase})
		}
		if pending.Output == "" && draining {
			_ = w.reportState(final, unacknowledged)
			return
		}
		if pending.Output != "" {
			stateDue = true
			if err := w.post(drain, pending); err != nil {
				retry = true
				if outputRefused(err) || retryableLogChunk(err) {
					if draining && refusalDeadline.IsZero() {
						refusalDeadline = time.Now().Add(logDrainRefusalTime)
					}
					continue
				}
				refusalDeadline = time.Time{}
				pending = runnercontract.JobOutputRequest{}
				unacknowledged = true
				failures++
				if draining && failures >= logDrainFailures {
					_ = w.reportState(final, true)
					return
				}
				continue
			}
			pending = runnercontract.JobOutputRequest{}
			unacknowledged = false
			refusalDeadline = time.Time{}
		}
		retry = false
		failures = 0
		if !draining && stateDue && time.Now().After(w.nextState) {
			stateDue = w.reportState(drain, unacknowledged) != nil
			if !stateDue {
				unacknowledged = false
			}
		}
	}
}

// outputRefused reports whether the request was refused before it could be stored.
func outputRefused(err error) bool {
	if status, ok := errors.AsType[*executor.StatusError](err); ok {
		return status.Code == http.StatusTooManyRequests || status.Code == http.StatusUnauthorized
	}
	op, ok := errors.AsType[*net.OpError](err)
	return ok && op.Op == "dial" && errors.Is(err, syscall.ECONNREFUSED)
}

// A storage outage may have occurred after the append. Redis deduplicates replayed chunks.
func retryableLogChunk(err error) bool {
	status, ok := errors.AsType[*executor.StatusError](err)
	if !ok {
		return true
	}
	switch status.Code {
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func (w *streamWriter) takeOutput() string {
	w.mu.Lock()
	var output string
	if len(w.pending) > 0 {
		output = w.popPending()
	} else {
		output = w.tail.String()
		w.tail.Reset()
		w.pendingBytes = 0
	}
	dropped := w.dropped
	w.dropped = false
	w.notifySender()
	w.mu.Unlock()

	// The API ends every chunk with a newline. Send a long line in one piece if it fits.
	if len(output) > logRequestBytes {
		encoded, err := json.Marshal(output)
		if err != nil || len(encoded) > longLineJSONLimit {
			output = "[An OpenTofu line was omitted because it exceeded the API request limit]\n"
		}
	}
	if dropped {
		output = bufferOmission + output
	}
	return output
}

func (w *streamWriter) reportState(ctx context.Context, unacknowledged bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	began := time.Now()
	w.mu.Lock()
	var phaseOutput, maskedOutput string
	select {
	case <-w.stop:
		phaseOutput, maskedOutput = w.log.raw.String(), w.log.masked.String()
	default:
		phaseOutput, maskedOutput = w.log.raw.completeLines(), w.log.masked.completeLines()
	}
	w.mu.Unlock()

	req := runnercontract.JobOutputRequest{Stream: w.phase}
	if parsed, err := logparser.ParseMaskedApplyLogs(phaseOutput, maskedOutput, w.planned); err == nil {
		req.PhaseState = &runnercontract.PhaseState{Phase: w.phase, Resources: parsed.Resources, Summary: parsed.Summary}
	}
	// A long log takes a while to parse, so also wait ten times as long as this parse took.
	w.nextState = time.Now().Add(max(phaseStateEvery, 10*time.Since(began)))
	if unacknowledged {
		req.Output = sendOmission
	}
	if req.PhaseState != nil || req.Output != "" {
		return w.post(ctx, req)
	}
	return nil
}

func (w *streamWriter) post(ctx context.Context, req runnercontract.JobOutputRequest) error {
	ctx, cancel := context.WithTimeout(ctx, logRequestTime)
	defer cancel()
	err := w.client.OutputOnce(ctx, w.jobID, req)
	if err != nil {
		logger.Warnf("Sending job output: %v", err)
	}
	return err
}
