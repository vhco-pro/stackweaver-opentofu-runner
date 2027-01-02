// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package executor runs exactly one job (#933, D1, D2). It is given the server URL, the job id and
// a token valid for that job alone, fetches the job's artifacts itself, runs the engine with an
// allowlisted environment, streams output, uploads the plan, the state and the completion, and
// returns the job's outcome. The launcher calls it in its own process for the in-process driver and
// runs it as the `executor` subcommand of the runner binaries inside a container or pod for every
// other driver; either way it is the same code. Decrypted credentials travel API to executor only.
package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/readbody"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
)

// ErrJobStopped is the cause a job's context is canceled with when the API says the job is over for
// this executor: canceled, deleted, terminal, or its token revoked because a later attempt exists.
var ErrJobStopped = errors.New("the job was stopped")

var errArtifactSequenceExhausted = errors.New("artifact request sequence exhausted")

// capabilities are what this executor announces on every request.
var capabilities = strings.Join([]string{
	runnercontract.CapabilityPlaybookSnapshot,
	runnercontract.CapabilityBlob,
	runnercontract.CapabilityJobToken,
	runnercontract.CapabilityClaimRecovery,
	runnercontract.CapabilityProviderLockReadonly,
}, ",")

// Client speaks the runner control plane for one job.
type Client struct {
	verifiedPlaybookSnapshots atomic.Bool
	serverURL                 string
	token                     string
	// runnerID fills the runner_id member several request bodies still carry; the API trusts the
	// token, not the body.
	runnerID string
	http     *http.Client
	// placed is reported with the first output: where the executor runs (AC77). placedBy is the
	// placement a driver handed the executor in-process, which wins over the environment's.
	placedOnce sync.Once
	placedBy   *runnercontract.Placement
	// limitsReport is the in-process driver's limits report; a placed executor reads its own from
	// EnvLimitsReport.
	limitsReport    string
	applyLogStarted bool
	// Log positions are scoped to one attempt and phase. A reserved chunk keeps its position on retry.
	planLogOffset  atomic.Int64
	applyLogOffset atomic.Int64
	diagnosticMu   sync.Mutex
	diagnostics    map[string][]runnercontract.JobOutputRequest
	// reported records received committed-completion headers. retired records a terminal
	// disposition independently, including revocation after an acknowledgement was lost.
	reported         atomic.Bool
	retired          atomic.Bool
	sequenceMu       sync.Mutex
	artifactSequence int64
	// stateSequence numbers the state snapshots this executor sends for its apply attempt.
	stateSequence atomic.Int64
	// stateEnd is when the state's deliveries end after the job was stopped, set once it was.
	stateEndOnce sync.Once
	stateEnd     time.Time
}

// EnvPlaced is set by a driver that places the executor in a container or pod: the executor then
// reports its hostname (the container id or the pod name) and STACKWEAVER_NODE_NAME as the job's
// placement with its first output.
const EnvPlaced = "STACKWEAVER_PLACED"

// placement is what the executor knows of where it runs, or nil in-process.
func placement() *runnercontract.Placement {
	if os.Getenv(EnvPlaced) != "1" {
		return nil
	}
	host, _ := os.Hostname()
	return &runnercontract.Placement{PlacementID: host, Node: os.Getenv(EnvNodeName), ImageDigest: os.Getenv(EnvImageDigest)}
}

// EnvNodeName and EnvImageDigest are set by a driver that places the executor: the node or host
// the job runs on and the digest of the image it runs (#933, D4, AC77).
const (
	EnvNodeName    = "STACKWEAVER_NODE_NAME"
	EnvImageDigest = "STACKWEAVER_IMAGE_DIGEST"
)

// SetPlacement sets the placement the executor reports with its first output, for a driver that
// knows it better than the environment does (the in-process driver).
func (c *Client) SetPlacement(p *runnercontract.Placement) { c.placedBy = p }

// EnvLimitsReport is set by a driver that places the executor: which of the pool's limits it
// enforced and which it could not (#933, D4, AC24). The driver sets the same name
// (driver.EnvLimitsReport).
const EnvLimitsReport = "STACKWEAVER_LIMITS_REPORT"

// SetLimitsReport sets the limits report the executor writes before the job, for the in-process
// driver, which hands it over in memory.
func (c *Client) SetLimitsReport(report string) { c.limitsReport = report }

var executorTransport = func() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ExpectContinueTimeout = 5 * time.Second
	return transport
}()

// clientTransport is the executor's transport, or the process's default one where that was replaced
// by something other than a network transport.
func clientTransport() http.RoundTripper {
	if _, ok := http.DefaultTransport.(*http.Transport); !ok {
		return http.DefaultTransport
	}
	return executorTransport
}

// NewClient builds a client for serverURL authenticating with token, the job token of the attempt
// it executes.
func NewClient(serverURL, token, runnerID string) *Client {
	return &Client{
		serverURL: strings.TrimRight(serverURL, "/"),
		token:     token,
		runnerID:  runnerID,
		http:      &http.Client{Transport: clientTransport(), Timeout: 5 * time.Minute},
	}
}

// RunnerID is the runner the client reports for.
func (c *Client) RunnerID() string { return c.runnerID }

func (c *Client) newRequest(ctx context.Context, method, path, contentType string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.serverURL+path, body)
	if err != nil {
		return nil, fmt.Errorf("building %s %s: %w", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	announced := capabilities
	if c.verifiedPlaybookSnapshots.Load() {
		announced += "," + runnercontract.CapabilityVerifiedPlaybookSnapshot
	}
	req.Header.Set(runnercontract.CapabilitiesHeader, announced)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req, nil
}

// requestPolicy keeps replay-safe control requests separate from excluded writes.
type requestPolicy int

const (
	writeRequest requestPolicy = iota
	readRequest
	artifactRequest
	completionRequest
	cacheRequest
	checkpointRequest
	// stateRequest is a checkpointRequest whose 200 alone says that the state is stored.
	stateRequest
	// keepFileRequest is a checkpointRequest with a file as its body, which gets keepFileTimeout.
	keepFileRequest
	outputOnceRequest
	artifactUploadRequest
	logOutputRequest
)

// ArtifactUploadTimeout covers the API's five-minute upload deadline, one minute
// to write the reply, and time for the request to reach the API.
const ArtifactUploadTimeout = 6*time.Minute + 15*time.Second

// keepFileTimeout is how long one attempt to send a state file may take: the time the API gives it.
const keepFileTimeout = 15 * time.Minute

// ControlRetryBudget bounds delivery of an idempotent control operation.
const ControlRetryBudget = 2 * time.Minute

const controlRequestTimeout = 20 * time.Second

const requiredReadBudget = 5 * time.Minute

// do returns response headers even when the response refuses the request. Completion only
// needs committed HTTP 200 headers, so a lost optional body cannot erase the acknowledgement.
func (c *Client) do(req *http.Request, policy requestPolicy) ([]byte, http.Header, error) {
	client := c.http
	switch policy {
	case keepFileRequest:
		patient := *c.http
		patient.Timeout = keepFileTimeout
		client = &patient
	case artifactUploadRequest:
		patient := *c.http
		patient.Timeout = ArtifactUploadTimeout
		client = &patient
	case writeRequest, readRequest, artifactRequest, completionRequest, cacheRequest,
		checkpointRequest, stateRequest, outputOnceRequest, logOutputRequest:
		// These policies use the client's ordinary timeout.
	}
	resp, err := client.Do(req) //nolint:gosec // G704: the server URL is the operator-configured endpoint
	if err != nil {
		return nil, nil, fmt.Errorf("%s %s: %w", req.Method, req.URL.Path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if (policy == completionRequest || policy == stateRequest) && resp.StatusCode == http.StatusOK {
		return nil, resp.Header, nil
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.Header, fmt.Errorf("reading %s %s: %w", req.Method, req.URL.Path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 || policy == completionRequest {
		code, detail := runnercontract.DecodeError(body)
		return body, resp.Header, &StatusError{Code: resp.StatusCode, ErrorCode: code, Detail: detail, Body: string(body)}
	}
	return body, resp.Header, nil
}

// artifactHTTPClient keeps each physical artifact request under sequence control. Standard
// transports use a fresh HTTP/1 connection so neither reused-connection nor HTTP/2 stream
// recovery can silently replay a request. Redirects retain their policy and get a fresh sequence.
func (c *Client) artifactHTTPClient() (*http.Client, func()) {
	client := *c.http
	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	closeTransport := func() {}
	if standard, ok := transport.(*http.Transport); ok {
		isolated := standard.Clone()
		isolated.DisableKeepAlives = true
		isolated.Protocols = new(http.Protocols)
		isolated.Protocols.SetHTTP1(true)
		if isolated.TLSClientConfig != nil {
			isolated.TLSClientConfig.NextProtos = []string{"http/1.1"}
		}
		transport = isolated
		closeTransport = isolated.CloseIdleConnections
	}
	client.Transport = transport
	redirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if redirect != nil {
			if err := redirect(req, via); err != nil {
				return err
			}
		} else if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		sequence, err := c.nextArtifactSequence(0)
		if err != nil {
			return err
		}
		req.Header.Set(runnercontract.ArtifactSequenceHeader, strconv.FormatInt(sequence, 10))
		return nil
	}
	return &client, closeTransport
}

// StatusError is an HTTP answer that does not satisfy the operation's response contract.
type StatusError struct {
	Code      int
	ErrorCode string
	// Detail is the API's own sentence for a person, when the answer carries one.
	Detail string
	Body   string
}

func (e *StatusError) Error() string {
	if e.ErrorCode != "" {
		return fmt.Sprintf("status %d (%s)", e.Code, e.ErrorCode)
	}
	if e.Detail != "" {
		return fmt.Sprintf("status %d: %s", e.Code, e.Detail)
	}
	return fmt.Sprintf("status %d: %s", e.Code, truncate(e.Body, 300))
}

// Stops reports whether the answer means the job is over for this executor.
func (e *StatusError) Stops() bool {
	return e.Code == http.StatusForbidden &&
		(e.ErrorCode == runnercontract.ErrorCodeJobTokenRevoked || e.ErrorCode == runnercontract.ErrorCodeJobTerminal) ||
		e.Code == http.StatusNotFound && e.ErrorCode == runnercontract.ErrorCodeJobDeleted
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// Excluded writes retain the rolling-upgrade retry policy for 401, 502, 503 and 504.
// Replay-safe control requests additionally use the bounded policy below.
var (
	retryFirstWait = 100 * time.Millisecond
	retryMaxWait   = 5 * time.Second
	retryFor       = 2 * time.Minute
)

// retryable reports whether err is an answer of a rolling upgrade rather than of the API.
func retryable(err error) bool {
	var se *StatusError
	if !errors.As(err, &se) {
		return false
	}
	switch se.Code {
	case http.StatusUnauthorized, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// jittered is a wait drawn between half of wait and all of it. Executors that start retrying
// together (every job of a launcher, when a replica restarts) would otherwise send in step, and
// behind a round-robin balancer the same ones could keep reaching the replica of the old release.
func jittered(wait time.Duration) time.Duration {
	if wait <= 1 {
		return wait
	}
	return wait/2 + rand.N(wait/2+1) //nolint:gosec // G404: retry jitter, nothing secret depends on it
}

// retryWait waits before the next attempt and returns the wait after it, or false when ctx ends or
// the attempt would start past deadline.
func retryWait(ctx context.Context, wait time.Duration, deadline time.Time) (time.Duration, bool) {
	if time.Now().Add(wait).After(deadline) {
		return wait, false
	}
	t := time.NewTimer(jittered(wait))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return wait, false
	case <-t.C:
	}
	return min(wait*2, retryMaxWait), true
}

// controlRetryable includes interrupted responses, uncoded authentication failures and the answer of
// the rate limiter, which every request of the job counts towards.
func controlRetryable(err error) bool {
	if errors.Is(err, errArtifactSequenceExhausted) {
		return false
	}
	var status *StatusError
	if !errors.As(err, &status) {
		return true
	}
	return status.Code == http.StatusUnauthorized && status.ErrorCode == "" ||
		status.Code == http.StatusTooManyRequests ||
		status.Code == http.StatusInternalServerError ||
		status.Code == http.StatusBadGateway || status.Code == http.StatusServiceUnavailable ||
		status.Code == http.StatusGatewayTimeout
}

func (c *Client) recordRetirement(err error, policy requestPolicy) {
	var status *StatusError
	if errors.As(err, &status) && (status.Stops() ||
		policy == completionRequest && status.Code == http.StatusConflict && status.ErrorCode == runnercontract.ErrorCodeJobTerminal) {
		c.retired.Store(true)
	}
}

// nextArtifactSequence also adopts an authorized superseded response's sequence floor.
func (c *Client) nextArtifactSequence(latest int64) (int64, error) {
	c.sequenceMu.Lock()
	defer c.sequenceMu.Unlock()
	c.artifactSequence = max(c.artifactSequence, latest)
	if c.artifactSequence == math.MaxInt64 {
		return 0, errArtifactSequenceExhausted
	}
	c.artifactSequence++
	return c.artifactSequence, nil
}

func controlWait(ctx context.Context, wait time.Duration, deadline time.Time) (time.Duration, bool) {
	remaining := time.Until(deadline)
	if remaining <= 0 || ctx.Err() != nil {
		return wait, false
	}
	timer := time.NewTimer(min(jittered(wait), remaining))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return wait, false
	case <-timer.C:
		return min(wait*2, retryMaxWait), time.Now().Before(deadline) && ctx.Err() == nil
	}
}

// send retains the write policy and bounds replay-safe control attempts separately.
// Checkpoints keep the original reporting deadline for each upload, with a bounded retry window
// beginning at the first uncertain result.
func (c *Client) send(ctx context.Context, policy requestPolicy, method, path, contentType string, body []byte, header http.Header) ([]byte, error) {
	if body == nil {
		return c.sendBody(ctx, policy, method, path, contentType, nil, header)
	}
	return c.sendBody(ctx, policy, method, path, contentType, bytesBody(body), header)
}

// requestBody is a body that every attempt of a request reads from its start.
type requestBody struct {
	open func() io.Reader
	size int64
}

func bytesBody(data []byte) *requestBody {
	return &requestBody{open: func() io.Reader { return bytes.NewReader(data) }, size: int64(len(data))}
}

// sendBody is send with a body that need not be in memory. body is nil for a request without one.
func (c *Client) sendBody(ctx context.Context, policy requestPolicy, method, path, contentType string, body *requestBody, header http.Header) ([]byte, error) {
	if policy == readRequest || policy == artifactRequest {
		return c.readContent(ctx, path, policy, header, -1)
	}
	started := time.Now()
	deadline := started.Add(retryFor)
	checkpoint := policy == checkpointRequest || policy == stateRequest || policy == keepFileRequest
	ordinaryWrite := policy == writeRequest || policy == artifactUploadRequest
	longWrite := ordinaryWrite || policy == outputOnceRequest || checkpoint
	if !longWrite {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ControlRetryBudget)
		defer cancel()
		deadline, _ = ctx.Deadline()
	}
	wait := retryFirstWait
	checkpointRetryStarted := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var reader io.Reader
		if body != nil {
			reader = body.open()
		}
		requestCtx := ctx
		cancel := func() {}
		if !longWrite {
			requestCtx, cancel = context.WithTimeout(ctx, controlRequestTimeout)
		}
		req, err := c.newRequest(requestCtx, method, path, contentType, reader)
		if err != nil {
			cancel()
			return nil, err
		}
		if body != nil {
			req.ContentLength = body.size
		}
		for k, v := range header {
			req.Header[k] = v
		}
		out, responseHeaders, err := c.do(req, policy)
		cancel()
		if err == nil || policy == outputOnceRequest {
			return out, err
		}
		if checkpoint && !checkpointRetryStarted {
			deadline = time.Now().Add(retryFor)
			checkpointRetryStarted = true
		}
		shouldRetry := retryable(err)
		waitAgain := retryWait
		if !ordinaryWrite {
			c.recordRetirement(err, policy)
			shouldRetry = controlRetryable(err)
			waitAgain = controlWait
		}
		if !shouldRetry {
			return out, err
		}
		retryDeadline := deadline
		var status *StatusError
		if policy == artifactUploadRequest && responseHeaders.Get("Retry-After") != "" &&
			errors.As(err, &status) && status.Code == http.StatusServiceUnavailable {
			retryDeadline = started.Add(ArtifactUploadTimeout)
		}
		next, ok := waitAgain(ctx, wait, retryDeadline)
		if !ok {
			return out, err
		}
		wait = next
	}
}

func (c *Client) postJSON(ctx context.Context, policy requestPolicy, path string, v any) ([]byte, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("encoding %s: %w", path, err)
	}
	return c.send(ctx, policy, http.MethodPost, path, "application/json", body, nil)
}

func jobPath(jobID, rest string) string {
	return "/api/v2/runner/jobs/" + jobID + rest
}

// Status polls the job's status. stop is true when the job is over for this executor: the API
// reports it canceled, refuses the token with job-token-revoked or job-terminal, or answers 404
// with job-deleted. Every other failure is returned as an error to retry.
func (c *Client) Status(ctx context.Context, jobID string) (stop bool, err error) {
	return c.status(ctx, jobID, false)
}

// status is Status. stopping tells the API that the executor is stopping the run it was told to stop.
func (c *Client) status(ctx context.Context, jobID string, stopping bool) (stop bool, err error) {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := c.newRequest(reqCtx, http.MethodGet, jobPath(jobID, "/status"), "", nil)
	if err != nil {
		return false, err
	}
	if stopping {
		req.Header.Set(runnercontract.StoppingHeader, "true")
	}
	body, _, err := c.do(req, readRequest)
	if err != nil {
		var se *StatusError
		if errors.As(err, &se) && se.Stops() {
			return true, nil
		}
		return false, err
	}
	var out struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return false, fmt.Errorf("decoding the job status: %w", err)
	}
	if out.Status == "canceled" {
		return true, nil
	}
	return false, nil
}

// WatchCancellation polls the job's status every interval until ctx ends, and cancels the job with
// ErrJobStopped once the API says it is over. Errors are retried: the job's own timeout bounds how
// long an executor runs without an answer. For a run it then tells the API that it is stopping.
func (c *Client) WatchCancellation(ctx context.Context, jobID string, interval time.Duration, cancel context.CancelCauseFunc) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if stop, err := c.Status(ctx, jobID); err == nil && stop {
				cancel(ErrJobStopped)
				if strings.HasPrefix(jobID, "run-") {
					c.confirmStopping(context.WithoutCancel(ctx), jobID, interval)
				}
				return
			}
		}
	}
}

// stoppingBudget is how long an executor tries to tell the API that it is stopping. Its report at the end
// says more, so there is no need to go on for longer.
const stoppingBudget = 30 * time.Second

// confirmStopping tells the API that the executor is stopping its run, until an answer shows that the API
// heard it. The workspace of a lost apply is free sooner then. Without it the apply's own time limit counts.
func (c *Client) confirmStopping(ctx context.Context, jobID string, interval time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, stoppingBudget)
	defer cancel()
	for {
		if _, err := c.status(ctx, jobID, true); err == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// Artifacts fetches the job's artifacts into out and checks their contract version.
func (c *Client) Artifacts(ctx context.Context, jobID string, out any, version func() int) error {
	return c.artifacts(ctx, jobID, out, version, nil)
}

func (c *Client) artifacts(ctx context.Context, jobID string, out any, version func() int, header http.Header) error {
	body, err := c.send(ctx, artifactRequest, http.MethodGet, jobPath(jobID, "/artifacts"), "", nil, header)
	if err != nil {
		return fmt.Errorf("fetching artifacts: %w", err)
	}
	// The job's variables reach its play with every number as it was written; a double would round a
	// large integer.
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("decoding artifacts: %w", err)
	}
	if version != nil {
		if err := runnercontract.CheckVersion(version()); err != nil {
			return fmt.Errorf("refusing the job's artifacts: %w", err)
		}
	}
	return nil
}

// Output streams output lines, a typed event, or both.
func (c *Client) Output(ctx context.Context, jobID string, req runnercontract.JobOutputRequest) error {
	if !strings.HasPrefix(jobID, "run-") || (req.Stream != "plan" && req.Stream != "apply") ||
		req.PhaseState != nil || len(req.PrivateDiagnostics) != 0 || req.MutationProgress != nil ||
		(req.Output == "" && req.Placement != nil) {
		req = c.PositionOutput(jobID, req)
		policy := writeRequest
		if req.Offset != nil {
			policy = logOutputRequest
		}
		return c.output(ctx, jobID, req, policy)
	}

	c.diagnosticMu.Lock()
	defer c.diagnosticMu.Unlock()
	pending := c.diagnostics[req.Stream]
	if req.Output != "" {
		req = c.PositionOutput(jobID, req)
		size := len(req.Output)
		for _, chunk := range pending {
			size += len(chunk.Output)
		}
		if size > settings.DefaultJobLogMaxBytes {
			return errors.New("retaining run diagnostics: the log buffer is full")
		}
		pending = append(pending, req)
	}
	for len(pending) > 0 {
		err := c.output(ctx, jobID, pending[0], logOutputRequest)
		if err != nil && controlRetryable(err) {
			if c.diagnostics == nil {
				c.diagnostics = make(map[string][]runnercontract.JobOutputRequest)
			}
			c.diagnostics[req.Stream] = pending
			return err
		}
		pending[0] = runnercontract.JobOutputRequest{}
		pending = pending[1:]
		if err != nil && len(pending) == 0 {
			delete(c.diagnostics, req.Stream)
			return err
		}
	}
	delete(c.diagnostics, req.Stream)
	return nil
}

// TakePendingOutput hands the phase sender the inline diagnostics that were not acknowledged.
func (c *Client) TakePendingOutput(phase string) []runnercontract.JobOutputRequest {
	c.diagnosticMu.Lock()
	defer c.diagnosticMu.Unlock()
	pending := c.diagnostics[phase]
	delete(c.diagnostics, phase)
	return pending
}

// PositionOutput assigns an OpenTofu log chunk its byte position before the first send.
func (c *Client) PositionOutput(jobID string, req runnercontract.JobOutputRequest) runnercontract.JobOutputRequest {
	if !strings.HasPrefix(jobID, "run-") || req.Output == "" || req.Offset != nil ||
		(req.Stream != "plan" && req.Stream != "apply") {
		return req
	}
	counter := &c.planLogOffset
	if req.Stream == "apply" {
		counter = &c.applyLogOffset
	}
	// Count the bytes the API decodes even if the engine wrote invalid UTF-8.
	req.Output = strings.ToValidUTF8(req.Output, "\uFFFD")
	size := int64(len(req.Output))
	position := counter.Add(size) - size
	req.Offset = &position
	return req
}

// OutputOnce sends one output request so the caller can decide whether replaying it is safe.
func (c *Client) OutputOnce(ctx context.Context, jobID string, req runnercontract.JobOutputRequest) error {
	return c.output(ctx, jobID, req, outputOnceRequest)
}

func (c *Client) output(ctx context.Context, jobID string, req runnercontract.JobOutputRequest, policy requestPolicy) error {
	req.RunnerID = c.runnerID
	c.placedOnce.Do(func() {
		req.Placement = c.placedBy
		if req.Placement == nil {
			req.Placement = placement()
		}
	})
	path := jobPath(jobID, "/output")
	if strings.HasPrefix(jobID, "run-") || req.Output == "" {
		_, err := c.postJSON(ctx, policy, path, req)
		return err
	}

	return c.sendOutput(ctx, policy, path, req, strings.HasPrefix(jobID, runnercontract.WorkItemPrefix))
}

// sendOutput checks the complete encoded request, including the placement metadata.
// Work items can batch several lines. Split an oversized batch at a newline before
// deciding whether an individual line needs an omission notice.
func (c *Client) sendOutput(ctx context.Context, policy requestPolicy, path string, req runnercontract.JobOutputRequest, batched bool) error {
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(req); err != nil {
		return fmt.Errorf("encoding %s: %w", path, err)
	}
	if body.Len() > MaxLineBytes {
		if batched {
			// Ignore a trailing newline and split near the middle to keep the number
			// of requests small even when a write holds many short lines.
			lines := strings.TrimSuffix(req.Output, "\n")
			mid := len(lines) / 2
			at := strings.LastIndexByte(lines[:mid], '\n')
			if at < 0 {
				if next := strings.IndexByte(lines[mid:], '\n'); next >= 0 {
					at = mid + next
				}
			}
			if at >= 0 {
				first := req
				first.Output = req.Output[:at+1]
				err := c.sendOutput(ctx, policy, path, first, batched)
				req.Output = req.Output[at+1:]
				req.Placement = nil
				return errors.Join(err, c.sendOutput(ctx, policy, path, req, batched))
			}
		}
		req.Output = "[output was omitted because it exceeded the 4 MiB request limit]\n"
		_, err := c.postJSON(ctx, policy, path, req)
		return err
	}
	_, err := c.send(ctx, policy, http.MethodPost, path, "application/json", body.Bytes(), nil)
	return err
}

// Event records an event the executor writes itself (Ansible preparation events).
func (c *Client) Event(ctx context.Context, jobID string, ev runnercontract.JobEventRequest) error {
	_, err := c.postJSON(ctx, writeRequest, jobPath(jobID, "/events"), ev)
	return err
}

// Complete reports the job's outcome.
func (c *Client) Complete(ctx context.Context, jobID string, req runnercontract.JobCompleteRequest) error {
	body, err := c.encodeReport(req)
	if err != nil {
		return err
	}
	return c.complete(ctx, jobID, body)
}

// complete is Complete for an encoded report.
func (c *Client) complete(ctx context.Context, jobID string, body []byte) error {
	_, err := c.send(ctx, completionRequest, http.MethodPost, jobPath(jobID, "/complete"), "application/json", body, nil)
	if err == nil {
		c.reported.Store(true)
	}
	return err
}

// What an executor still sends after its placement was stopped fits in what runnercontract.StopGrace
// leaves after OpenTofu had to be killed: first the state, then the outcome. The state gets most of it, because only the executor has
// it, while the launcher can report the outcome in its place.
const (
	stateAfterStop   = 45 * time.Second
	outcomeAfterStop = 10 * time.Second
)

// outlasting is ctx for a report that is still sent after ctx ends: it ends at the time end gives then.
func outlasting(ctx context.Context, end func() time.Time) (context.Context, context.CancelFunc) {
	report, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		timer := time.NewTimer(time.Until(end()))
		defer timer.Stop()
		select {
		case <-timer.C:
			cancel()
		case <-report.Done():
		}
	})
	return report, func() {
		if stop() {
			close(done)
		}
		cancel()
		<-done
	}
}

// WithStopGrace keeps a delivery context alive until grace has elapsed after ctx ends.
func WithStopGrace(ctx context.Context, grace time.Duration) (context.Context, context.CancelFunc) {
	return outlasting(ctx, func() time.Time { return time.Now().Add(grace) })
}

// deliveringState is outlasting for the state. All files an apply left share the one stateAfterStop.
func (c *Client) deliveringState(ctx context.Context) (context.Context, context.CancelFunc) {
	return outlasting(ctx, func() time.Time {
		c.stateEndOnce.Do(func() { c.stateEnd = time.Now().Add(stateAfterStop) })
		return c.stateEnd
	})
}

// storing is report for all attempts to store a state. Once ctx ended, it ends when stateBusyAfterStop
// passed without the upload getting further than ever before: neither a request that hangs nor ones that
// fail and start again may use up the time left for keeping the state. body is state for sendBody.
func storing(ctx, report context.Context, state []byte) (upload context.Context, body *requestBody, cancel context.CancelFunc) {
	upload, cancelUpload := context.WithCancel(report)
	progress := make(chan struct{}, 1)
	stop := context.AfterFunc(ctx, func() {
		timer := time.NewTimer(stateBusyAfterStop)
		defer timer.Stop()
		for {
			select {
			case <-progress:
				timer.Reset(stateBusyAfterStop)
			case <-timer.C:
				cancelUpload()
				return
			case <-upload.Done():
				return
			}
		}
	})
	var furthest atomic.Int64
	further := func(sent int64) {
		if sent <= furthest.Load() {
			return
		}
		furthest.Store(sent)
		select {
		case progress <- struct{}{}:
		default:
		}
	}
	body = &requestBody{size: int64(len(state)), open: func() io.Reader {
		return &countingReader{Reader: bytes.NewReader(state), read: further}
	}}
	return upload, body, func() { stop(); cancelUpload() }
}

// countingReader calls read with how much was read from it so far.
type countingReader struct {
	io.Reader
	sent int64
	read func(sent int64)
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.sent += int64(n)
	r.read(r.sent)
	return n, err
}

// Deliver reports the job's outcome and holds it while the API cannot be reached, because only the
// executor knows how the job ended: a launcher that reports in its place can only call it failed.
// Once ctx ends (the driver is stopping the placement) it goes on for a moment, so a stopped job still
// records how it ended. An API that answers with an error of its own gets one retry budget and the
// launcher reports after that, so a completion the API cannot store does not hold the job until its
// timeout.
func (c *Client) Deliver(ctx context.Context, jobID string, req runnercontract.JobCompleteRequest) error {
	report, cancel := WithStopGrace(ctx, outcomeAfterStop)
	defer cancel()
	body, err := c.encodeReport(req)
	if err != nil {
		return err
	}
	if len(body) >= largeReportBytes {
		return c.deliverLarge(report, jobID, req, body)
	}
	for {
		round, stop := context.WithTimeout(report, ControlRetryBudget)
		err := c.complete(round, jobID, body)
		stop()
		if err == nil || report.Err() != nil || !unreachable(err) {
			return err
		}
		pause(report, retryMaxWait)
	}
}

// unreachable reports whether err says the API could not be reached, rather than that it answered:
// a request without an answer, or a gateway's answer or an unknown token during an upgrade.
func unreachable(err error) bool {
	var status *StatusError
	if errors.As(err, &status) {
		return status.Code != http.StatusInternalServerError && controlRetryable(err)
	}
	var request *url.Error
	return errors.As(err, &request) || errors.Is(err, context.DeadlineExceeded)
}

// pause waits for d, or until ctx ends.
func pause(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// ExitCode returns the outcome after confirmed delivery, ExitStopped after a terminal
// disposition, or ExitUnreported so the launcher can recover a missing completion, a canceled one
// included: the launcher's report leaves a job that was canceled as it is.
func (c *Client) ExitCode(status string) int {
	if c.retired.Load() {
		return ExitStopped
	}
	if !c.reported.Load() {
		return ExitUnreported
	}
	return ExitCode(status)
}

// UploadState uploads a state file as a raw body. An uncertain result is sent again: a repeated
// upload stores the same state as one more version, a lost one leaves none.
func (c *Client) UploadState(ctx context.Context, jobID string, state []byte) error {
	_, err := c.send(ctx, stateRequest, http.MethodPost, jobPath(jobID, "/state"), "application/octet-stream", state, nil)
	return err
}

// StateKeptError says that the API did not make a state the workspace's current state and kept it
// for a person to recover.
type StateKeptError struct {
	// ID is the kept state's ID, empty when the API's answer did not carry one.
	ID string
	// Reason is the code the state upload was refused with.
	Reason string
}

func (e *StateKeptError) Error() string {
	return "the state was not made the workspace's current state and is kept (" + e.Reason + ")"
}

const (
	// stateHeldFor is how long a state upload is sent again while somebody else holds the workspace.
	stateHeldFor = 2 * time.Minute
	// stateBusyAfterStop is how long a stopped executor still tries to store a state without getting any
	// further. It leaves most of stateAfterStop for keeping the state.
	stateBusyAfterStop = 15 * time.Second
	// stateCutOffSends is how often a state upload is sent again after a 400 without a code: its
	// body was cut off on the way, or an older API answered.
	stateCutOffSends = 3
)

// SaveState delivers a state an apply left: the executor holds the only copy, so it goes on until
// the API has stored the state, has kept it, or refuses both for good. Once ctx ends it goes on for
// a moment, and has the state kept rather than wait for a workspace that something else holds or for a
// request that hangs. final marks the state sent after the engine exited by itself when nothing else the
// attempt left follows it. retrying is called once, when the first round of attempts has failed.
//
// Every snapshot gets the next sequence number, which its retries and its keep request carry too,
// and is sent with its SHA-256. What follows an answer is runnercontract.ClassifyStateUpload: a
// temporary refusal is sent again, and a state the API will not make current is handed to the
// kept-state route. A state that was kept is reported as a *StateKeptError, because the workspace
// does not show what the apply did.
func (c *Client) SaveState(ctx context.Context, jobID string, state []byte, final bool, retrying func(error)) error {
	report, cancel := c.deliveringState(ctx)
	defer cancel()
	sum := sha256.Sum256(state)
	header := http.Header{}
	header.Set(runnercontract.StateSequenceHeader, strconv.FormatInt(c.stateSequence.Add(1), 10))
	header.Set(runnercontract.StateDigestHeader, hex.EncodeToString(sum[:]))
	if final {
		header.Set(runnercontract.StateFinalHeader, "true")
	}
	upload, body, done := storing(ctx, report, state)
	defer done()
	var heldSince time.Time
	var refusal error // the last answer of the API
	cutOff := 0
	for {
		_, err := c.sendBody(upload, stateRequest, http.MethodPost, jobPath(jobID, "/state"), "application/octet-stream", body, header)
		if err == nil || report.Err() != nil {
			return err
		}
		if _, answered := errors.AsType[*StatusError](err); answered || refusal == nil {
			refusal = err
		}
		if upload.Err() != nil {
			return c.keepRefused(report, jobID, state, header, refusal)
		}
		switch stateAnswer(err) {
		case runnercontract.StateSendAgain:
		case runnercontract.StateSendAgainBriefly:
			if heldSince.IsZero() {
				heldSince = time.Now()
			}
			if ctx.Err() != nil || time.Since(heldSince) >= stateHeldFor {
				return c.keepRefused(report, jobID, state, header, err)
			}
		case runnercontract.StateSendAgainThrice:
			if cutOff++; cutOff > stateCutOffSends {
				return c.keepRefused(report, jobID, state, header, err)
			}
		case runnercontract.StateKeep, runnercontract.StateStored:
			// An error is never a stored state; anything the table does not send again is kept.
			return c.keepRefused(report, jobID, state, header, err)
		}
		if retrying != nil {
			retrying(err)
			retrying = nil
		}
		pause(upload, retryMaxWait)
	}
}

// stateAnswer is what the contract's code table says about a failed request to a state route. An
// answer every control request is sent again on, such as an authentication failure without a code
// during an upgrade, is temporary here too.
func stateAnswer(err error) runnercontract.StateUploadAnswer {
	var status *StatusError
	if !errors.As(err, &status) || controlRetryable(err) {
		return runnercontract.StateSendAgain
	}
	return runnercontract.ClassifyStateUpload(status.Code, status.ErrorCode)
}

// keepRefused hands a state the API refused as the workspace's current state to the kept-state route,
// with the headers of its upload and the refusal's code.
func (c *Client) keepRefused(ctx context.Context, jobID string, state []byte, upload http.Header, refusal error) error {
	reason := runnercontract.KeptStateReasonUnknown
	var status *StatusError
	if errors.As(refusal, &status) && status.ErrorCode != "" {
		reason = status.ErrorCode
	}
	return c.keep(ctx, checkpointRequest, jobID, bytesBody(state), upload, reason, fmt.Errorf("the state upload failed (%w)", refusal))
}

// StateFile is a file an apply left that cannot become the workspace's current state.
type StateFile struct {
	File *os.File
	Size int64
	// SHA256 is the digest of its first Size bytes.
	SHA256 [sha256.Size]byte
	// Reason is the runnercontract code it is kept with.
	Reason string
	// Err says why the file cannot become current.
	Err error
}

// KeepStateFiles has the API keep files that were never offered as the current state, without reading
// one into memory. They are sent in their order. all says that they are, with what was delivered before
// them, everything the apply left: the last one is then the attempt's final state, unless one before it
// could not be kept. Like SaveState it goes on for a moment once ctx ends. Its error is a
// *StateKeptError when all were delivered and at least one of them was kept.
func (c *Client) KeepStateFiles(ctx context.Context, jobID string, files []StateFile, all bool) error {
	report, cancel := c.deliveringState(ctx)
	defer cancel()
	var kept *StateKeptError
	var lost []error
	for i, f := range files {
		header := http.Header{}
		header.Set(runnercontract.StateSequenceHeader, strconv.FormatInt(c.stateSequence.Add(1), 10))
		header.Set(runnercontract.StateDigestHeader, hex.EncodeToString(f.SHA256[:]))
		if all && len(lost) == 0 && i == len(files)-1 {
			header.Set(runnercontract.StateFinalHeader, "true")
		}
		body := &requestBody{open: func() io.Reader { return io.NewSectionReader(f.File, 0, f.Size) }, size: f.Size}
		if err := c.keep(report, keepFileRequest, jobID, body, header, f.Reason, f.Err); err != nil && !errors.As(err, &kept) {
			lost = append(lost, err)
		}
	}
	if len(lost) > 0 {
		return errors.Join(lost...)
	}
	if kept == nil {
		return nil // not the typed nil
	}
	return kept
}

// keep sends a state that cannot become current to the kept-state route with the headers of its upload
// and reason. why says what stands in its way. It returns a *StateKeptError once the state is kept, nil
// when the API already stored these bytes as a state version, as when the answer to their upload was
// lost, and the keep's own refusal, with the upload's, when the API takes it on neither route.
func (c *Client) keep(ctx context.Context, policy requestPolicy, jobID string, state *requestBody, upload http.Header, reason string, why error) error {
	header := upload.Clone()
	header.Set(runnercontract.KeptStateReasonHeader, reason)
	cutOff := 0
	for {
		body, err := c.sendBody(ctx, policy, http.MethodPost, jobPath(jobID, "/kept-state"), "application/octet-stream", state, header)
		if err == nil {
			var answer struct {
				Meta struct {
					ID     string `json:"id"`
					Stored bool   `json:"stored"`
				} `json:"meta"`
			}
			_ = json.Unmarshal(body, &answer) // without one the state was kept, under an unknown ID
			if answer.Meta.Stored {
				return nil
			}
			return &StateKeptError{ID: answer.Meta.ID, Reason: reason}
		}
		if ctx.Err() != nil {
			return fmt.Errorf("%w and keeping the state did not finish: %w", why, err)
		}
		switch stateAnswer(err) {
		case runnercontract.StateSendAgain:
		case runnercontract.StateSendAgainThrice:
			if cutOff++; cutOff > stateCutOffSends {
				return fmt.Errorf("%w and the state could not be kept: %w", why, err)
			}
		case runnercontract.StateSendAgainBriefly, runnercontract.StateKeep, runnercontract.StateStored:
			return fmt.Errorf("%w and the state could not be kept: %w", why, err)
		}
		pause(ctx, retryMaxWait)
	}
}

// UploadPlan uploads the plan phase's saved plan.
func (c *Client) UploadPlan(ctx context.Context, jobID string, plan []byte) error {
	return c.UploadBoundPlan(ctx, jobID, plan, "", "")
}

// UploadBoundPlan carries the verified planner invocation with the saved plan.
func (c *Client) UploadBoundPlan(ctx context.Context, jobID string, plan []byte, invocationSHA256, engineSHA256 string) error {
	header := http.Header{}
	if invocationSHA256 != "" {
		header.Set(runnercontract.PlanInvocationHeader, invocationSHA256)
		header.Set(runnercontract.PlanEngineHeader, engineSHA256)
	}
	_, err := c.send(ctx, artifactUploadRequest, http.MethodPost, jobPath(jobID, "/plan"), "application/octet-stream", plan, header)
	return err
}

// UploadSnapshot uploads a snapshot with its commit, branch when captured at branch head,
// and what the capture records of its content. It may write past the end
// of data, which the caller gives up.
func (c *Client) UploadSnapshot(ctx context.Context, jobID, commit, branch string, manifest runnercontract.CaptureManifest, data []byte) error {
	encoded, err := manifest.Encode()
	if err != nil {
		return err
	}
	header := http.Header{}
	// Let the server refuse a busy registry capture before we send the archive.
	header.Set("Expect", "100-continue")
	header.Set(runnercontract.HeaderSnapshotManifestSize, strconv.Itoa(len(encoded)))
	header.Set(runnercontract.HeaderSnapshotCommit, commit)
	if branch != "" {
		header.Set(runnercontract.HeaderSnapshotBranch, branch)
	}
	if _, err := c.send(ctx, artifactUploadRequest, http.MethodPost, jobPath(jobID, "/snapshot"), "application/gzip", append(data, encoded...), header); err != nil {
		return fmt.Errorf("uploading the snapshot: %w", err)
	}
	return nil
}

// preparationBusyRounds is how many retry windows a prepared upload waits for a place: 16 minutes.
const preparationBusyRounds = 8

// UploadPreparation delivers a preparation: the prepared archive followed by its result.
func (c *Client) UploadPreparation(ctx context.Context, jobID string, archive, result []byte) error {
	header := http.Header{}
	header.Set("Expect", "100-continue")
	header.Set(runnercontract.HeaderPreparationResultSize, strconv.Itoa(len(result)))
	body := slices.Concat(archive, result)
	// The places for uploads are shared with other organizations, so a busy answer is waited out
	// for longer than a rolling upgrade takes.
	deadline := time.Now().Add(preparationBusyRounds * retryFor)
	for {
		_, err := c.send(ctx, writeRequest, http.MethodPost, jobPath(jobID, "/snapshot"), "application/gzip", body, header)
		var status *StatusError
		if errors.As(err, &status) && status.Code == http.StatusServiceUnavailable && time.Now().Before(deadline) && ctx.Err() == nil {
			continue
		}
		if err != nil {
			return fmt.Errorf("uploading the prepared files: %w", err)
		}
		return nil
	}
}

// Get fetches an API path, such as a plan descriptor's or a playbook snapshot's.
func (c *Client) Get(ctx context.Context, path string) ([]byte, error) {
	return c.send(ctx, readRequest, http.MethodGet, path, "", nil, nil)
}

// Blob fetches an artifact too large to inline and checks it against its sha256 before returning
// it: the executor trusts neither the transport nor the store.
func (c *Client) Blob(ctx context.Context, ref runnercontract.BlobRef) ([]byte, error) {
	header := make(http.Header)
	expectedSize := int64(-1)
	if ref.SHA256 != "" {
		digest, err := hex.DecodeString(ref.SHA256)
		if err != nil || len(digest) != sha256.Size || ref.SHA256 != strings.ToLower(ref.SHA256) || ref.SizeBytes < 0 {
			return nil, errors.New("blob reference has an invalid digest or size")
		}
		header.Set("If-Match", "\""+ref.SHA256+"\"")
		expectedSize = ref.SizeBytes
	}
	data, err := c.readContent(ctx, ref.Path, readRequest, header, expectedSize)
	if err != nil {
		return nil, fmt.Errorf("fetching blob %s: %w", ref.Path, err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); ref.SHA256 != "" && got != ref.SHA256 {
		return nil, fmt.Errorf("blob %s has sha256 %s, want %s", ref.Path, got, ref.SHA256)
	}
	return data, nil
}

// Download streams required content to dest, bounded by maxBytes and the job context.
// Acquisition retries share five minutes. A successful body can outlive that allowance.
func (c *Client) Download(ctx context.Context, path, dest string, maxBytes int64) error {
	return c.download(ctx, path, dest, maxBytes, readRequest, nil)
}

// ErrDownloadContentChanged means that the complete body differs from the assigned artifact.
var ErrDownloadContentChanged = errors.New("download content changed")

// RequireVerifiedPlaybookSnapshots opts the Ansible job image into snapshot validation.
func (c *Client) RequireVerifiedPlaybookSnapshots() { c.verifiedPlaybookSnapshots.Store(true) }

type downloadVerification struct {
	runnercontract.BlobRef
	validator string
}

// DownloadVerified streams an assigned artifact to disk with one validator and acquisition deadline.
func (c *Client) DownloadVerified(ctx context.Context, ref runnercontract.BlobRef, validator, dest string, maxBytes int64) error {
	digest, err := hex.DecodeString(ref.SHA256)
	if err != nil || len(digest) != sha256.Size || ref.SHA256 != strings.ToLower(ref.SHA256) || ref.SizeBytes <= 0 || ref.SizeBytes > maxBytes ||
		len(validator) < 3 || strings.Count(validator, "\"") != 2 || validator[0] != '"' || validator[len(validator)-1] != '"' {
		return errors.New("download reference has an invalid digest or size")
	}
	return c.download(ctx, ref.Path, dest, ref.SizeBytes, readRequest, &downloadVerification{BlobRef: ref, validator: validator})
}

func acquisitionDeadline(ctx context.Context, budget time.Duration) time.Time {
	deadline := time.Now().Add(budget)
	if parent, ok := ctx.Deadline(); ok && parent.Before(deadline) {
		return parent
	}
	return deadline
}

func acquisitionError(ctx context.Context, path string, last error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("acquiring %s: %w", path, errors.Join(context.DeadlineExceeded, last))
}

// openContent retries acquisition against one deadline. Required reads may spend the remaining
// allowance in storage or hashing before headers. Optional cache attempts retain twenty seconds.
func (c *Client) openContent(ctx context.Context, path string, policy requestPolicy, header http.Header, deadline time.Time) (*http.Response, error) {
	wait := retryFirstWait
	var latest int64
	var last error
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, acquisitionError(ctx, path, last)
		}
		requestCtx, cancel := context.WithCancel(ctx)
		req, err := c.newRequest(requestCtx, http.MethodGet, path, "", nil)
		if err != nil {
			cancel()
			return nil, err
		}
		for key, values := range header {
			req.Header[key] = values
		}
		if policy == artifactRequest {
			sequence, err := c.nextArtifactSequence(latest)
			if err != nil {
				cancel()
				return nil, err
			}
			req.Header.Set(runnercontract.ArtifactSequenceHeader, strconv.FormatInt(sequence, 10))
		}
		client := *c.http
		closeTransport := func() {}
		if policy == artifactRequest {
			isolated, closeIsolated := c.artifactHTTPClient()
			client = *isolated
			closeTransport = closeIsolated
		}
		client.Timeout = 0
		allowance := remaining
		if policy == cacheRequest {
			allowance = min(controlRequestTimeout, remaining)
		}
		timedOut := make(chan struct{})
		timer := time.AfterFunc(allowance, func() { cancel(); close(timedOut) })
		resp, err := client.Do(req) //nolint:gosec // G704: the server URL is the operator-configured endpoint
		if err == nil && (resp.StatusCode < 200 || resp.StatusCode > 299) {
			// A complete error document preserves explicit refusal codes with long details.
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			code, detail := runnercontract.DecodeError(body)
			err = &StatusError{Code: resp.StatusCode, ErrorCode: code, Detail: detail, Body: strings.TrimSpace(string(body))}
			if readErr != nil {
				err = fmt.Errorf("reading %s: %w", path, readErr)
			}
		}
		if !timer.Stop() {
			<-timedOut
		}
		if err == nil && requestCtx.Err() == nil {
			resp.Body = readbody.New(requestCtx, resp.Body, func() { cancel(); closeTransport() })
			return resp, nil
		}
		if err == nil {
			_ = resp.Body.Close()
			err = requestCtx.Err()
		}
		cancel()
		closeTransport()
		c.recordRetirement(err, policy)
		shouldRetry := controlRetryable(err)
		var status *StatusError
		if policy == artifactRequest && errors.As(err, &status) && status.Code == http.StatusConflict && status.ErrorCode == runnercontract.ErrorCodeArtifactReadSuperseded {
			parsed, parseErr := strconv.ParseInt(resp.Header.Get(runnercontract.ArtifactSequenceHeader), 10, 64)
			if parseErr != nil || parsed <= 0 {
				return nil, errors.New("superseded artifact response has an invalid sequence")
			}
			latest = parsed
			shouldRetry = true
		}
		if !shouldRetry {
			return nil, err
		}
		last = err
		next, ok := controlWait(ctx, wait, deadline)
		if !ok {
			return nil, acquisitionError(ctx, path, last)
		}
		wait = next
	}
}

// readContent retries interrupted bodies against the original acquisition deadline. A nonnegative
// expectedSize also requires a complete body of exactly that size before a blob can be used.
func (c *Client) readContent(ctx context.Context, path string, policy requestPolicy, header http.Header, expectedSize int64) ([]byte, error) {
	deadline := acquisitionDeadline(ctx, requiredReadBudget)
	wait := retryFirstWait
	for {
		resp, err := c.openContent(ctx, path, policy, header, deadline)
		if err != nil {
			return nil, err
		}
		var reader io.Reader = resp.Body
		if expectedSize >= 0 && expectedSize < math.MaxInt64 {
			reader = io.LimitReader(reader, expectedSize+1)
		}
		data, err := io.ReadAll(reader)
		_ = resp.Body.Close()
		if err == nil && expectedSize >= 0 {
			if int64(len(data)) > expectedSize {
				return nil, fmt.Errorf("%s exceeds its %d byte reference", path, expectedSize)
			}
			if int64(len(data)) < expectedSize {
				err = io.ErrUnexpectedEOF
			}
		}
		if err == nil {
			return data, nil
		}
		next, ok := controlWait(ctx, wait, deadline)
		if !ok {
			return nil, acquisitionError(ctx, path, err)
		}
		wait = next
	}
}

func (c *Client) download(ctx context.Context, path, dest string, maxBytes int64, policy requestPolicy, ref *downloadVerification) error {
	if maxBytes < 0 {
		return errors.New("download size limit must be nonnegative")
	}
	budget := requiredReadBudget
	if policy == cacheRequest {
		budget = ControlRetryBudget
	}
	deadline := acquisitionDeadline(ctx, budget)
	wait := retryFirstWait
	var header http.Header
	if ref != nil {
		header = http.Header{"If-Match": {ref.validator}}
	}
	for {
		resp, err := c.openContent(ctx, path, policy, header, deadline)
		if err != nil {
			return err
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // G304: dest is inside the job's own work directory
		if err != nil {
			_ = resp.Body.Close()
			return fmt.Errorf("creating %s: %w", dest, err)
		}
		var writer io.Writer = out
		digest := sha256.New()
		if ref != nil {
			writer = io.MultiWriter(out, digest)
		}
		written, copyErr := io.Copy(writer, io.LimitReader(resp.Body, min(maxBytes, math.MaxInt64-1)+1))
		closeErr := out.Close()
		_ = resp.Body.Close()
		if ref != nil && copyErr == nil {
			switch {
			case written < ref.SizeBytes:
				copyErr = io.ErrUnexpectedEOF
			case written > ref.SizeBytes || hex.EncodeToString(digest.Sum(nil)) != ref.SHA256:
				_ = os.Remove(dest)
				return ErrDownloadContentChanged
			}
		}
		if copyErr == nil && closeErr == nil && written <= maxBytes {
			return nil
		}
		_ = os.Remove(dest)
		if written > maxBytes {
			return fmt.Errorf("%s is larger than the %d byte limit", path, maxBytes)
		}
		if closeErr != nil {
			return fmt.Errorf("closing %s: %w", dest, closeErr)
		}
		var fileErr *os.PathError
		if errors.As(copyErr, &fileErr) {
			return fmt.Errorf("writing %s: %w", dest, copyErr)
		}
		next, ok := controlWait(ctx, wait, deadline)
		if !ok {
			return acquisitionError(ctx, path, copyErr)
		}
		wait = next
	}
}

// ApplyLogHeader opens the apply stream once. Terraform and OpenTofu skip
// three lines. Preflight can write before the engine and its source are known.
func (c *Client) ApplyLogHeader(engineLine string) string {
	if c.applyLogStarted {
		return engineLine
	}
	c.applyLogStarted = true
	if engineLine == "" {
		engineLine = "OpenTofu\n"
	}
	return engineLine + "Stackweaver apply\n\n"
}

// ReportRefusal writes why the executor refuses its job into the job's output, so the run or job
// shows the reason beside its failure (AC72). A refusal over the contract version names the fix.
func (c *Client) ReportRefusal(ctx context.Context, jobID, stream string, err error) {
	message := "refusing this job: " + err.Error()
	if errors.Is(err, runnercontract.ErrUnknownVersion) {
		message = fmt.Sprintf("refusing this job: %v. The API speaks a job contract this job image does not; upgrade the job image to the API's release.", err)
	}
	reportCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_ = c.Output(reportCtx, jobID, runnercontract.JobOutputRequest{Output: c.preflightLine(stream, message), Stream: stream})
}

// Preflight runs the local checks and reports their notices before the job starts.
func (c *Client) Preflight(ctx context.Context, jobID, stream string) bool {
	if !c.CheckPreflight(ctx, jobID, stream) {
		return false
	}
	c.ReportPreflight(ctx, jobID, stream, c.PreflightNotices())
	return true
}

// CheckPreflight checks the launcher environment and reports a refusal if the job cannot run there.
func (c *Client) CheckPreflight(ctx context.Context, jobID, stream string) bool {
	err := guardUser(geteuid())
	if err == nil {
		err = GuardNetwork(ctx)
	}
	if err == nil {
		return true
	}
	c.ReportRefusal(ctx, jobID, stream, err)
	reportCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ControlRetryBudget)
	defer cancel()
	_ = c.Complete(reportCtx, jobID, runnercontract.JobCompleteRequest{Status: "failed", ExitCode: 1, ErrorMessage: err.Error()})
	return false
}

// PreflightNotices describes the launcher environment on the job's log.
type PreflightNotices struct {
	LimitsReport string `json:"limits_report,omitempty"`
	UserEntry    string `json:"user_entry,omitempty"`
}

// PreflightNotices gathers the notices on the launcher, even when the supervisor runs the apply.
func (c *Client) PreflightNotices() PreflightNotices {
	report := c.limitsReport
	if report == "" {
		report = os.Getenv(EnvLimitsReport)
	}
	return PreflightNotices{LimitsReport: report, UserEntry: missingUserEntry()}
}

// ReportPreflight sends the notices from the same client that writes the following output.
func (c *Client) ReportPreflight(ctx context.Context, jobID, stream string, notices PreflightNotices) {
	var output string
	for _, message := range []string{notices.LimitsReport, notices.UserEntry} {
		if message != "" {
			output += c.preflightLine(stream, message)
		}
	}
	if output != "" {
		noticeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_ = c.Output(noticeCtx, jobID, runnercontract.JobOutputRequest{Output: output, Stream: stream})
	}
}

func (c *Client) preflightLine(stream, message string) string {
	line := "Stackweaver: " + message + "\n"
	if stream == "apply" {
		return c.ApplyLogHeader("") + line
	}
	return line
}

// ErrInterrupted is why a job failed that nobody canceled: its container or pod was told to stop, as
// a drained node, a stopped container or a launcher that shuts down does.
var ErrInterrupted = errors.New("interrupted: the job's container or pod was stopped before the job ended")

// Interrupted reports whether a job that stopped for cause was interrupted rather than canceled. A
// launcher stops the placement of a canceled job too, often before this executor's own status poll
// sees the cancel, so the API is asked once more; without its answer the job counts as interrupted.
func (c *Client) Interrupted(ctx context.Context, jobID string, cause error) bool {
	if errors.Is(cause, ErrJobStopped) {
		return false
	}
	stop, err := c.Status(context.WithoutCancel(ctx), jobID)
	return err != nil || !stop
}
