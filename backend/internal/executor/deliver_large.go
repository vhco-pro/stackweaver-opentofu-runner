// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

const (
	// largeReportBytes is the size from which a report is sent with care: the API admits such a
	// report before its body is sent, and one it does not survive is not repeated without end.
	largeReportBytes = 4 << 20
	// largeReportAttempts is how often a large report may be lost while the API received or stored it.
	largeReportAttempts = 3
	// largeReportTime is how long the API may take for one large report, its place in the queue included.
	largeReportTime = 2 * time.Minute
	// reducedOutputBytes is what stays of an output that made a report too large.
	reducedOutputBytes = 256 << 10
)

// deliverLarge is Deliver for a report of largeReportBytes or more. A report that the API refuses for
// its size, or that it was lost with largeReportAttempts times, goes without what makes it large.
//
// Only an attempt whose body the API asked for counts as lost, so an outage or an upgrade does not use
// up the attempts.
func (c *Client) deliverLarge(ctx context.Context, jobID string, req runnercontract.JobCompleteRequest, body []byte) error {
	lost, wait := 0, retryFirstWait
	var failing time.Time // since when the API answers with an error of its own
	for {
		sent, err := c.sendLarge(ctx, jobID, body, req.PlanJSON != "")
		if err == nil {
			c.reported.Store(true)
			return nil
		}
		c.recordRetirement(err, completionRequest)
		var status *StatusError
		answered := errors.As(err, &status)
		tooSlow := answered && status.ErrorCode == runnercontract.ErrorCodeReportTooSlow
		switch {
		case ctx.Err() != nil:
			return err
		case answered && status.Code == http.StatusRequestEntityTooLarge:
			return c.deliverReduced(ctx, jobID, req, status.Detail, err)
		case !controlRetryable(err):
			return err
		case answered && status.Code == http.StatusInternalServerError:
			if failing.IsZero() {
				failing = time.Now()
			} else if time.Since(failing) >= ControlRetryBudget {
				return err
			}
		case tooSlow || sent.admitted && lostInTransit(err, status):
			if lost++; lost == largeReportAttempts {
				why := fmt.Sprintf("Its report is %.1f MiB, and the API stopped answering %d times while it took the report in.", float64(len(body))/(1<<20), lost)
				if tooSlow {
					why = status.Detail
				}
				return c.deliverReduced(ctx, jobID, req, why, err)
			}
		}
		for {
			next := jittered(wait)
			if sent.comeBack > 0 {
				next = sent.comeBack + jittered(time.Second)
			} else {
				wait = min(wait*2, retryMaxWait)
			}
			sent.comeBack = 0
			pause(ctx, next)
			if ctx.Err() != nil {
				return err
			}
			if c.answers(ctx, jobID) {
				break
			}
		}
	}
}

// deliverReduced delivers req without what makes it large. refused is why the whole report failed.
func (c *Client) deliverReduced(ctx context.Context, jobID string, req runnercontract.JobCompleteRequest, why string, refused error) error {
	reduced := reducedReport(req, why)
	body, err := c.encodeReport(reduced)
	if err != nil {
		return err
	}
	if len(body) >= largeReportBytes {
		return refused
	}
	return c.Deliver(ctx, jobID, reduced)
}

// largeSend says what became of one large report beside its error.
type largeSend struct {
	admitted bool          // the API asked for the body
	comeBack time.Duration // how long the API asks to wait
}

// sendLarge sends the report once. The API answers from its headers when it does not take it.
func (c *Client) sendLarge(ctx context.Context, jobID string, body []byte, plan bool) (largeSend, error) {
	ctx, cancel := context.WithTimeout(ctx, largeReportTime)
	defer cancel()
	var admitted atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{Got100Continue: func() { admitted.Store(true) }})
	req, err := c.newRequest(ctx, http.MethodPost, jobPath(jobID, "/complete"), "application/json", bytesBody(body).open())
	if err != nil {
		return largeSend{}, err
	}
	req.Header.Set("Expect", "100-continue")
	if plan {
		req.Header.Set(runnercontract.PlanReportHeader, "1")
	}
	_, header, err := c.do(req, completionRequest)
	sent := largeSend{admitted: admitted.Load()}
	if seconds, parseErr := strconv.Atoi(header.Get("Retry-After")); parseErr == nil && seconds > 0 {
		sent.comeBack = min(time.Duration(seconds)*time.Second, time.Minute)
	}
	return sent, err
}

// answers reports whether the API itself answers this job now, with whatever it has to say.
func (c *Client) answers(ctx context.Context, jobID string) bool {
	_, err := c.Status(ctx, jobID)
	var status *StatusError
	return err == nil || errors.As(err, &status) && !gatewayAnswer(status)
}

func gatewayAnswer(status *StatusError) bool {
	return status.ErrorCode == "" &&
		(status.Code == http.StatusBadGateway || status.Code == http.StatusServiceUnavailable || status.Code == http.StatusGatewayTimeout)
}

// lostInTransit reports whether the API took the connection and then gave no answer of its own.
func lostInTransit(err error, status *StatusError) bool {
	if status != nil {
		return gatewayAnswer(status)
	}
	var dial *net.OpError
	return !errors.As(err, &dial) || dial.Op != "dial"
}

// reducedReport is req without what makes it large, and why says what the API had against it. A plan
// cannot be reviewed or applied without its details, and work is not done without its result, so
// those fail. Anything else, an apply above all, keeps its outcome and the end of its output.
func reducedReport(req runnercontract.JobCompleteRequest, why string) runnercontract.JobCompleteRequest {
	req.Output = lastBytes(req.Output, reducedOutputBytes)
	req.ErrorMessage = lastBytes(req.ErrorMessage, reducedOutputBytes)
	req.CacheManifest = nil
	var failure string
	switch {
	case req.PlanJSON != "":
		failure = strings.TrimSpace("The plan could not be stored. "+why) +
			" Ask the operator of this installation to raise the memory limit of the API, or split the configuration over more workspaces. Then start a new run."
	case req.WorkResult != nil:
		failure = strings.TrimSpace("The result could not be stored. " + why)
		if req.ErrorMessage != "" {
			failure = req.ErrorMessage + "\n" + failure
		}
	default:
		return req
	}
	return runnercontract.JobCompleteRequest{
		ProviderLock: req.ProviderLock, Attempt: req.Attempt, Phase: req.Phase,
		Status: "failed", ExitCode: 1, Output: req.Output, ErrorMessage: failure,
	}
}

// lastBytes returns the end of s, at most n bytes, from a whole character on.
func lastBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	for len(s) > 0 && !utf8.RuneStart(s[0]) {
		s = s[1:]
	}
	return s
}

// encodeReport returns the report as it is sent.
func (c *Client) encodeReport(req runnercontract.JobCompleteRequest) ([]byte, error) {
	req.RunnerID = c.runnerID
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encoding the report: %w", err)
	}
	return body, nil
}
