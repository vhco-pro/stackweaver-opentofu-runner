// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// MutationRecoveryRuntime is the installed supervisor's authenticated view of
// the original execution scope. Driver inventories alone cannot prove isolation.
type MutationRecoveryRuntime interface {
	Placement(ctx context.Context, jobID string, attempt int, p driver.Placement) (runnercontract.MutationPlacement, error)
	Isolation(ctx context.Context, p driver.Placement, holdID string) (runnercontract.MutationIsolationRequest, error)
}

func (l *Launcher) SetMutationRecoveryRuntime(runtime MutationRecoveryRuntime) {
	l.mutationRecoveryRuntime = runtime
}

func (c *Client) reattachMutation(ctx context.Context, id string, placement runnercontract.MutationPlacement) (runnercontract.MutationRecoveryStatus, error) {
	var response runnercontract.MutationRecoveryResponse
	err := c.call(ctx, http.MethodPost, "/api/v2/runner/jobs/"+id+"/reattach", c.token(), placement, &response, 10*time.Second)
	return response.Meta, err
}

func (c *Client) settleMutationFailure(ctx context.Context, id string, evidence runnercontract.MutationIsolationRequest) error {
	return c.call(ctx, http.MethodPost, "/api/v2/runner/jobs/"+id+"/settle-failure", c.token(), evidence, nil, 10*time.Second)
}

// recoverMutation handles guarded recovery or cleanup of a superseded attempt.
// Only an authenticated no-hold answer permits legacy recovery.
func (l *Launcher) recoverMutation(ctx context.Context, s *supervised, expected runnercontract.JobTokenRequest) bool {
	if !l.mutationRecoveryEnabled.Load() || expected.Phase != "apply" {
		return false
	}
	runtime := l.mutationRecoveryRuntime
	for ctx.Err() == nil {
		placement := runnercontract.MutationPlacement{Attempt: expected.Attempt}
		if runtime != nil {
			original, err := runtime.Placement(ctx, s.jobID, expected.Attempt, s.placement)
			if err == nil && original.Attempt == expected.Attempt {
				placement = original
			}
		}
		status, err := l.client.reattachMutation(ctx, s.jobID, placement)
		if err == nil {
			if runtime != nil && placement.RuntimeIdentity != "" {
				if s.placement.ID == "" && placement.Driver == driver.NameInProcess {
					// The durable reservation survives the previous launcher. Only
					// the runtime can confirm the original child scope is empty.
					s.placement = driver.Placement{ID: placement.PlacementID, Ended: true}
				}
				if s.placement.ID == "" {
					return true
				}
				l.watchRecoveredMutation(ctx, s, status, runtime)
			}
			return true
		}
		if claimStale(err) {
			if s.placement.ID != "" {
				l.recoverRefusedPlacement(ctx, s, expected, false)
			}
			return true
		}
		var response *StatusError
		if errors.As(err, &response) {
			if response.Code == http.StatusNotFound && response.ErrorCode == runnercontract.ErrorCodeNoGuardedMutation {
				return false
			}
			if response.Code == http.StatusConflict || response.Code == http.StatusForbidden || response.Code == http.StatusNotFound {
				l.client.logf("Guarded job %s needs the original runtime before it can reattach", s.jobID)
				return true
			}
		}
		if !l.waitRecovery(ctx) {
			return true
		}
	}
	return true
}

func (l *Launcher) watchRecoveredMutation(ctx context.Context, s *supervised, status runnercontract.MutationRecoveryStatus, runtime MutationRecoveryRuntime) {
	if (status.Disposition != runnercontract.MutationAwaitingReport && status.Disposition != runnercontract.MutationReportExpired) ||
		status.HoldID == "" || status.ExecutionDeadline.IsZero() || status.ReportDeadline.Before(status.ExecutionDeadline) {
		return
	}
	if !s.placement.Ended && !l.waitForRecoveredMutation(ctx, s, status.ExecutionDeadline) {
		return
	}
	for ctx.Err() == nil {
		evidence, err := runtime.Isolation(ctx, s.placement, status.HoldID)
		if err == nil {
			err = l.client.settleMutationFailure(ctx, s.jobID, evidence)
			if err == nil || terminalRefusal(err) {
				return
			}
		}
		if !l.waitRecovery(ctx) {
			return
		}
	}
}

func (l *Launcher) waitForRecoveredMutation(ctx context.Context, s *supervised, deadline time.Time) bool {
	execution, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	exited := make(chan struct{})
	go func() {
		_, _ = l.driver.Wait(execution, s.placement)
		close(exited)
	}()
	status := time.NewTicker(l.cfg.statusInterval())
	defer status.Stop()
	for {
		select {
		case <-exited:
			if execution.Err() == nil {
				return true
			}
			_ = l.driver.Kill(context.WithoutCancel(ctx), s.placement, l.cfg.killGrace())
			return ctx.Err() == nil
		case <-execution.Done():
			_ = l.driver.Kill(context.WithoutCancel(ctx), s.placement, l.cfg.killGrace())
			return ctx.Err() == nil
		case <-status.C:
			if result, err := l.client.Status(execution, s.jobID); err == nil && result == "canceled" {
				_ = l.driver.Kill(ctx, s.placement, l.cfg.killGrace())
				return true
			}
		}
	}
}
