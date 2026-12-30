// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func (l *Launcher) noteActiveClaims(claims []runnercontract.ActiveClaim) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.claimsAvailable = claims != nil
	if claims != nil {
		l.activeClaims = slices.Clone(claims)
	}
}

// reconcile reserves the complete startup join before opening admission. Each resource or
// unplaced claim then has an independent worker, so control retries leave heartbeats available.
func (l *Launcher) reconcile(ctx context.Context) {
	defer func() {
		if !l.startupReady.Load() && ctx.Err() != nil {
			l.mu.Lock()
			placements := slices.Clone(l.startupPlacements)
			l.mu.Unlock()
			for _, placement := range placements {
				expected, known := placementClaim(placement)
				if l.mutationRecoveryEnabled.Load() && (!known || expected.Phase == "apply") {
					continue
				}
				l.removeRecovered(ctx, placement)
			}
		}
	}()
	for ctx.Err() == nil {
		var placements []driver.Placement
		err := l.client.control(ctx, "startup placement inventory", func(attempt context.Context) error {
			found, err := l.driver.List(attempt, map[string]string{driver.LabelManaged: "true", driver.LabelRunner: l.client.RunnerID()})
			if err != nil {
				return err
			}
			placements = found
			l.mu.Lock()
			l.startupPlacements = slices.Clone(found)
			l.mu.Unlock()
			return nil
		})
		if err != nil {
			if !l.waitRecovery(ctx) {
				return
			}
			continue
		}
		for ctx.Err() == nil {
			l.mu.Lock()
			available := l.claimsAvailable
			claims := slices.Clone(l.activeClaims)
			l.mu.Unlock()
			if available {
				l.reserveRecovered(ctx, placements, claims)
				l.startupReady.Store(true)
				return
			}
			if !l.waitRecovery(ctx) {
				return
			}
		}
	}
}

func (l *Launcher) waitRecovery(ctx context.Context) bool {
	timer := time.NewTimer(l.cfg.idleBeat())
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (l *Launcher) reserveRecovered(parent context.Context, placements []driver.Placement, claims []runnercontract.ActiveClaim) {
	byJob := make(map[string][]driver.Placement, len(placements))
	for _, placement := range placements {
		jobID := placement.Labels[driver.LabelJob]
		byJob[jobID] = append(byJob[jobID], placement)
		l.startRecovered(parent, "placement:"+placement.ID, jobID, placement, nil)
	}
	for _, claim := range claims {
		possiblePlacement := false
		for _, placement := range byJob[claim.JobID] {
			_, known := placementClaim(placement)
			// A legacy or inconsistent identity could belong to this claim. Keep its
			// reservation until both original identities are established.
			if !known || !validClaim(claim) || !placementKindMatches(placement, claim) || placementMatches(placement, claim) {
				possiblePlacement = true
				break
			}
		}
		if !possiblePlacement {
			l.startRecovered(parent, "claim:"+claim.JobID, claim.JobID, driver.Placement{}, &claim)
		}
	}
}

func (l *Launcher) startRecovered(parent context.Context, key, jobID string, placement driver.Placement, unplaced *runnercontract.ActiveClaim) {
	ctx, cancel := context.WithCancel(parent)
	_, known := placementClaim(placement)
	s := &supervised{jobID: jobID, placement: placement, cancel: cancel, unreportable: unplaced == nil && (!known || jobID == "")}
	l.mu.Lock()
	if _, exists := l.inflight[key]; exists {
		l.mu.Unlock()
		cancel()
		return
	}
	l.inflight[key] = s
	l.wg.Add(1)
	l.mu.Unlock()
	go func() {
		defer l.wg.Done()
		defer cancel()
		defer l.finished(key)
		if unplaced != nil {
			if validClaim(*unplaced) {
				s.expected = claimRequest(*unplaced)
				if l.recoverMutation(ctx, s, s.expected) {
					return
				}
				l.deliverFailure(ctx, s, "the launcher restarted before the original claim had a placement")
			} else {
				<-ctx.Done()
			}
			return
		}
		l.recoverPlacement(ctx, s)
	}()
}

func validClaim(claim runnercontract.ActiveClaim) bool {
	return validOffer(runnercontract.PendingJob{JobID: claim.JobID, JobType: claim.JobType, Attempt: claim.Attempt, Phase: claim.Phase, RunType: claim.RunType})
}

func claimRequest(claim runnercontract.ActiveClaim) runnercontract.JobTokenRequest {
	return runnercontract.JobTokenRequest{Attempt: claim.Attempt, Phase: claim.Phase, RunType: claim.RunType}
}

// placementClaim uses the immutable labels recorded before user code starts. Plan-only is an
// existing placement alias for the ordinary plan operation.
func placementClaim(placement driver.Placement) (runnercontract.JobTokenRequest, bool) {
	attempt, err := strconv.Atoi(placement.Labels[driver.LabelAttempt])
	if err != nil || attempt <= 0 {
		return runnercontract.JobTokenRequest{}, false
	}
	runType := placement.Labels[driver.LabelRunType]
	kind := placement.Labels[driver.LabelKind]
	// A cost estimate runs in the OpenTofu image, or in the Ansible one on a launcher that has no OpenTofu engine.
	costEstimate := runType == runnercontract.RunTypeCostEstimate
	if kind != "ansible" && kind != "tofu" || runType != "" && kind != "tofu" && !costEstimate {
		return runnercontract.JobTokenRequest{}, false
	}
	if runType == "plan-only" {
		runType = "plan"
	}
	request := runnercontract.JobTokenRequest{Attempt: attempt, RunType: runType}
	switch runType {
	case "plan", "plan-destroy":
		request.Phase = "plan"
	case "apply", "apply-destroy":
		request.Phase = "apply"
	case "", runnercontract.RunTypeCostEstimate:
	default:
		return request, false
	}
	return request, true
}

func placementMatches(placement driver.Placement, claim runnercontract.ActiveClaim) bool {
	expected, known := placementClaim(placement)
	if !known || !validClaim(claim) || expected != claimRequest(claim) {
		return false
	}
	return placementKindMatches(placement, claim)
}

func placementKindMatches(placement driver.Placement, claim runnercontract.ActiveClaim) bool {
	kind := placement.Labels[driver.LabelKind]
	switch claim.JobType {
	case "ansible_job":
		return kind == "ansible"
	case "tofu_run":
		return kind == "tofu"
	case runnercontract.JobTypeWorkItem:
		// Work items retain either supported original executor engine across config changes.
		return kind == "ansible" || kind == "tofu"
	}
	return false
}

func (l *Launcher) recoverPlacement(ctx context.Context, s *supervised) {
	expected, known := placementClaim(s.placement)
	if known && s.jobID != "" && l.recoverMutation(ctx, s, expected) {
		return
	}
	handled, over := false, false
	recovery := ctx
	defer func() {
		if handled {
			return
		}
		confirmed, proven := l.removeRecovered(recovery, s.placement)
		canceled := confirmed && s.placement.Canceled && (s.ansibleJob() || s.tofuRun())
		// An apply past its time limit is over for the API, which keeps its workspace locked until this report.
		apply := proven && over && s.tofuRun() && expected.Phase == "apply"
		if known && (canceled || apply) {
			// The executor may have been killed before it could report the stop. The API gives out no
			// token for a job that is over, so the launcher reports it with its own key. When the
			// executor did report, the API answers that the job is over, which ends the delivery.
			s.expected, s.stopped = expected, proven
			l.deliverFailure(recovery, s, "the job's placement was stopped after its launcher restarted")
		}
	}()
	for ctx.Err() == nil {
		status, statusErr := l.client.Status(ctx, s.jobID)
		var response *StatusError
		hasResponse := errors.As(statusErr, &response)
		deleted := hasResponse && response.Code == http.StatusNotFound && response.ErrorCode == runnercontract.ErrorCodeJobDeleted
		if deleted || statusErr == nil && status == "canceled" {
			s.placement.Canceled = true
			return
		}
		// Status has no attempt identity. A bare 403 can be a reassignment, which only
		// the bound token request can classify. It still cannot authorize supervision.
		probe := hasResponse && response.Code == http.StatusForbidden && response.ErrorCode == ""
		if !known || s.jobID == "" || statusErr != nil && !probe {
			if l.refusedAndEnded(ctx, s, statusErr) {
				return
			}
			if !l.waitRecovery(ctx) {
				return
			}
			continue
		}
		l.mu.Lock()
		claims := slices.Clone(l.activeClaims)
		available := l.claimsAvailable
		l.mu.Unlock()
		if !available {
			if !l.waitRecovery(ctx) {
				return
			}
			continue
		}
		matches, compatible := false, true
		for _, claim := range claims {
			if claim.JobID == s.jobID {
				compatible = validClaim(claim) && placementKindMatches(s.placement, claim)
				matches = compatible && claimRequest(claim) == expected
				break
			}
		}
		if !compatible {
			if !l.waitRecovery(ctx) {
				return
			}
			continue
		}
		s.expected = expected
		request := expected
		request.Placed = true
		token, err := l.client.JobToken(ctx, s.jobID, request)
		stale := claimStale(err)
		if stale || statusErr == nil && jobTokenRefused(err) {
			handled = true
			l.recoverRefusedPlacement(recovery, s, request, !stale)
			return
		}
		if statusErr != nil {
			if l.refusedAndEnded(ctx, s, statusErr) || !l.waitRecovery(ctx) {
				return
			}
			continue
		}
		if terminalRefusal(err) {
			over = true
			if errors.As(err, &response) && response.ErrorCode == runnercontract.ErrorCodeJobDeleted {
				s.placement.Canceled = true
			}
			return
		}
		if l.refusedAndEnded(ctx, s, err) {
			return
		}
		if err != nil {
			if !l.waitRecovery(ctx) {
				return
			}
			continue
		}
		// The bound request validates the original claim under the API row lock.
		// A classified refusal can settle an absent or superseded inventory entry.
		// Retain capacity until the complete inventory confirms reattachment.
		if !matches {
			if !l.waitRecovery(ctx) {
				return
			}
			continue
		}
		s.token = token.Token
		if token.ImagePull != nil {
			s.placement.RestoreImagePull(*token.ImagePull)
		}
		if !token.ExpiresAt.IsZero() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, token.ExpiresAt)
			defer cancel()
		}
		if s.placement.Ended {
			brief, cancel := context.WithTimeout(ctx, 5*time.Second)
			exit, err := l.driver.Wait(brief, s.placement)
			cancel()
			s.stopped = l.confirmsEnd(exit, err)
			reason := "the job's placement ended while its launcher was down"
			if err == nil && exit.ImagePull.Reason != "" {
				s.imagePull = &exit.ImagePull
				reason = exit.ImagePull.Message(true)
			}
			l.deliverFailure(ctx, s, reason)
			return
		}
		handled = true
		l.client.logf("Re-attaching to job %s (%s)", s.jobID, s.placement.ID)
		l.watch(ctx, s, time.Duration(token.TimeoutSeconds)*time.Second)
		l.reportStop(recovery, s)
		return
	}
}

// recoverRefusedPlacement owns the stop and cleanup. Keep the reservation if the driver
// cannot confirm the end. In particular, an unconfirmed apply must keep its workspace hold.
func (l *Launcher) recoverRefusedPlacement(ctx context.Context, s *supervised, request runnercontract.JobTokenRequest, settle bool) {
	for ctx.Err() == nil {
		over, confirmed, proven := l.stopRecovered(ctx, s.placement)
		if over {
			if confirmed && (!settle || proven || request.Phase != "apply") {
				l.finishRefusedPlacement(ctx, s, request, settle)
				return
			}
			l.client.logf("The end of placement %s for job %s could not be confirmed", s.placement.ID, s.jobID)
			<-ctx.Done()
			break
		}
		if !l.waitRecovery(ctx) {
			break
		}
	}
	if !settle {
		_ = l.kill(ctx, s.placement)
		l.removeRecoveredPlacement(ctx, s.placement)
		return
	}
	if request.Phase != "apply" {
		stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), l.cfg.killGrace()+driverAnswerTime)
		_, confirmed, proven := l.stopRecovered(stop, s.placement)
		cancel()
		if confirmed && proven {
			l.finishRefusedPlacement(ctx, s, request, true)
		}
	}
}

func (l *Launcher) finishRefusedPlacement(ctx context.Context, s *supervised, request runnercontract.JobTokenRequest, settle bool) {
	if settle && !l.settleTokenRefusal(ctx, s, request) {
		final, cancel := context.WithTimeout(context.WithoutCancel(ctx), driverAnswerTime)
		defer cancel()
		if !l.settleTokenRefusal(final, s, request) {
			// Keep any remaining placement in the startup inventory for settlement.
			return
		}
	}
	l.removeRecoveredPlacement(ctx, s.placement)
}

// settleTokenRefusal asks the API to recheck the same refusal after the driver proves the
// stop. If policy changed again and the API can issue a token, report the stop with that token.
func (l *Launcher) settleTokenRefusal(ctx context.Context, s *supervised, request runnercontract.JobTokenRequest) bool {
	const reason = "the launcher's job token was refused at reattachment and the placement was stopped"
	request.Stopped = true
	for ctx.Err() == nil {
		token, err := l.client.JobToken(ctx, s.jobID, request)
		switch {
		case claimStale(err):
			return true
		case terminalRefusal(err):
			// Cancellation, deletion or a timeout may have ended the job during the stop.
			// Completion with the launcher key settles a stopped terminal claim if it is still held.
			if s.tofuRun() || s.ansibleJob() {
				s.token, s.stopped = "", true
				l.deliverFailure(ctx, s, reason)
			}
			return ctx.Err() == nil
		}
		if response, ok := errors.AsType[*StatusError](err); ok && response.Code == http.StatusForbidden {
			return true
		}
		if err == nil {
			s.token, s.stopped = token.Token, true
			l.deliverFailure(ctx, s, reason)
			return ctx.Err() == nil
		}
		l.client.logf("Settling job %s after its placement stopped: %v", s.jobID, err)
		if !l.waitRecovery(ctx) {
			break
		}
	}
	return false
}

// refusedAndEnded reports whether err is the API's refusal of a job this launcher may no longer claim and
// the job's placement has ended or is gone. While it runs, the launcher holds its slot and leaves it
// alone. Afterwards there is nothing to hold the slot for, and the job is not this launcher's to report.
func (l *Launcher) refusedAndEnded(ctx context.Context, s *supervised, err error) bool {
	refused, ok := errors.AsType[*StatusError](err)
	if !ok || refused.Code != http.StatusForbidden || s.jobID == "" {
		return false
	}
	brief, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	exit, ended := l.driver.Wait(brief, s.placement)
	if ended != nil && !errors.Is(ended, driver.ErrNotFound) || exit.Reason == driver.LostNodeReason {
		return false
	}
	l.client.logf("Job %s, which this launcher may no longer claim, has ended; its slot is free", s.jobID)
	return true
}

// removeRecovered stops a placement found at start and removes it. It returns once the driver
// confirms that the placement has ended or is gone, so its caller holds the slot until then, and it
// tries a failed stop again. When ctx ends, at a hard drain, it stops the placement once more and
// leaves the rest to its grace period. It reports whether the end was confirmed, which that of a pod on
// a lost node is not, and whether it was proven (confirmsEnd).
func (l *Launcher) removeRecovered(ctx context.Context, placement driver.Placement) (confirmed, proven bool) {
	for {
		var over bool
		if over, confirmed, proven = l.stopRecovered(ctx, placement); over {
			break
		}
		if !l.waitRecovery(ctx) {
			_ = l.kill(ctx, placement)
			break
		}
	}
	l.removeRecoveredPlacement(ctx, placement)
	return confirmed, proven
}

const recoveredCleanupWindow = 2 * time.Minute

// removeRecoveredPlacement retries only removal once the stop loop is done. Allow the
// last removal at hard drain, as for a placement stopped during ordinary shutdown.
func (l *Launcher) removeRecoveredPlacement(ctx context.Context, placement driver.Placement) {
	if ctx.Err() != nil {
		if err := l.remove(ctx, placement); err != nil {
			l.client.logf("Removing %s of job %s: %v", placement.ID, placement.Labels[driver.LabelJob], err)
		}
		return
	}
	cleanup, cancel := context.WithTimeout(ctx, recoveredCleanupWindow)
	defer cancel()
	for {
		attempt, done := context.WithTimeout(cleanup, driverAnswerTime)
		err := l.driver.Remove(attempt, placement)
		done()
		if err == nil || errors.Is(err, driver.ErrNotFound) {
			return
		}
		l.client.logf("Removing %s of job %s: %v", placement.ID, placement.Labels[driver.LabelJob], err)
		if !l.waitRecovery(cleanup) {
			return
		}
	}
}

// driverAnswerTime is how long an engine or cluster gets to answer, beyond a stop's grace period.
const driverAnswerTime = 30 * time.Second

// remove removes a placement and bounds how long its engine or cluster may take to answer.
func (l *Launcher) remove(ctx context.Context, placement driver.Placement) error {
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), driverAnswerTime)
	defer cancel()
	return l.driver.Remove(bounded, placement)
}

// kill stops a placement and bounds how long its engine or cluster may take to answer.
func (l *Launcher) kill(ctx context.Context, placement driver.Placement) error {
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), l.cfg.killGrace()+driverAnswerTime)
	defer cancel()
	return l.driver.Kill(bounded, placement, l.cfg.killGrace())
}

// stopRecovered stops a placement and reports whether the wait for its end is over, because the driver
// says that it ended or ctx ended after a stop that was accepted, and whether the end is confirmed
// and proven.
func (l *Launcher) stopRecovered(ctx context.Context, placement driver.Placement) (over, confirmed, proven bool) {
	var exit driver.Exit
	attempt, done := context.WithTimeout(ctx, l.cfg.killGrace()+driverAnswerTime)
	err := l.driver.Kill(attempt, placement, l.cfg.killGrace())
	done()
	if err == nil || errors.Is(err, driver.ErrStopUnconfirmed) {
		exit, err = l.driver.Wait(ctx, placement)
		if ctx.Err() != nil && err != nil && !errors.Is(err, driver.ErrNotFound) {
			return true, false, false
		}
	}
	if err == nil || errors.Is(err, driver.ErrNotFound) {
		return true, exit.Reason != driver.LostNodeReason, l.confirmsEnd(exit, err)
	}
	// It may have ended although its stop failed.
	brief, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if exit, ended := l.driver.Wait(brief, placement); ended == nil || errors.Is(ended, driver.ErrNotFound) {
		return true, exit.Reason != driver.LostNodeReason, l.confirmsEnd(exit, ended)
	}
	l.client.logf("Stopping %s of job %s failed, trying again: %v", placement.ID, placement.Labels[driver.LabelJob], err)
	return false, false, false
}
