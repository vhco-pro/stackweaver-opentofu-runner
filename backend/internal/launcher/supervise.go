// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// Executor exit codes the launcher reads from a placement (executor.ExitCode): the executor reports
// its own completion before it exits with one of these, so any other code means it ended without
// reporting, and the launcher reports the job failed.
const (
	exitCompleted = 0
	exitFailed    = 1
	exitStopped   = 3
)

// supervised is one placement the launcher watches.
type supervised struct {
	jobID     string
	placement driver.Placement
	cancel    context.CancelFunc
	// token is the job's token, which the launcher reports a failure of the job with.
	token    string
	expected runnercontract.JobTokenRequest
	// unreportable is a recovered placement without the identity a job token needs: recovery holds
	// its capacity but can never report how it ended, so the sweep still removes it.
	unreportable bool
	// unplaced marks the failure to report as the launcher's own: the job never ran.
	unplaced  bool
	imagePull *models.ImagePull
	// timedOut marks the failure to report as the end of the job's time limit.
	timedOut bool
	// owesStop marks an apply past its time limit. The API ends the run when the launcher reports the limit
	// and keeps its workspace locked until the launcher reports the stop as well (reportStop).
	owesStop bool
	// stopSent is when the placement was last sent a stop, and stopOwed says that it did not succeed:
	// the engine may never carry it out, or may still be giving the job its grace.
	stopSent time.Time
	stopOwed bool
	// stopped says that nothing of the job runs any more, on proof: it was never placed, or its driver
	// confirmed the end. The report of the failure says so.
	stopped bool
	// neverStarted says, on proof, that no process of the job ever ran. The API settles an apply reported
	// so as one that changed nothing, so whatever may have run for a moment leaves it false.
	neverStarted bool
}

// ansibleJob reports whether the placement runs an Ansible job. The API keeps an execution for one, which
// a workflow run waits for until the job is reported stopped, also after a cancel or a delete.
func (s *supervised) ansibleJob() bool {
	return s.placement.Labels[driver.LabelKind] == "ansible" && s.jobID != "" && !strings.HasPrefix(s.jobID, runnercontract.WorkItemPrefix)
}

// tofuRun reports whether the placement runs a phase of a run. The API keeps a canceled run dispatched, and
// its workspace locked, until the phase is reported stopped.
func (s *supervised) tofuRun() bool {
	return s.placement.Labels[driver.LabelKind] == "tofu" && strings.HasPrefix(s.jobID, "run-")
}

// timeoutReportWait is how long the stop of a job past its time limit waits for the report of that limit.
const timeoutReportWait = 5 * time.Second

func (l *Launcher) watch(ctx context.Context, s *supervised, timeout time.Duration) {
	// Hard drain signals supervision, which stops the placement before releasing its waiter.
	waitCtx, stopWaiting := context.WithCancel(context.WithoutCancel(ctx))
	defer stopWaiting()
	placement := s.placement
	exited := make(chan struct {
		exit driver.Exit
		err  error
	}, 1)
	_, killProvesEnd := l.driver.(driver.StopProver)
	refused := make(chan error, 1)
	go func() {
		exit, err := l.awaitEnd(waitCtx, s.jobID, placement, refused)
		exited <- struct {
			exit driver.Exit
			err  error
		}{exit, err}
	}()
	var deadline <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		deadline = t.C
	}
	ticker := time.NewTicker(l.cfg.statusInterval())
	defer ticker.Stop()
	deleted := false
	reported := make(chan struct{}) // closed once the report of the time limit is delivered or given up
	// A driver whose kubelet pulls the image learns its digest once the placement runs: it is
	// reported once, then left alone. While it waits, report what held the pull up. The image
	// status is read on its own, shorter interval, so a job of a few
	// seconds, which ends before the first status read, still reports the image it ran in.
	digester, digestPending := l.driver.(driver.ImageDigester)
	var digestTick <-chan time.Time
	var lastPull models.ImagePull
	if digestPending {
		t := time.NewTicker(min(digestPollInterval, l.cfg.statusInterval()))
		defer t.Stop()
		digestTick = t.C
	}
	for {
		select {
		case r := <-exited:
			if s.timedOut {
				// Reported already, at the deadline. The report of an Ansible job says nothing of its stop,
				// so an executor that was killed before it could report that is still reported. So is the end
				// of an apply (reportStop), after the limit: the API keeps the first completion it is given.
				<-reported
				if s.owesStop {
					if s.stopped = l.confirmsEnd(r.exit, r.err); !s.stopped {
						l.client.logf("Job %s: nobody confirmed that the apply stopped: %v", s.jobID, cmp.Or(r.err, errors.New(r.exit.Reason)))
					}
					r.err = nil
				}
				if s.timedOut = false; !s.ansibleJob() {
					r.exit.Code = exitStopped
				}
			} else if r.err == nil && r.exit.Code == exitStopped {
				// The executor exits with the stopped code for a cancel alone (it saw the cancel on
				// its own status poll, often before this loop's): not a failure, so never kept.
				s.placement.Canceled = true
			}
			l.ended(ctx, s, r.exit, r.err)
			return
		case err := <-refused:
			// A stop that proves the end needs no wait to say so again: an engine that refuses the wait
			// for good would otherwise hold the slot, and the run, for ever.
			if killProvesEnd && !s.stopSent.IsZero() && !s.stopOwed {
				stopWaiting()
				if s.timedOut {
					<-reported
					s.timedOut = false // reported at the deadline, before the stop: what follows says it stopped
				}
				s.stopped = true
				if s.owesStop {
					err = nil // reportStop says it
				}
				l.ended(ctx, s, driver.Exit{}, err)
				return
			}
		case <-deadline:
			// The failure is reported before the kill: the executor the kill stops reports itself
			// canceled, and the API keeps the first completion it is given (AC12). An API that does not
			// answer puts the kill off for a moment only: the job goes on changing infrastructure.
			reason := fmt.Sprintf("the job exceeded its timeout of %s and is being stopped", timeout)
			l.client.logf("Job %s: %s", s.jobID, reason)
			s.timedOut, s.owesStop = true, s.tofuRun() && s.expected.Phase == "apply"
			go func(report supervised) {
				defer close(reported)
				l.deliverFailure(ctx, &report, reason)
			}(*s)
			select {
			case <-reported:
			case <-time.After(timeoutReportWait):
			case <-ctx.Done():
			}
			l.stopRunning(ctx, s)
		case <-digestTick:
			if digestPending = !l.reportImageStatus(ctx, s, digester, &lastPull); !digestPending {
				digestTick = nil
			}
		case <-ticker.C:
			status, err := l.client.Status(ctx, s.jobID)
			var se *StatusError
			deleted = deleted || (errors.As(err, &se) && se.Code == http.StatusNotFound && se.ErrorCode == runnercontract.ErrorCodeJobDeleted)
			if deleted || (err == nil && status == "canceled") {
				l.client.logf("Job %s was canceled or deleted, stopping its placement", s.jobID)
				// Removed as canceled once it has stopped: never kept as a failure (AC12).
				s.placement.Canceled = true
				l.stopRunning(ctx, s)
			} else if s.timedOut {
				l.stopRunning(ctx, s)
			}
		case <-ctx.Done():
			stopWaiting()
			if s.timedOut {
				<-reported
			}
			l.stopPlacement(ctx, s)
			return
		}
	}
}

// maxWaitRetry bounds the pause between waits that the driver failed.
const maxWaitRetry = 15 * time.Second

// awaitEnd waits until the driver says that the placement ended or is gone (driver.ErrNotFound), or
// until ctx ends. A wait that fails says neither, so it is asked again: the job may still be running, or
// be storing the state of an apply that was canceled. The watch loop meanwhile stops it at its time
// limit or on a cancel, and hears of each failed wait on refused.
func (l *Launcher) awaitEnd(ctx context.Context, jobID string, p driver.Placement, refused chan<- error) (driver.Exit, error) {
	for pause := cmp.Or(l.waitBackoff, time.Second); ; pause = min(2*pause, maxWaitRetry) {
		exit, err := l.driver.Wait(ctx, p)
		if err == nil || errors.Is(err, driver.ErrNotFound) || ctx.Err() != nil {
			return exit, err
		}
		l.client.logf("Job %s: waiting for its placement failed, asking again: %v", jobID, err)
		select {
		case refused <- err:
		default:
		}
		select {
		case <-ctx.Done():
			return exit, err
		case <-time.After(pause):
		}
	}
}

// stopRunning stops a placement the watch loop keeps waiting on, so its exit still ends the watch. The
// loop calls it again at each status check, and it repeats a stop that did not succeed once the grace
// of that one is over.
func (l *Launcher) stopRunning(ctx context.Context, s *supervised) {
	if !s.stopSent.IsZero() && (!s.stopOwed || time.Since(s.stopSent) < l.cfg.killGrace()) {
		return
	}
	_ = l.sendStop(ctx, s)
}

// sendStop sends a placement a stop and records when, and whether it succeeded.
func (l *Launcher) sendStop(ctx context.Context, s *supervised) error {
	s.stopSent = time.Now()
	err := l.kill(ctx, s.placement)
	s.stopOwed = err != nil
	switch {
	case errors.Is(err, driver.ErrStopUnconfirmed):
		l.client.logf("Waiting for job %s to finish (%v)", s.jobID, err)
	case err != nil:
		l.client.logf("Stopping job %s failed: %v", s.jobID, err)
	}
	return err
}

// stopPlacement stops a placement and removes it. It retains the worker while an earlier stop, or its
// own, is not confirmed: the job can still be shutting down child processes. The stop is sent again
// until then, because an engine that did not answer may never have carried it out, but not within the
// grace of the one before, which the engine may still be giving the job. Only a stop that succeeds or
// a placement that has ended leads to the removal then: it would kill a job that is saving its state.
func (l *Launcher) stopPlacement(ctx context.Context, s *supervised) {
	bg := context.WithoutCancel(ctx)
	for unconfirmed := s.stopOwed; ; {
		if unconfirmed {
			graceLeft := time.Until(s.stopSent.Add(l.cfg.killGrace()))
			if l.endsWithin(bg, s.placement, max(graceLeft, l.cfg.idleBeat())) {
				break
			}
		}
		err := l.sendStop(bg, s)
		unconfirmed = unconfirmed || errors.Is(err, driver.ErrStopUnconfirmed)
		if err == nil || !unconfirmed {
			break
		}
	}
	if s.owesStop {
		// A cluster takes a stop long before the job has ended.
		bounded, cancel := context.WithTimeout(bg, l.cfg.killGrace()+driverAnswerTime)
		s.stopped = l.confirmsEnd(l.driver.Wait(bounded, s.placement))
		cancel()
	}
	_ = l.remove(bg, s.placement)
}

// reportStop tells the API that nothing of an apply past its time limit runs any more, so it lets the next
// run of the workspace start. The run is over by then and has no job token, so the launcher uses its own
// key. ctx is the worker's, which outlives the job token. After a hard drain the report gets a short time.
func (l *Launcher) reportStop(ctx context.Context, s *supervised) {
	if !s.owesStop || !s.stopped {
		return
	}
	if ctx.Err() != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), driverAnswerTime)
		defer cancel()
	}
	s.token, s.timedOut = "", false
	l.deliverFailure(ctx, s, "the job exceeded its timeout and was stopped")
}

// endsWithin reports whether the driver says within d that a placement has ended or is gone. A wait
// that fails says neither, and takes all of d.
func (l *Launcher) endsWithin(ctx context.Context, p driver.Placement, d time.Duration) bool {
	bounded, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	_, err := l.driver.Wait(bounded, p)
	if err == nil || errors.Is(err, driver.ErrNotFound) {
		return true
	}
	<-bounded.Done()
	return false
}

// digestPollInterval is how often a placement's image digest is read until it is reported.
const digestPollInterval = 500 * time.Millisecond

// reportPull sends a placement notice independently of the executor's output.
func (l *Launcher) reportPull(ctx context.Context, jobID, token string, pull models.ImagePull) error {
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err := l.client.ReportPlacement(bounded, jobID, token, runnercontract.Placement{ImagePull: &pull})
	if err != nil && ctx.Err() == nil && !terminalRefusal(err) {
		l.client.logf("Reporting the image status of job %s: %v", jobID, err)
	}
	return err
}

func (l *Launcher) clearImagePull(ctx context.Context, jobID, token string) {
	_ = l.client.retry(ctx, func() error {
		err := l.reportPull(ctx, jobID, token, models.ImagePull{})
		if terminalRefusal(err) {
			return nil
		}
		return err
	}, nil)
}

// reportImageStatus reports a pull failure while waiting for the digest, then reports the digest
// and clears the wait once the image is available.
func (l *Launcher) reportImageStatus(ctx context.Context, s *supervised, d driver.ImageDigester, lastPull *models.ImagePull) bool {
	if status, ok := d.(interface {
		ImageStatus(context.Context, driver.Placement) (string, models.ImagePull, error)
	}); ok {
		bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		digest, pull, err := status.ImageStatus(bounded, s.placement)
		if err != nil || (digest == "" && pull == *lastPull) {
			return false
		}
		report := runnercontract.Placement{ImageDigest: digest, ImagePull: &pull}
		if err := l.client.ReportPlacement(bounded, s.jobID, s.token, report); err != nil {
			l.client.logf("Reporting the image status of job %s: %v", s.jobID, err)
			return terminalRefusal(err)
		}
		*lastPull = pull
		return digest != "" && pull.Reason == ""
	}
	digest, err := d.ImageDigest(ctx, s.placement)
	if err != nil || digest == "" {
		return false
	}
	if err := l.client.ReportPlacement(ctx, s.jobID, s.token, runnercontract.Placement{ImageDigest: digest}); err != nil {
		l.client.logf("Reporting the image digest of job %s: %v", s.jobID, err)
	}
	return true
}

// ended handles a placement that ended. An executor that exited with one of its own codes has
// already reported; anything else is reported here. err is driver.ErrNotFound for a placement that is gone.
func (l *Launcher) ended(ctx context.Context, s *supervised, exit driver.Exit, err error) {
	bg := context.WithoutCancel(ctx)
	reason := ""
	s.stopped = s.stopped || l.confirmsEnd(exit, err)
	switch {
	case err != nil:
		reason = l.failureReason(s.jobID, "the launcher lost the job's placement", err)
	case exit.Code == exitCompleted || exit.Code == exitFailed || exit.Code == exitStopped:
	case exit.ImagePull.Reason != "":
		s.imagePull = &exit.ImagePull
		reason = exit.ImagePull.Message(true)
	default:
		reason = fmt.Sprintf("the job's process ended with exit code %d without reporting", exit.Code)
		if exit.NeverRan {
			reason, s.unplaced, s.stopped, s.neverStarted = "the job never started", true, true, true
		}
		detail := exit.Reason
		if l.cfg.Strict && detail != "" {
			// A word such as OOMKilled or ErrImagePull is the job's to know, the cluster's text is not.
			l.client.logf("Job %s: %s (%s)", s.jobID, reason, detail)
			if detail, _, _ = strings.Cut(detail, ":"); !exitWord.MatchString(detail) {
				detail = ""
			}
		}
		if detail != "" {
			reason += " (" + detail + ")"
		}
	}
	if reason != "" {
		l.deliverFailure(ctx, s, reason)
	}
	if rerr := l.remove(bg, s.placement); rerr != nil {
		l.client.logf("Removing the placement of job %s: %v", s.jobID, rerr)
	}
}

// confirmsEnd reports whether the answer of a driver's Wait proves that nothing of the placement runs.
func (l *Launcher) confirmsEnd(exit driver.Exit, err error) bool {
	if errors.Is(err, driver.ErrNotFound) {
		_, proves := l.driver.(driver.StopProver)
		return proves
	}
	return err == nil && exit.Confirmed
}

// finished forgets a job and wakes the loop: capacity is free.
func (l *Launcher) finished(key string) {
	l.mu.Lock()
	delete(l.inflight, key)
	l.mu.Unlock()
	select {
	case l.done <- struct{}{}:
	default:
	}
}

// stopAll kills every in-flight placement: the drain grace is over.
func (l *Launcher) stopAll(_ context.Context) {
	if l.recoveryCancel != nil {
		l.recoveryCancel()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.inflight {
		l.client.logf("Drain grace over: stopping job %s", s.jobID)
		s.cancel()
	}
}

// exitWord is a status reason such as OOMKilled.
var exitWord = regexp.MustCompile(`\A[A-Za-z]{1,40}\z`)

// failureReason is what a job's organization is told about a failure of its placement. Under strict
// hosted isolation the engine's or cluster's own words, which name the operator's objects, stay in
// the launcher's log under a reference. A failure the job's settings caused says which.
func (l *Launcher) failureReason(jobID, what string, err error) string {
	var pull interface{ ImagePullError() models.ImagePull }
	if errors.As(err, &pull) {
		return pull.ImagePullError().Message(true)
	}
	var own *driver.JobError
	if !l.cfg.Strict {
		// The engine's words, and ahead of them what the driver says to the job about a failure its
		// own settings caused, when that says more.
		reason := err.Error()
		if errors.As(err, &own) && !strings.Contains(reason, own.Public) {
			reason = own.Public + " (" + reason + ")"
		}
		return what + ": " + reason
	}
	if errors.As(err, &own) {
		what += ": " + own.Public
	}
	ref := strings.ToLower(rand.Text()[:10])
	l.client.logf("Job %s, reference %s: %s: %v", jobID, ref, what, err)
	return what + "; the launcher's log has the reason under reference " + ref
}

// deliverFailure retains capacity and the exact payload until delivery, terminal refusal or the
// worker's hard deadline. Each delivery window has a fresh budget after acquisition has ended.
//
// A report sent with the launcher key for an attempt the API already admitted is answered 409
// job-admitted (#1276, D2): the launcher requests the attempt's job token again, whose decision
// replays, and delivers the same failure with it, so only the job principal settles an admitted
// attempt.
func (l *Launcher) deliverFailure(ctx context.Context, s *supervised, reason string) {
	for ctx.Err() == nil {
		// Only the launcher can say that a job never ran, so it says so with its own key.
		token := s.token
		if s.unplaced {
			token = ""
		}
		report := runnercontract.JobCompleteRequest{
			Attempt: s.expected.Attempt, Phase: s.expected.Phase, ErrorMessage: reason, ImagePull: s.imagePull, Unplaced: s.unplaced, TimedOut: s.timedOut, Stopped: s.stopped, NeverStarted: s.neverStarted,
		}
		if s.timedOut {
			report.TimeoutPhase = runnercontract.TimeoutPhaseJob
		}
		err := l.client.fail(ctx, s.jobID, token, report)
		if err == nil {
			return
		}
		l.client.logf("Reporting job %s failed: %v", s.jobID, err)
		if s.unplaced && jobAdmitted(err) {
			// Not returned to its pool, an apply or a last attempt: it failed.
			s.unplaced = false
			continue
		}
		if s.token == "" && jobAdmitted(err) {
			tok, terr := l.client.JobToken(ctx, s.jobID, s.expected)
			switch {
			case terr == nil:
				s.token = tok.Token
				continue
			case terminalRefusal(terr):
				return
			default:
				l.client.logf("Reacquiring the job token of admitted job %s failed: %v", s.jobID, terr)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}
