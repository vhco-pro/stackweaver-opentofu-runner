// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/jobproc"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// Invocation is what the in-process driver hands an executor function: the job and its token, in
// memory.
type Invocation struct {
	ServerURL string
	JobID     string
	Token     string
	RunType   string
	RunnerID  string
	// Placement is where the driver placed the job, for the executor to report (AC77).
	Placement *runnercontract.Placement
	// CacheDir is the launcher's copy of the job's organization's cache; empty for none. The
	// executor only reads it.
	CacheDir             string
	CacheRemoteExhausted bool
	// LimitsReport says which of the pool's limits were enforced, for the job's output; the
	// in-process driver enforces none (AC24).
	LimitsReport string
}

// ExecutorFunc runs one job to its end and returns the executor's exit code; it must stop when ctx
// ends.
type ExecutorFunc func(ctx context.Context, inv Invocation) int

// ErrImageRefused is returned by the in-process driver for a job whose resolved image is not its
// engine's job image (AC30): the job would run on the launcher host's own toolchain, not the image
// it asked for.
var ErrImageRefused = errors.New("the in-process driver runs each engine's job image only")

// InProcess runs the executor in the launcher's own process (D4): no isolation beyond the
// executor's allowlisted environment, the non-dumpable launcher and, with ReapLeftovers, no process
// of a finished job running into the next one, so it is for customer pools that choose it and dev
// slots, never a hosted launcher under hosted.strict. Jobs that run at the same time are not
// isolated from each other.
type InProcess struct {
	// JobImages maps each engine to the job image this launcher's toolchain stands for: a job
	// resolved to its own engine's job image, or to no image, runs here; any other is refused
	// (one-launcher spec, A3).
	JobImages map[string]string
	// Executors maps an engine ("tofu", "ansible") to the executor that runs its jobs.
	Executors map[string]ExecutorFunc
	// ReapLeftovers stops every process a job left behind before the next job is placed (#1426):
	// the launcher becomes the reaper of its jobs' orphans, and once a job has ended the driver
	// takes no new job until no job runs and a sweep has killed every descendant other than the
	// launcher's own helpers. A job's end is reported only after the sweep its end allowed. The
	// launcher always sets it; it is a field so that tests of the driver's other behavior do not
	// kill their own test binary's processes.
	ReapLeftovers bool
	// Logf, when set, reports what a sweep stopped and a sweep that failed.
	Logf func(format string, args ...any)
	// sweep replaces jobproc.Sweep in tests.
	sweep func(context.Context) (jobproc.Result, error)

	mu      sync.Mutex
	running map[string]*inprocessJob

	// jobsMu orders placements with sweeps: a sweep runs under it, so no job starts mid-sweep.
	jobsMu sync.Mutex
	active int
	// dirty is set when a job ends and cleared by a sweep that succeeds; while it is set, no job is
	// admitted.
	dirty     bool
	unswept   error
	lastSweep time.Time
	// changed is closed and replaced whenever a job ends or a sweep runs, to wake waiting admits.
	changed      chan struct{}
	subreaper    sync.Once
	subreaperErr error
}

type inprocessJob struct {
	placement Placement
	cancel    context.CancelFunc
	done      chan struct{}
	code      int
}

// Name is "inprocess".
func (d *InProcess) Name() string { return NameInProcess }

// Capabilities: nothing is isolated and a placement does not outlive the launcher.
func (d *InProcess) Capabilities() Capabilities { return Capabilities{} }

// Ping always succeeds: there is nothing to reach.
func (d *InProcess) Ping(context.Context) error { return nil }

// Place starts the executor for req's engine on a goroutine.
func (d *InProcess) Place(ctx context.Context, req Request) (Placement, error) {
	if req.Image != "" && req.Image != d.JobImages[req.Kind] {
		err := fmt.Errorf("%w: the job resolved the image %s, and this pool's launcher runs %s; use a container or Kubernetes pool for a custom run image", ErrImageRefused, req.Image, d.jobImageName(req.Kind))
		return Placement{}, &JobError{Public: err.Error(), Err: err}
	}
	run := d.Executors[req.Kind]
	if run == nil {
		return Placement{}, fmt.Errorf("this launcher does not run %s jobs", req.Kind)
	}
	if req.Resources.Required {
		return Placement{}, errors.New("the pool requires enforced limits, which the in-process driver cannot apply")
	}
	if err := d.admit(ctx); err != nil {
		return Placement{}, err
	}
	p := Placement{ID: "inprocess-" + req.JobID + "-" + strconv.Itoa(req.Attempt), Labels: maps.Clone(req.Labels)}
	// The job runs past the request that placed it: its own context, ended by Kill.
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	j := &inprocessJob{placement: p, cancel: cancel, done: make(chan struct{})}
	d.mu.Lock()
	if d.running == nil {
		d.running = map[string]*inprocessJob{}
	}
	d.running[p.ID] = j
	d.mu.Unlock()
	host, _ := os.Hostname()
	inv := Invocation{
		ServerURL: req.Server, JobID: req.JobID, Token: req.Token, RunType: req.RunType, RunnerID: req.RunnerID,
		Placement:            &runnercontract.Placement{PlacementID: p.ID, Node: host},
		LimitsReport:         LimitsReport(req.Resources, nil),
		CacheRemoteExhausted: req.CacheRemoteExhausted,
	}
	if req.Cache != nil {
		inv.CacheDir = req.Cache.Dir
	}
	go func() {
		defer close(j.done)
		j.code = d.runJob(ctx, run, inv)
		cancel()
		// The job's end is reported only once what it left behind is gone.
		d.release(ctx)
	}()
	return p, nil
}

// runJob runs a job's executor. A panic in it ends that job alone: every other job of the launcher
// runs in this process too.
func (d *InProcess) runJob(ctx context.Context, run ExecutorFunc, inv Invocation) (code int) {
	defer func() {
		if r := recover(); r != nil {
			code = exitCodeUnreported
			if d.Logf != nil {
				d.Logf("The executor of job %s panicked: %v\n%s", inv.JobID, r, debug.Stack())
			}
		}
	}()
	return run(ctx, inv)
}

// sweepTimeout bounds one sweep of leftover processes; sweepRetry spaces the retries of one that
// failed.
const (
	sweepTimeout = 30 * time.Second
	sweepRetry   = 30 * time.Second
)

// Accepting reports whether the driver can take a new job now: it cannot while what an ended job
// left behind has not been swept, which waits for every running job to end. The launcher offers
// no capacity meanwhile, so it drains rather than claim jobs it would have to hold back. A sweep
// that failed is retried here.
func (d *InProcess) Accepting() bool {
	if !d.ReapLeftovers {
		return true
	}
	d.jobsMu.Lock()
	defer d.jobsMu.Unlock()
	d.enableSubreaperLocked()
	if d.subreaperErr != nil {
		return false
	}
	if d.dirty && d.active == 0 && time.Since(d.lastSweep) >= sweepRetry {
		d.sweepLocked(context.Background())
	}
	return !d.dirty
}

func (d *InProcess) enableSubreaperLocked() {
	d.subreaper.Do(func() {
		d.subreaperErr = jobproc.EnableSubreaper()
		if d.subreaperErr != nil && d.Logf != nil {
			d.Logf("The in-process driver takes no jobs: %v", d.subreaperErr)
		}
	})
}

// admit counts a job in before it starts. While an ended job's leftovers are unswept it waits,
// until ctx ends, for the running jobs to end and the sweep to succeed.
func (d *InProcess) admit(ctx context.Context) error {
	if !d.ReapLeftovers {
		return nil
	}
	for {
		d.jobsMu.Lock()
		d.enableSubreaperLocked()
		if d.subreaperErr != nil {
			d.jobsMu.Unlock()
			return fmt.Errorf("refusing a job: %w", d.subreaperErr)
		}
		if d.dirty && d.active == 0 {
			d.sweepLocked(ctx)
			if d.dirty {
				err := d.unswept
				d.jobsMu.Unlock()
				return fmt.Errorf("refusing a job while processes of an earlier job may remain: %w", err)
			}
		}
		if !d.dirty {
			d.active++
			d.jobsMu.Unlock()
			return nil
		}
		wake := d.changedLocked()
		d.jobsMu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return fmt.Errorf("refusing a job while an earlier job's processes wait for the running jobs to end: %w", ctx.Err())
		}
	}
}

// release counts a job out, marks its leftovers for a sweep and, when it was the last one running,
// sweeps.
func (d *InProcess) release(ctx context.Context) {
	if !d.ReapLeftovers {
		return
	}
	d.jobsMu.Lock()
	defer d.jobsMu.Unlock()
	d.active--
	if !d.dirty && d.active > 0 && d.Logf != nil {
		d.Logf("Taking no new jobs until %d running job(s) finish, so the processes finished jobs left can be stopped", d.active)
	}
	d.dirty = true
	if d.active == 0 {
		d.sweepLocked(ctx)
	}
	d.notifyLocked()
}

func (d *InProcess) changedLocked() chan struct{} {
	if d.changed == nil {
		d.changed = make(chan struct{})
	}
	return d.changed
}

func (d *InProcess) notifyLocked() {
	if d.changed != nil {
		close(d.changed)
		d.changed = nil
	}
}

// sweepLocked runs one sweep; jobsMu is held and no job runs.
func (d *InProcess) sweepLocked(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sweepTimeout)
	defer cancel()
	sweep := d.sweep
	if sweep == nil {
		sweep = jobproc.Sweep
	}
	r, err := sweep(ctx)
	d.lastSweep = time.Now()
	d.unswept = err
	if err == nil {
		d.dirty = false
	}
	d.notifyLocked()
	if d.Logf == nil {
		return
	}
	if r.Killed > 0 {
		d.Logf("Stopped %d process(es) that finished jobs left running", r.Killed)
	}
	if len(r.Foreign) > 0 {
		d.Logf("Finished jobs left processes %v that run as another user, which the launcher cannot stop", r.Foreign)
	}
	if err != nil {
		d.Logf("Taking no jobs until processes that finished jobs left running are stopped: %v", err)
	}
}

func (d *InProcess) jobImageName(kind string) string {
	if d.JobImages[kind] == "" {
		return "the " + kind + " job image"
	}
	return d.JobImages[kind]
}

func (d *InProcess) job(p Placement) (*inprocessJob, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	j := d.running[p.ID]
	if j == nil {
		return nil, ErrNotFound
	}
	return j, nil
}

// Wait blocks until the executor returns.
func (d *InProcess) Wait(ctx context.Context, p Placement) (Exit, error) {
	j, err := d.job(p)
	if err != nil {
		return Exit{}, err
	}
	select {
	case <-j.done:
		return Exit{Code: j.code, Confirmed: true}, nil
	case <-ctx.Done():
		return Exit{}, ctx.Err()
	}
}

// Kill asks the executor to stop and waits up to grace for it to return.
func (d *InProcess) Kill(ctx context.Context, p Placement, grace time.Duration) error {
	j, err := d.job(p)
	if err != nil {
		return err
	}
	j.cancel()
	select {
	case <-j.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(grace):
		select {
		case <-j.done:
			return nil
		default:
			return fmt.Errorf("%w: %s", ErrStopUnconfirmed, p.ID)
		}
	}
}

// Remove forgets an ended placement.
func (d *InProcess) Remove(_ context.Context, p Placement) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	j := d.running[p.ID]
	if j == nil {
		return nil
	}
	select {
	case <-j.done:
		delete(d.running, p.ID)
		return nil
	default:
		return fmt.Errorf("%w: %s", ErrStopUnconfirmed, p.ID)
	}
}

// List returns this process's running placements matching selector; none outlives the process.
func (d *InProcess) List(_ context.Context, selector map[string]string) ([]Placement, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []Placement
	for _, j := range d.running {
		if matches(j.placement.Labels, selector) {
			out = append(out, j.placement)
		}
	}
	return out, nil
}

// Logs is empty: an in-process executor logs to the launcher's own output.
func (d *InProcess) Logs(context.Context, Placement) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("")), nil
}

// matches reports whether labels carry every selector entry.
func matches(labels, selector map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}
