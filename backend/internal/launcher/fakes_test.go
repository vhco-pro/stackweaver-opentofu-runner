// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// fakeAPI is the runner control plane a launcher talks to.
type fakeAPI struct {
	mu sync.Mutex
	// failHeartbeats makes the next n heartbeats that carry an inventory fail after their inventory is taken in, as a
	// response lost on the way back would; inventoryReports counts every inventory taken in.
	failHeartbeats   int
	inventoryReports int
	inventoryAges    []*time.Duration
	capabilities     []string
	offers           []runnercontract.PendingJob  // offered once each
	activeClaims     []runnercontract.ActiveClaim // complete startup inventory, empty by default
	claims           map[string]runnercontract.PendingJob
	statuses         map[string]string
	started          []string
	placements       map[string]*runnercontract.Placement
	failPullClears   int                                  // the next n pull clears answered with a transient failure
	reported         map[string]*runnercontract.Placement // POST /output with a placement alone
	timeouts         map[string]int                       // a job's TimeoutSeconds in its token
	pools            map[string]*runnercontract.PoolSettings
	caches           map[string]*runnercontract.CacheDescriptor // a job's descriptor in its token
	images           map[string]*runnercontract.JobImage        // a job's run image in its token
	identities       map[string]*runnercontract.Identity        // a job's identity binding in its token
	isolated         map[string]bool                            // a job whose token requires isolation
	preparations     map[string]bool                            // a job whose token prepares a configuration
	toolchains       map[string]*runnercontract.JobImage        // the toolchain a job's token names
	toolchainDigests []string                                   // the toolchains in use, on registration and heartbeats
	pullCreds        map[string]runnercontract.PullCredential   // by run image ID, served by GET /runner/jobs/:id/pull-credential
	cacheObjects     map[string][]byte                          // GET /runner/cache: org/kind/sha -> body
	cacheFetches     []string
	promotions       []runnercontract.CachePromotion // handed out once, with the next heartbeat
	uploads          []string                        // PUT /runner/cache: path?query and body
	drops            map[string]map[string]any
	ensure           []runnercontract.EnsureObject
	inventory        []runnercontract.InventoryEntry
	tokens           []string
	failed           map[string]string
	failedBy         map[string]string                              // the credential each failure was reported with
	completions      map[string][]runnercontract.JobCompleteRequest // every completion reported for a job, in order
	tokenRefusals    map[string]string                              // POST /token answers 409 with this reason for the job
	unplaced         []string                                       // jobs reported failed as never placed
	deregistered     bool
	drain            bool     // the heartbeat answers Drain, as after POST /runners/:id/actions/drain
	reapRunners      []string // the heartbeat names these lost runners of the pool for reaping
	heartbeats       int
	// free is the capacity the last heartbeat reported.
	free          int
	registrations int
	// keepOffering offers the same work again, as the API does until it is claimed.
	keepOffering bool
	// onStart runs when a job is claimed (POST /start), before the claim is answered.
	onStart func(job string)
	srv     *httptest.Server
}

func newFakeAPI(t *testing.T, caps ...string) *fakeAPI {
	t.Helper()
	f := newFakeAPIHandler(caps...)
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

func newFakeAPIHandler(caps ...string) *fakeAPI {
	return &fakeAPI{activeClaims: []runnercontract.ActiveClaim{}, capabilities: caps, statuses: map[string]string{}, failed: map[string]string{}, failedBy: map[string]string{}, tokenRefusals: map[string]string{}}
}

func (f *fakeAPI) url() string {
	if f.srv != nil {
		return f.srv.URL
	}
	return "http://control.example.test"
}

// roundTrip serves the fake API without sockets so the launcher's timers can run in synctest.
func (f *fakeAPI) roundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer func() { _ = req.Body.Close() }()
	}
	if req.URL.Path == "/api/v2/runner/heartbeat" {
		// Give the virtual clock room to advance while the launcher has no offers.
		select {
		case <-time.After(100 * time.Millisecond):
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}
	rec := httptest.NewRecorder()
	f.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func (f *fakeAPI) offer(jobs ...runnercontract.PendingJob) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.claims == nil {
		f.claims = map[string]runnercontract.PendingJob{}
	}
	for _, job := range jobs {
		// Current API offers include the next immutable claim identity. Older test cases that
		// exercise ordinary placement use their first attempt and the default plan operation.
		if job.Attempt == 0 {
			job.Attempt = 1
		}
		if job.JobType == "tofu_run" {
			if job.RunType == "" {
				job.RunType = "plan"
			}
			if strings.HasPrefix(job.RunType, "apply") {
				job.Phase = "apply"
			} else {
				job.Phase = "plan"
			}
		}
		f.claims[job.JobID] = job
		f.offers = append(f.offers, job)
	}
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/api/v2/runner")
	writeJSON := func(v any) {
		if err := json.NewEncoder(w).Encode(v); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}
	switch {
	case path == "/register":
		f.registrations++
		w.WriteHeader(http.StatusCreated)
		writeJSON(runnercontract.RegisterResponse{RunnerID: "runner-1", RunnerAPIKey: "swr-1", Capabilities: f.capabilities, ActiveClaims: f.activeClaims, ToolchainDigests: f.toolchainDigests})
	case path == "/heartbeat":
		f.heartbeats++
		var req runnercontract.HeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.free = req.AvailableCapacity
		var out []runnercontract.PendingJob
		if req.AvailableCapacity > 0 {
			n := min(req.AvailableCapacity, len(f.offers))
			out = f.offers[:n]
			if !f.keepOffering {
				f.offers = f.offers[n:]
			}
		}
		if req.Inventory != nil {
			f.inventory = req.Inventory
			f.inventoryReports++
			f.inventoryAges = append(f.inventoryAges, req.InventoryAge)
		}
		if f.failHeartbeats > 0 && req.Inventory != nil {
			f.failHeartbeats--
			http.Error(w, "response lost", http.StatusBadGateway)
			return
		}
		resp := runnercontract.HeartbeatResponse{PendingJobs: out, Ensure: f.ensure, ReapRunners: f.reapRunners, ActiveClaims: f.activeClaims, ToolchainDigests: f.toolchainDigests}
		if f.drain {
			// A draining runner is offered nothing (#933, D11).
			f.offers = append(out, f.offers...)
			resp = runnercontract.HeartbeatResponse{Drain: true, ActiveClaims: f.activeClaims}
		}
		if len(f.promotions) > 0 {
			resp.CachePromotions, f.promotions = f.promotions, nil
			resp.Mirror = &runnercontract.Mirror{TofuReleasesURL: "https://releases.mirror.test"}
		}
		writeJSON(resp)
	case strings.HasPrefix(path, "/jobs/") && strings.HasSuffix(path, "/pull-credential"):
		// The credential of the image the job's admitted attempt was given (#1276, D4).
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer swj-") {
			http.Error(w, "a job token may not use this endpoint", http.StatusForbidden)
			return
		}
		if r.URL.Query().Get("attempt") == "" {
			http.Error(w, "the attempt is required", http.StatusBadRequest)
			return
		}
		img := f.images[strings.TrimSuffix(strings.TrimPrefix(path, "/jobs/"), "/pull-credential")]
		if img == nil {
			http.NotFound(w, r)
			return
		}
		cred, ok := f.pullCreds[img.ID]
		if !ok {
			http.NotFound(w, r)
			return
		}
		writeJSON(cred)
	case strings.HasPrefix(path, "/cache/promotions/") && strings.HasSuffix(path, "/drop"):
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if f.drops == nil {
			f.drops = map[string]map[string]any{}
		}
		f.drops[strings.TrimSuffix(strings.TrimPrefix(path, "/cache/promotions/"), "/drop")] = body
		writeJSON(map[string]string{"status": "dropped"})
	case strings.HasPrefix(path, "/cache/") && r.Method == http.MethodPut:
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer swj-") {
			http.Error(w, "a job token may not use this endpoint", http.StatusForbidden)
			return
		}
		body, _ := io.ReadAll(r.Body)
		f.uploads = append(f.uploads, path+"?"+r.URL.RawQuery+" "+string(body))
		w.WriteHeader(http.StatusCreated)
	case strings.HasPrefix(path, "/cache/") && r.Method == http.MethodGet:
		// The launcher's read of an entry, under its runner token, never a job token.
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer swj-") {
			http.Error(w, "a job token may not use this endpoint", http.StatusForbidden)
			return
		}
		parts := strings.Split(strings.TrimPrefix(path, "/cache/"), "/")
		key := r.URL.Query().Get("organization") + "/" + strings.Join(parts, "/")
		f.cacheFetches = append(f.cacheFetches, key)
		body, ok := f.cacheObjects[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	case path == "/deregister":
		f.deregistered = true
		writeJSON(map[string]string{"status": "ok"})
	case strings.HasSuffix(path, "/start"):
		f.started = append(f.started, jobOf(path))
		if f.onStart != nil {
			f.onStart(jobOf(path))
		}
		var req runnercontract.JobStartRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if f.placements == nil {
			f.placements = map[string]*runnercontract.Placement{}
		}
		f.placements[jobOf(path)] = req.Placement
		claim := f.claims[jobOf(path)]
		if req.Attempt != claim.Attempt || req.Phase != claim.Phase || req.RunType != claim.RunType {
			http.Error(w, "start must name the offered claim", http.StatusBadRequest)
			return
		}
		writeJSON(map[string]any{"meta": runnercontract.JobStartResponse{Status: "started", Attempt: claim.Attempt, Phase: claim.Phase, RunType: claim.RunType}})
	case strings.HasSuffix(path, "/output"):
		if r.Header.Get("Authorization") != "Bearer swj-"+jobOf(path) {
			http.Error(w, "a placement is reported with the job's token", http.StatusForbidden)
			return
		}
		var req runnercontract.JobOutputRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Placement != nil && req.Placement.ImagePull != nil && req.Placement.ImagePull.Reason == "" && f.failPullClears > 0 {
			f.failPullClears--
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		if f.reported == nil {
			f.reported = map[string]*runnercontract.Placement{}
		}
		f.reported[jobOf(path)] = req.Placement
		writeJSON(map[string]string{"status": "received"})
	case strings.HasSuffix(path, "/token"):
		claim, fixed := f.claims[jobOf(path)]
		if fixed {
			var req runnercontract.JobTokenRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Attempt != claim.Attempt || req.Phase != claim.Phase || req.RunType != claim.RunType {
				http.Error(w, "token must name the original claim", http.StatusBadRequest)
				return
			}
		} else {
			claim.Attempt = 1
		}
		if f.statuses[jobOf(path)] == "applied" {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(map[string]any{"errors": []map[string]string{{"code": runnercontract.ErrorCodeJobTerminal}}})
			return
		}
		if reason := f.tokenRefusals[jobOf(path)]; reason != "" {
			w.Header().Set("Content-Type", "application/vnd.api+json")
			w.WriteHeader(http.StatusConflict)
			writeJSON(map[string]any{"errors": []map[string]string{{"status": "409", "title": "Conflict", "detail": reason}}})
			return
		}
		f.tokens = append(f.tokens, jobOf(path))
		writeJSON(runnercontract.JobToken{Token: "swj-" + jobOf(path), JobID: jobOf(path), Attempt: claim.Attempt, Phase: claim.Phase, RunType: claim.RunType, ContractVersion: runnercontract.Version, TimeoutSeconds: f.timeouts[jobOf(path)], Pool: f.pools[jobOf(path)], Cache: f.caches[jobOf(path)], Image: f.images[jobOf(path)], Identity: f.identities[jobOf(path)], RequiresIsolation: f.isolated[jobOf(path)], Preparation: f.preparations[jobOf(path)], Toolchain: f.toolchains[jobOf(path)]})
	case strings.HasSuffix(path, "/status"):
		status := f.statuses[jobOf(path)]
		if status == "" {
			status = "running"
		}
		if status == "deleted" {
			w.Header().Set("Content-Type", "application/vnd.api+json")
			w.WriteHeader(http.StatusNotFound)
			writeJSON(map[string]any{"errors": []map[string]string{{
				"status": "404", "code": runnercontract.ErrorCodeJobDeleted, "title": "Not Found",
			}}})
			return
		}
		writeJSON(map[string]string{"status": status})
	case strings.HasSuffix(path, "/complete"):
		var req runnercontract.JobCompleteRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if slices.Contains(f.capabilities, runnercontract.CapabilityJobToken) && r.Header.Get("Authorization") != "Bearer swj-"+jobOf(path) {
			claim, exists := f.claims[jobOf(path)]
			if r.Header.Get("Authorization") != "Bearer swr-1" || !exists || req.Status != "failed" || req.Attempt != claim.Attempt || req.Phase != claim.Phase {
				http.Error(w, "runner-key completion requires an exact failed startup", http.StatusForbidden)
				return
			}
		}
		if req.Unplaced {
			// Taken with the launcher's key only, and never for an apply.
			if r.Header.Get("Authorization") != "Bearer swr-1" || req.Phase == "apply" {
				w.WriteHeader(http.StatusConflict)
				writeJSON(map[string]any{"errors": []map[string]string{{"code": runnercontract.ErrorCodeJobAdmitted}}})
				return
			}
			f.unplaced = append(f.unplaced, jobOf(path))
		}
		f.failed[jobOf(path)] = req.ErrorMessage
		if f.completions == nil {
			f.completions = map[string][]runnercontract.JobCompleteRequest{}
		}
		f.completions[jobOf(path)] = append(f.completions[jobOf(path)], req)
		f.failedBy[jobOf(path)] = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if f.statuses[jobOf(path)] == "deleted" {
			// What the API answers for a run or a job whose row is gone (writeRunnerJobReadError).
			w.Header().Set("Content-Type", "application/vnd.api+json")
			w.WriteHeader(http.StatusNotFound)
			writeJSON(map[string]any{"errors": []map[string]string{{
				"status": "404", "code": runnercontract.ErrorCodeJobDeleted, "title": "Job not found", "detail": "the job no longer exists",
			}}})
			return
		}
		writeJSON(map[string]string{"status": "ok"})
	default:
		http.NotFound(w, r)
	}
}

func jobOf(path string) string {
	parts := strings.Split(path, "/")
	if len(parts) >= 3 {
		return parts[2]
	}
	return ""
}

// startPlacement is the placement a launcher reported when it claimed job.
func (f *fakeAPI) startPlacement(job string) *runnercontract.Placement {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.placements[job]
}

func (f *fakeAPI) snapshot() (started, tokens []string, failed map[string]string, deregistered bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.started...), append([]string(nil), f.tokens...), maps.Clone(f.failed), f.deregistered
}

// reports are the completions reported for job, in order.
func (f *fakeAPI) reports(job string) []runnercontract.JobCompleteRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.completions[job])
}

// fakeDriver places nothing real: each placement ends when the test (or Kill) ends it.
type fakeDriver struct {
	name     string
	mu       sync.Mutex
	placed   []driver.Request
	exits    map[string]chan driver.Exit
	pingErr  error
	placeErr error // every Place fails with it when set
	reattach bool
	// sharedNetwork is a container driver without a jobs network.
	sharedNetwork bool
	// onKill runs when a placement is killed, before its executor exits.
	onKill  func(job string)
	reaped  []map[string]string
	listed  []driver.Placement
	killed  []string
	removed []driver.Placement
	kept    [][]string // the toolchain digests of each PruneToolchains call
}

func (d *fakeDriver) PruneToolchains(_ context.Context, digests []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.kept = append(d.kept, digests)
	return nil
}

func (d *fakeDriver) pruned() [][]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.kept)
}

func newFakeDriver(name string) *fakeDriver {
	return &fakeDriver{name: name, exits: map[string]chan driver.Exit{}}
}

func (d *fakeDriver) Name() string { return d.name }
func (d *fakeDriver) Capabilities() driver.Capabilities {
	return driver.Capabilities{SupportsReattach: d.reattach, IsolatesNetwork: !d.sharedNetwork}
}
func (d *fakeDriver) Ping(context.Context) error { return d.pingErr }
func (d *fakeDriver) Place(ctx context.Context, req driver.Request) (driver.Placement, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	// An engine or a cluster refuses a request whose context is done.
	if err := ctx.Err(); err != nil {
		return driver.Placement{}, err
	}
	if d.placeErr != nil {
		return driver.Placement{}, d.placeErr
	}
	d.placed = append(d.placed, req)
	d.exits[req.JobID] = make(chan driver.Exit, 1)
	return driver.Placement{ID: "c-" + req.JobID, Labels: req.Labels}, nil
}

func (d *fakeDriver) exitCh(p driver.Placement) chan driver.Exit {
	d.mu.Lock()
	defer d.mu.Unlock()
	job := p.Labels[driver.LabelJob]
	if d.exits[job] == nil {
		d.exits[job] = make(chan driver.Exit, 1)
	}
	return d.exits[job]
}

func (d *fakeDriver) Wait(ctx context.Context, p driver.Placement) (driver.Exit, error) {
	select {
	case e := <-d.exitCh(p):
		return e, nil
	case <-ctx.Done():
		return driver.Exit{}, ctx.Err()
	}
}

func (d *fakeDriver) Kill(_ context.Context, p driver.Placement, _ time.Duration) error {
	d.mu.Lock()
	d.killed = append(d.killed, p.Labels[driver.LabelJob])
	onKill := d.onKill
	d.mu.Unlock()
	if onKill != nil {
		onKill(p.Labels[driver.LabelJob])
	}
	select {
	case d.exitCh(p) <- driver.Exit{Code: exitStopped, Confirmed: true}:
	default:
	}
	return nil
}

func (d *fakeDriver) Remove(_ context.Context, p driver.Placement) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.removed = append(d.removed, p)
	return nil
}

// removal is the placement the launcher removed for job, and whether it did.
func (d *fakeDriver) removal(job string) (driver.Placement, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range d.removed {
		if p.Labels[driver.LabelJob] == job {
			return p, true
		}
	}
	return driver.Placement{}, false
}

// Reap records the selector of each sweep of kept placements.
func (d *fakeDriver) Reap(_ context.Context, selector map[string]string, _ func(driver.Placement) bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reaped = append(d.reaped, maps.Clone(selector))
	return nil
}

func (d *fakeDriver) List(context.Context, map[string]string) ([]driver.Placement, error) {
	return d.listed, nil
}

func (d *fakeDriver) Logs(context.Context, driver.Placement) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("")), nil
}

// end ends job's placement with code.
func (d *fakeDriver) end(job string, code int) {
	d.exitCh(driver.Placement{Labels: map[string]string{driver.LabelJob: job}}) <- driver.Exit{Code: code}
}

func (d *fakeDriver) placements() []driver.Request {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]driver.Request(nil), d.placed...)
}

// testConfig is a customer launcher's configuration against f.
func testConfig(f *fakeAPI) Config {
	return Config{
		ServerURL: f.url(), RegistrationToken: "swa-agent", PoolID: "pool-1", Name: "launcher-test",
		Engines: []string{"tofu", "ansible"}, Capacity: 2, JobImages: map[string]string{"tofu": "platform:1", "ansible": "platform:1"},
		HeartbeatWait: time.Second, IdleBeat: 20 * time.Millisecond, StatusInterval: 20 * time.Millisecond,
		// These drivers leave jobs running until the test ends. Drain tests set their own grace.
		DrainGrace: 10 * time.Millisecond, KillGrace: 100 * time.Millisecond,
	}
}

// eventually polls cond until it holds or two seconds pass.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// runLauncher runs l until the test ends, then stops it and waits for its drain, so no launcher
// outlives its test.
func runLauncher(t *testing.T, l *Launcher) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = l.Run(ctx)
	}()
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the launcher did not stop within ten seconds")
		}
	})
}
