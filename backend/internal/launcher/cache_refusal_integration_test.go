// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A real launcher's heartbeat and populator against the API's heartbeat, cache upload and promotion
// drop handlers on a throwaway database whose audit tables are migrated (audit feature 1a, AC-09): a
// poisoned verification whose refusal cannot be recorded leaves the promotion pending and records
// nothing, a later verification that succeeds uploads and records nothing, and a poisoned
// verification records exactly one refusal.
//
//	go test -tags integration ./internal/launcher/ -run TestCacheRefusalThroughLauncher

//go:build integration

package launcher

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/launcher/cache"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

// switchVerifier verifies an entry, or reports a poisoning while poisoned is set.
type switchVerifier struct{ poisoned *atomic.Bool }

func (v switchVerifier) Verify(_ context.Context, e runnercontract.CacheEntry, dir string) (*cache.Artifact, error) {
	if v.poisoned.Load() {
		return nil, fmt.Errorf("%w: the archive differs from the published digest", cache.ErrPoisoned)
	}
	body := []byte(e.Name + " " + e.Version + " verified tarball")
	path := filepath.Join(dir, "artifact")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return nil, err
	}
	return &cache.Artifact{Path: path, SHA256: hexDigest(body), Size: int64(len(body)), SourceURL: "https://galaxy.example/x.tar.gz", Verification: cache.Verified}, nil
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestCacheRefusalThroughLauncher(t *testing.T) {
	af := audittest.New(t)
	// A copy of the package's template, migrated once per test process (audittest.Run in TestMain).
	name := af.CloneTemplate()
	db, err := af.Open(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "refusal-" + sfx}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "refusal-pool-" + sfx}
	runner := &models.Runner{ID: uuid.New(), OrganizationID: &org.ID, AgentPoolID: &pool.ID, Name: "refusal-launcher-" + sfx, Status: models.RunnerStatusOnline, MaxConcurrentJobs: 1}
	for _, obj := range []any{org, pool, runner} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seeding %T: %v", obj, err)
		}
	}
	if err := svcaudit.New(db).Record(context.Background(), audit.Event{
		Action: "organization.update", ResourceType: "organization", Category: audit.CategoryResource,
		OrganizationID: &org.ID, Meta: audit.Meta{ActorType: new("system")},
	}); err != nil {
		t.Fatalf("seeding the organization's chain: %v", err)
	}
	promote := func() *models.CachePromotion {
		p := &models.CachePromotion{
			OrganizationID: org.ID, AgentPoolID: &pool.ID, RunnerID: runner.ID, JobKind: string(models.JobTypeTofuRun), JobID: "run-" + uuid.NewString()[:16],
			Entry: models.JSONB{"kind": "collection", "name": "community.general", "version": "9.4." + uuid.NewString()[:4]}, Status: models.CachePromotionPending,
		}
		if err := db.Create(p).Error; err != nil {
			t.Fatal(err)
		}
		return p
	}
	status := func(id uuid.UUID) string {
		var p models.CachePromotion
		if err := db.First(&p, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		return p.Status
	}
	refusals := func() int64 {
		var n int64
		if err := db.Raw(`SELECT count(*) FROM audit_logs WHERE action = 'cache.poisoning_refused'`).Scan(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	scope := "org:" + org.ID.String()

	// The API: the real heartbeat, upload and drop handlers behind the runner middleware; registration
	// answers with the seeded runner and the fake API serves every other control-plane call.
	store := storagetest.NewMemory()
	runnerRepo := repository.NewRunnerRepository(db)
	h := handlers.NewRunnerAgentHandlerWithRepos(runnerRepo, repository.NewRunnerJobExecutionRepository(db), repository.NewAgentPoolRepository(db),
		apikey.NewService(repository.NewAPIKeyRepository(db), nil, nil, nil), repository.NewAnsibleJobRepository(db), repository.NewAnsiblePlaybookRepository(db),
		nil, nil, nil, nil, nil, nil, nil, store, db)
	key := &models.APIKey{
		Scopes:         models.StringArray{"runner:" + runner.ID.String() + ":heartbeat", "runner:" + runner.ID.String() + ":jobs"},
		OrganizationID: &org.ID, AgentPoolID: &pool.ID,
	}
	var mu sync.Mutex
	var drops []int
	fake := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if c.GetHeader("Authorization") == "Bearer swr-1" {
			c.Set("auth_method", "api_key")
			c.Set("api_key", key)
		}
		c.Next()
		if strings.HasSuffix(c.Request.URL.Path, "/drop") {
			mu.Lock()
			drops = append(drops, c.Writer.Status())
			mu.Unlock()
		}
	})
	r.POST("/api/v2/runner/register", func(c *gin.Context) {
		c.JSON(http.StatusCreated, runnercontract.RegisterResponse{
			RunnerID: runner.ID.String(), RunnerAPIKey: "swr-1", ActiveClaims: []runnercontract.ActiveClaim{},
			Capabilities: []string{runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery},
		})
	})
	authed := r.Group("/api/v2/runner", middleware.RunnerAuth(runnerRepo, nil))
	authed.POST("/heartbeat", middleware.RequireRunnerToken(), h.Heartbeat)
	authed.PUT("/cache/:kind/:sha256", middleware.RequireRunnerToken(), h.PutCacheEntry)
	authed.POST("/cache/promotions/:id/drop", middleware.RequireRunnerToken(), h.DropCachePromotion)
	// gin presets 404 for an unmatched route; the fake API sets its own status.
	r.NoRoute(func(c *gin.Context) { c.Status(http.StatusOK); fake.ServeHTTP(c.Writer, c.Request) })
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)

	// The organization's head row goes, in a chain that holds a row, so recording a refusal fails.
	var headSeq int64
	var headHash string
	if err := db.Raw(`SELECT seq, encode(hash, 'hex') FROM audit_chain_heads WHERE chain_scope = ?`, scope).Row().Scan(&headSeq, &headHash); err != nil {
		t.Fatal(err)
	}
	if err := audittest.Corrupt(af, name, `DELETE FROM public.audit_chain_heads WHERE chain_scope = '`+scope+`'`); err != nil {
		t.Fatal(err)
	}

	poisoned := &atomic.Bool{}
	poisoned.Store(true)
	first := promote()
	attempted := make(chan string, 16)
	release := make(chan struct{})
	var once sync.Once
	cfg := testConfig(fake)
	cfg.ServerURL = srv.URL
	l := New(cfg, newFakeDriver("container"))
	l.goos = "linux"
	l.verifiers = func(*runnercontract.Mirror) map[runnercontract.CacheKind]cache.Verifier {
		return map[runnercontract.CacheKind]cache.Verifier{runnercontract.CacheKindCollection: switchVerifier{poisoned: poisoned}}
	}
	l.promoted = func(id string) {
		select {
		case attempted <- id:
		default: // later attempts are not awaited; never block the populator
		}
		if id == first.ID.String() {
			once.Do(func() { <-release })
		}
	}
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
			buf := make([]byte, 1<<20)
			t.Errorf("the launcher did not stop within ten seconds:\n%s", buf[:runtime.Stack(buf, true)])
		}
	})

	// The first attempt, poisoned while the head is gone: 503, still pending, no refusal.
	select {
	case id := <-attempted:
		if id != first.ID.String() {
			t.Fatalf("the populator attempted %s first, want %s", id, first.ID)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the populator never attempted the first promotion")
	}
	mu.Lock()
	got := append([]int(nil), drops...)
	mu.Unlock()
	if len(got) != 1 || got[0] != http.StatusServiceUnavailable {
		t.Errorf("drop answers = %v, want one 503", got)
	}
	if s := status(first.ID); s != models.CachePromotionPending {
		t.Errorf("first promotion %s after the failed refusal, want pending", s)
	}
	if n := refusals(); n != 0 {
		t.Errorf("%d refusals after the failed refusal, want 0", n)
	}

	// With the head restored and the source verifying, a later heartbeat's attempt uploads.
	if err := audittest.Corrupt(af, name, fmt.Sprintf(`INSERT INTO public.audit_chain_heads (chain_scope, seq, hash) VALUES ('%s', %d, decode('%s', 'hex'))`, scope, headSeq, headHash)); err != nil {
		t.Fatal(err)
	}
	poisoned.Store(false)
	close(release)
	waitFor(t, "the first promotion's upload", 30*time.Second, func() bool { return status(first.ID) == models.CachePromotionPromoted })
	var entries int64
	db.Model(&models.CacheEntry{}).Where("organization_id = ?", org.ID).Count(&entries)
	if entries != 1 {
		t.Errorf("%d cache rows after the upload, want 1", entries)
	}
	if n := refusals(); n != 0 {
		t.Errorf("%d refusals after the upload, want 0", n)
	}

	// A second run whose verification is poisoned again records exactly one refusal.
	poisoned.Store(true)
	second := promote()
	waitFor(t, "the second promotion's drop", 30*time.Second, func() bool { return status(second.ID) == models.CachePromotionDropped })
	if n := refusals(); n != 1 {
		t.Errorf("%d refusals after the poisoned drop, want 1", n)
	}
	if v, err := audittest.Verify(af, name, "public", audittest.App, scope); err != nil || v.Verdict != "intact" {
		t.Errorf("the organization's chain after the refusal: %+v %v", v, err)
	}
}
