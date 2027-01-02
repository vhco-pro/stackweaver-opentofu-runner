// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestLauncherMetricsCountExpiredClaimWaitingForObjects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newFakeDriver(driver.NameKubernetes)
		l := New(Config{ServerURL: "http://control.example.test", MetricsEnabled: true}, d)
		ensured := make(chan struct{})
		l.ensured.Store(&ensured)
		offer := recoveryOffers()[0]
		api := &recoveryAPI{boundRequests: true}
		const jobToken = "test-job-token"
		l.client.http.Transport = claimRecoveryRoundTrip(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/token") {
				return recoveryResponse(req, http.StatusOK, runnercontract.JobToken{
					Token: jobToken, JobID: offer.JobID, Attempt: offer.Attempt,
					ContractVersion: runnercontract.Version, ExpiresAt: time.Now().Add(time.Second),
				})
			}
			return api.roundTrip(req)
		})

		s := &supervised{jobID: offer.JobID, expected: runnercontract.JobTokenRequest{Attempt: offer.Attempt}}
		l.acquire(t.Context(), offer, s)
		if s.token != jobToken || len(d.placements()) != 0 {
			t.Fatal("the launcher must get a job token and stop before placement")
		}
		scrape := httptest.NewRecorder()
		l.metrics.handler.ServeHTTP(scrape, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
		for _, want := range []string{
			"stackweaver_launcher_claim_duration_seconds_count{engine=\"ansible\"} 1\n",
			"stackweaver_launcher_acquisitions_total{engine=\"ansible\",outcome=\"not_started\"} 1\n",
			"stackweaver_launcher_placement_duration_seconds_count{engine=\"ansible\"} 0\n",
		} {
			if !strings.Contains(scrape.Body.String(), want) {
				t.Errorf("scrape lacks %q", want)
			}
		}
	})
}

func TestLauncherMetricsReportPlacementAndHeartbeatFailures(t *testing.T) {
	api := newFakeAPIHandler(runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	var refused atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/runner/heartbeat" && !refused.Swap(true) {
			http.Error(w, "private-heartbeat-error", http.StatusServiceUnavailable)
			return
		}
		api.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)

	env := map[string]string{
		EnvServer: server.URL, EnvDriver: "container", EnvToken: "private-registration-token", EnvPoolID: "private-pool",
		EnvCapacity: "2", EnvHealthAddr: "127.0.0.1:0", EnvMetricsEnabled: "true",
	}
	cfg, err := ConfigFromEnv(Binary{Version: "private-version-from-the-environment"}, func(key string) string { return env[key] })
	if err != nil {
		t.Fatal(err)
	}
	cfg.IdleBeat = 20 * time.Millisecond
	cfg.HeartbeatWait = time.Second
	d := newFakeDriver("container")
	d.placeErr = errors.New("private-driver-error")
	l := New(cfg, d)
	l.goos = "linux"

	listening := make(chan net.Addr, 1)
	l.onHealthListen = func(addr net.Addr) { listening <- addr }
	runLauncher(t, l)
	var address net.Addr
	select {
	case address = <-listening:
	case <-time.After(3 * time.Second):
		t.Fatal("the launcher health listener did not start")
	}
	client := &http.Client{Timeout: time.Second}
	t.Cleanup(client.CloseIdleConnections)
	get := func(path string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+address.String()+path, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s returned %d, want 200", path, resp.StatusCode)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	const idle = "stackweaver_launcher_slots_occupied 0\n"
	if !strings.Contains(get("/metrics"), idle) {
		t.Fatal("an idle launcher does not report zero occupied slots")
	}

	api.offer(
		runnercontract.PendingJob{JobID: "private-job", JobType: "tofu_run", RunType: "plan"},
		runnercontract.PendingJob{JobID: "private-work", JobType: runnercontract.JobTypeWorkItem, Engine: "private-engine"},
	)
	eventually(t, "the failed placement", func() bool {
		_, _, failed, _ := api.snapshot()
		return len(failed) == 2
	})
	eventually(t, "zero occupied slots after both placements fail", func() bool {
		return strings.Contains(get("/metrics"), idle)
	})
	body := get("/metrics")
	for _, want := range []string{
		"stackweaver_launcher_slots 2\n",
		"stackweaver_launcher_info{driver=\"container\",version=\"unknown\"} 1\n",
		"stackweaver_launcher_acquisitions_total{engine=\"other\",outcome=\"place_failed\"} 1\n",
		"stackweaver_launcher_acquisitions_total{engine=\"tofu\",outcome=\"place_failed\"} 1\n",
		"stackweaver_launcher_claim_duration_seconds_count{engine=\"tofu\"} 1\n",
		"stackweaver_launcher_placement_duration_seconds_count{engine=\"tofu\"} 1\n",
		"stackweaver_launcher_heartbeats_total{result=\"http_error\"} 1\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape lacks %q", want)
		}
	}
	if strings.Contains(body, "private-") {
		t.Error("scrape contains a private value")
	}
	families := metricstest.Parse(t, strings.NewReader(body))
	for _, problem := range metricstest.LauncherLabels.Problems(families, nil, []string{"private-"}) {
		t.Error(problem)
	}
	for name := range metricstest.LauncherLabels {
		if _, served := families[name]; !served {
			t.Errorf("the launcher does not serve %s", name)
		}
	}
	get("/healthz")

	d.mu.Lock()
	d.placeErr = nil
	d.mu.Unlock()
	api.offer(runnercontract.PendingJob{JobID: "private-accepted", JobType: "tofu_run", RunType: "plan"})
	eventually(t, "the accepted placement", func() bool { return len(d.placements()) == 1 })
	if !strings.Contains(get("/metrics"), "stackweaver_launcher_slots_occupied 1\n") {
		t.Error("one accepted job in flight does not report one occupied slot")
	}
	d.end("private-accepted", 0)
	eventually(t, "zero occupied slots after the job ends", func() bool {
		return strings.Contains(get("/metrics"), idle)
	})

	d.mu.Lock()
	d.placeErr = &driver.UnavailableError{Err: errors.New("private-daemon-error")}
	d.mu.Unlock()
	api.offer(runnercontract.PendingJob{JobID: "private-refused", JobType: "tofu_run", RunType: "plan"})
	eventually(t, "the driver that cannot place", func() bool {
		return strings.Contains(get("/metrics"), "stackweaver_launcher_acquisitions_total{engine=\"tofu\",outcome=\"driver_unavailable\"} 1\n")
	})
	if !strings.Contains(get("/metrics"), "stackweaver_launcher_acquisitions_total{engine=\"tofu\",outcome=\"placed\"} 1\n") {
		t.Error("the accepted job does not count as placed once")
	}
}

func TestLauncherMetricsSwitch(t *testing.T) {
	for _, tc := range []struct {
		value, address string
		on             bool
		wantErr        []string
	}{
		{value: ""},
		{value: "false"},
		{value: "true", on: true},
		{value: "true", address: "off", wantErr: []string{EnvMetricsEnabled, EnvHealthAddr}},
		{value: "yes", wantErr: []string{EnvMetricsEnabled}},
	} {
		env := map[string]string{
			EnvServer: "http://control.example.test", EnvDriver: "container", EnvToken: "token",
			EnvMetricsEnabled: tc.value, EnvHealthAddr: tc.address,
		}
		cfg, err := ConfigFromEnv(Binary{}, func(key string) string { return env[key] })
		if len(tc.wantErr) > 0 {
			for _, name := range tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), name) {
					t.Errorf("%q with address %q: error %v does not name %s", tc.value, tc.address, err, name)
				}
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tc.value, err)
			continue
		}
		l := New(cfg, newFakeDriver("container"))
		served := httptest.NewRecorder()
		l.HealthHandler().ServeHTTP(served, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody))
		if got := served.Code == http.StatusOK; got != tc.on || (l.metrics != nil) != tc.on {
			t.Errorf("%q: /metrics answered %d, want metrics %t", tc.value, served.Code, tc.on)
		}
	}
}

func TestLauncherMetricsSortHeartbeatFailures(t *testing.T) {
	l := New(Config{ServerURL: "http://control.example.test", MetricsEnabled: true}, newFakeDriver("container"))
	beats := func() map[string]float64 {
		got := map[string]float64{}
		for _, result := range []string{"answered", "http_error", "timeout", "other_error"} {
			got[result], _ = metricstest.Scrape(t, l.metrics.handler).Value("stackweaver_launcher_heartbeats_total", "result", result)
		}
		return got
	}
	l.metrics.heartbeat(0, context.Canceled)
	l.metrics.heartbeat(0, fmt.Errorf("polling: %w", context.DeadlineExceeded))
	l.metrics.heartbeat(http.StatusBadGateway, &StatusError{})
	l.metrics.heartbeat(0, errors.New("connection refused"))
	if at, _ := metricstest.Scrape(t, l.metrics.handler).Value("stackweaver_launcher_last_heartbeat_timestamp_seconds"); at != 0 {
		t.Errorf("failed heartbeats set the time of the last answer to %v", at)
	}
	l.metrics.heartbeat(http.StatusOK, nil)
	if want := (map[string]float64{"answered": 1, "http_error": 1, "timeout": 1, "other_error": 1}); !maps.Equal(beats(), want) {
		t.Errorf("heartbeats are %v, want %v: a shutdown counts nothing", beats(), want)
	}
	if at, _ := metricstest.Scrape(t, l.metrics.handler).Value("stackweaver_launcher_last_heartbeat_timestamp_seconds"); at == 0 {
		t.Error("an answer does not set the time of the last answer")
	}
}

// An answer that breaks off after its headers still says what the API refused with.
func TestLauncherMetricsCountAnAnswerThatBreaksOff(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("partial"))
	}))
	t.Cleanup(server.Close)
	l := New(Config{ServerURL: server.URL, MetricsEnabled: true}, newFakeDriver("container"))
	if _, err := l.client.Heartbeat(t.Context(), runnercontract.HeartbeatRequest{}, 0, nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("error = %v, want an answer that breaks off", err)
	}
	served := metricstest.Scrape(t, l.metrics.handler)
	for result, want := range map[string]float64{"answered": 0, "http_error": 1, "timeout": 0, "other_error": 0} {
		if got, _ := served.Value("stackweaver_launcher_heartbeats_total", "result", result); got != want {
			t.Errorf("%s = %v, want %v", result, got, want)
		}
	}
}
