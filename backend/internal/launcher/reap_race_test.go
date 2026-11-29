// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

// A job pod that ended without its executor reporting fails its job exactly once, whichever of the
// watch and the kept-placement sweep sees the pod first.
func TestSweepNeverDropsAnUnreportedFailure(t *testing.T) {
	const podPath = "/api/v1/namespaces/jobs/pods/sw-job-run-race-1"
	waiting := func(reason string) map[string]any {
		return map[string]any{"phase": "Pending", "containerStatuses": []any{map[string]any{
			"name": "executor", "state": map[string]any{"waiting": map[string]any{"reason": reason, "message": "boom"}},
		}}}
	}
	ended := map[string]any{"phase": "Failed", "containerStatuses": []any{map[string]any{
		"name": "executor", "state": map[string]any{"terminated": map[string]any{
			"exitCode": 137, "reason": "OOMKilled", "finishedAt": time.Now().Add(-time.Second).UTC().Format(time.RFC3339),
		}},
	}}}
	cases := []struct {
		name   string
		status map[string]any
	}{
		{"pull past the placement timeout", waiting("ImagePullBackOff")},
		{"container config error", waiting("CreateContainerConfigError")},
		{"killed executor", ended},
	}
	for _, c := range cases {
		for _, order := range []string{"watch first", "sweep first"} {
			t.Run(c.name+"/"+order, func(t *testing.T) {
				var mu sync.Mutex
				pod := map[string]any{"metadata": map[string]any{
					"name": "sw-job-run-race-1", "namespace": "jobs",
					"creationTimestamp": time.Now().Add(-2 * time.Minute).UTC().Format(time.RFC3339),
					"labels":            map[string]any{k8s.LabelManagedBy: k8s.ManagedByLauncher, k8s.LabelRole: k8s.RoleJob},
					"annotations":       map[string]any{k8s.AnnotationJobID: "run-race"},
				}, "status": c.status}
				kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					switch {
					case r.Method == http.MethodGet && r.URL.Path == podPath && pod != nil:
						_ = json.NewEncoder(w).Encode(pod)
					case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/jobs/pods":
						items := []any{}
						if pod != nil {
							items = append(items, pod)
						}
						_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
					case r.Method == http.MethodGet && (r.URL.Path == "/api/v1/namespaces/jobs/secrets" || r.URL.Path == "/api/v1/namespaces/jobs/serviceaccounts"):
						_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
					case r.Method == http.MethodDelete && r.URL.Path == podPath && pod != nil:
						pod = nil
						_, _ = w.Write([]byte("{}"))
					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(kube.Close)
				var reports []runnercontract.JobCompleteRequest
				api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/api/v2/runner/jobs/run-race/complete" {
						var req runnercontract.JobCompleteRequest
						_ = json.NewDecoder(r.Body).Decode(&req)
						mu.Lock()
						reports = append(reports, req)
						mu.Unlock()
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"status": "running"})
				}))
				t.Cleanup(api.Close)

				d := &driver.Kubernetes{
					Client:    &k8s.Client{Server: kube.URL, HTTP: kube.Client(), Token: func() (string, error) { return "t", nil }},
					Namespace: "jobs", PollInterval: 10 * time.Millisecond, PlacementTimeout: time.Minute,
				}
				l := New(Config{ServerURL: api.URL, RegistrationToken: "launcher-token", StatusInterval: time.Hour}, d)
				placement := driver.Placement{ID: "sw-job-run-race-1", Labels: map[string]string{driver.LabelJob: "run-race"}}
				s := &supervised{jobID: "run-race", placement: placement, token: "job-token"}
				l.inflight["run-race"] = s
				l.startupReady.Store(true)
				if order == "sweep first" {
					l.reapOwn(t.Context(), d)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				l.watch(ctx, s, 0)
				if ctx.Err() != nil {
					t.Fatal("the watch did not end on its own")
				}
				mu.Lock()
				defer mu.Unlock()
				if len(reports) != 1 {
					t.Fatalf("%d completion reports, want 1: the run would stay unfinished", len(reports))
				}
				t.Logf("reported %s: %s", reports[0].Status, reports[0].ErrorMessage)
			})
		}
	}
}

// A restarted launcher sweeps none of its own placements until reconcile has reserved what it found.
func TestNoOwnSweepBeforeStartupRecovery(t *testing.T) {
	d := newFakeDriver("kubernetes")
	l := New(Config{ServerURL: "http://api.invalid", RegistrationToken: "launcher-token"}, d)
	l.reapOwn(t.Context(), d)
	if len(d.reaped) != 0 {
		t.Fatalf("swept %v before startup recovery", d.reaped)
	}
	l.startupReady.Store(true)
	l.reapOwn(t.Context(), d)
	if len(d.reaped) != 1 {
		t.Fatalf("%d sweeps after startup recovery, want 1", len(d.reaped))
	}
}

// A recovered placement whose identity recovery cannot establish is never reported, so it stays
// sweepable and cannot outlive its keep window; one it can report is left to its watch.
func TestSweepStillRemovesAnUnreportableRecoveredPlacement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	t.Cleanup(srv.Close)
	l := New(Config{ServerURL: srv.URL, RegistrationToken: "launcher-token", IdleBeat: 10 * time.Millisecond}, newFakeDriver("kubernetes"))
	ctx, cancel := context.WithCancel(t.Context())
	known := restartedDestroyPlacement()
	unknown := driver.Placement{ID: "pod-unknown", Labels: map[string]string{driver.LabelJob: "run-unknown"}, Ended: true}
	l.startRecovered(ctx, "placement:known", known.Labels[driver.LabelJob], known, nil)
	l.startRecovered(ctx, "placement:unknown", "run-unknown", unknown, nil)
	if !l.supervises(known.Labels[driver.LabelJob]) {
		t.Error("the sweep may take a recovered placement before its end is reported")
	}
	if l.supervises("run-unknown") {
		t.Error("an unreportable placement is never swept")
	}
	cancel()
	l.wg.Wait()
}
