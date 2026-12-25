// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

var defaultResources = driver.Resources{
	CPURequest: "250m", CPULimit: "2", MemoryRequest: "512Mi", MemoryLimit: "2Gi",
	EphemeralStorageRequest: "1Gi", EphemeralStorageLimit: "8Gi",
}

// A Kubernetes claim starts from the launcher's defaults; a pool limit replaces the default limit,
// and a request above its effective limit takes that limit's string (hosted job pod resources,
// AC-04, AC-05).
func TestPlacementResourcesMerge(t *testing.T) {
	with := func(r driver.Resources, f func(*driver.Resources)) driver.Resources { f(&r); return r }
	cases := []struct {
		name     string
		driver   string
		defaults driver.Resources
		pool     *runnercontract.PoolSettings
		want     driver.Resources
	}{
		{
			name: "pool limits below the requests", driver: driver.NameKubernetes, defaults: defaultResources,
			pool: &runnercontract.PoolSettings{CPULimit: "100m", MemoryLimit: "256Mi"},
			want: with(defaultResources, func(r *driver.Resources) {
				r.CPURequest, r.CPULimit, r.MemoryRequest, r.MemoryLimit = "100m", "100m", "256Mi", "256Mi"
			}),
		},
		{
			name: "sub-millicore pool CPU", driver: driver.NameKubernetes, defaults: defaultResources,
			pool: &runnercontract.PoolSettings{CPULimit: "0.0105"},
			want: with(defaultResources, func(r *driver.Resources) { r.CPURequest, r.CPULimit = "0.0105", "0.0105" }),
		},
		{
			name: "32-byte pool CPU", driver: driver.NameKubernetes, defaults: defaultResources,
			pool: &runnercontract.PoolSettings{CPULimit: "0.010512345678901234567890123456"},
			want: with(defaultResources, func(r *driver.Resources) {
				r.CPURequest, r.CPULimit = "0.010512345678901234567890123456", "0.010512345678901234567890123456"
			}),
		},
		{
			name: "uppercase K pool memory", driver: driver.NameKubernetes, defaults: defaultResources,
			pool: &runnercontract.PoolSettings{MemoryLimit: "7000K"},
			want: with(defaultResources, func(r *driver.Resources) { r.MemoryRequest, r.MemoryLimit = "7000k", "7000k" }),
		},
		{
			name: "pool CPU outside the API's CPU grammar", driver: driver.NameKubernetes, defaults: defaultResources,
			pool: &runnercontract.PoolSettings{CPULimit: "1Gi"},
			want: with(defaultResources, func(r *driver.Resources) { r.CPURequest, r.CPULimit = "", "1Gi" }),
		},
		{
			name: "pool memory outside the API's memory grammar", driver: driver.NameKubernetes, defaults: defaultResources,
			pool: &runnercontract.PoolSettings{MemoryLimit: ".5K"},
			want: with(defaultResources, func(r *driver.Resources) { r.MemoryRequest, r.MemoryLimit = "", ".5K" }),
		},
		{
			name: "unreadable pool memory", driver: driver.NameKubernetes, defaults: defaultResources,
			pool: &runnercontract.PoolSettings{MemoryLimit: "badK"},
			want: with(defaultResources, func(r *driver.Resources) { r.MemoryRequest, r.MemoryLimit = "", "badK" }),
		},
		{
			name: "pool limits equal to and above the requests", driver: driver.NameKubernetes, defaults: defaultResources,
			pool: &runnercontract.PoolSettings{CPULimit: "250m", MemoryLimit: "4Gi"},
			want: with(defaultResources, func(r *driver.Resources) { r.CPULimit, r.MemoryLimit = "250m", "4Gi" }),
		},
		{
			name: "required carried", driver: driver.NameKubernetes, defaults: defaultResources,
			pool: &runnercontract.PoolSettings{LimitsRequired: true},
			want: with(defaultResources, func(r *driver.Resources) { r.Required = true }),
		},
		{name: "empty pool keeps the defaults", driver: driver.NameKubernetes, defaults: defaultResources, pool: &runnercontract.PoolSettings{}, want: defaultResources},
		{name: "no pool settings keep the defaults", driver: driver.NameKubernetes, defaults: defaultResources, want: defaultResources},
		{
			name: "no defaults keep the pool's limits alone", driver: driver.NameKubernetes,
			pool: &runnercontract.PoolSettings{CPULimit: "1", MemoryLimit: "1Gi"},
			want: driver.Resources{CPULimit: "1", MemoryLimit: "1Gi"},
		},
		{name: "no defaults and no pool", driver: driver.NameKubernetes, pool: &runnercontract.PoolSettings{}, want: driver.Resources{}},
		{
			name: "a pool's limit replaces the container driver's default", driver: driver.NameContainer, defaults: containerDefaults,
			pool: &runnercontract.PoolSettings{MemoryLimit: "7000K", LimitsRequired: true},
			want: with(containerDefaults, func(r *driver.Resources) { r.MemoryLimit, r.Required = "7000K", true }),
		},
		{
			name: "in-process driver gets the pool alone", driver: driver.NameInProcess, defaults: defaultResources,
			pool: &runnercontract.PoolSettings{MemoryLimit: "512Mi"},
			want: driver.Resources{MemoryLimit: "512Mi"},
		},
		{name: "container driver without a pool", driver: driver.NameContainer, defaults: containerDefaults, want: containerDefaults},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := placementResources(tc.driver, tc.defaults, tc.pool); got != tc.want {
				t.Errorf("resources = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// fakeKubeAPI answers every server-side apply with the object it was sent, as the API server
// returns the applied object, and keeps the last pod applied.
type fakeKubeAPI struct {
	mu  sync.Mutex
	pod k8s.Pod
}

func (f *fakeKubeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/pods/") {
		var p k8s.Pod
		if err := json.Unmarshal(body, &p); err == nil {
			f.mu.Lock()
			f.pod = p
			f.mu.Unlock()
		}
	}
	if r.Method == http.MethodPatch {
		_, _ = w.Write(body)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
}

// errCaptured ends a claim once its pod has been applied, so the claim reports a failed placement
// instead of supervising a pod no cluster runs.
var errCaptured = errors.New("the applied pod was captured")

// capturingDriver places with the real Kubernetes driver and then ends the claim.
type capturingDriver struct {
	*driver.Kubernetes
	placeErr error
}

func (d *capturingDriver) Place(ctx context.Context, req driver.Request) (driver.Placement, error) {
	if _, d.placeErr = d.Kubernetes.Place(ctx, req); d.placeErr != nil {
		return driver.Placement{}, d.placeErr
	}
	return driver.Placement{}, errCaptured
}

// chainPod runs the production path from configuration to the applied pod: ConfigFromEnv, then the
// launcher's claim of an offer, whose job token carries pool, then the Kubernetes driver's Place.
// The pod is the one applied, before any admission, for a custom run image so it also has its init
// container.
func chainPod(t *testing.T, env map[string]string, pool *runnercontract.PoolSettings) k8s.Pod {
	t.Helper()
	cfg, err := kubeConfigFrom(t, env)
	if err != nil {
		t.Fatal(err)
	}
	const job = "job-chain"
	control := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	control.pools = map[string]*runnercontract.PoolSettings{job: pool}
	control.images = map[string]*runnercontract.JobImage{job: {ID: "img-1", Ref: "registry.example.com/team/ansible:1", Level: "organization", Kind: "ansible"}}
	cfg.ServerURL = control.srv.URL

	cluster := &fakeKubeAPI{}
	srv := httptest.NewServer(cluster)
	t.Cleanup(srv.Close)
	d := &capturingDriver{Kubernetes: &driver.Kubernetes{
		Client:    &k8s.Client{Server: srv.URL, HTTP: srv.Client(), Token: func() (string, error) { return "t", nil }},
		Namespace: "jobs", JobImages: map[string]string{EngineTofu: "runner:1", EngineAnsible: "runner:1"},
		ExecutorPath: ExecutorPath,
	}}
	l := New(cfg, d)
	offer := runnercontract.PendingJob{JobID: job, JobType: "ansible_job", Attempt: 1}
	control.offer(offer)
	if !l.claim(t.Context(), offer) {
		t.Fatal("the launcher refused the offer")
	}
	l.wg.Wait()
	_, _, failed, _ := control.snapshot()
	if d.placeErr != nil || !strings.Contains(failed[job], errCaptured.Error()) {
		t.Fatalf("the claim ended with place error %v and report %q, want the captured pod", d.placeErr, failed[job])
	}
	cluster.mu.Lock()
	defer cluster.mu.Unlock()
	if len(cluster.pod.Spec.Containers) == 0 || len(cluster.pod.Spec.InitContainers) != 2 {
		t.Fatalf("applied pod = %+v, want a job container and both init containers", cluster.pod.Spec)
	}
	return cluster.pod
}

func sizeLimits(p k8s.Pod) map[string]string {
	out := map[string]string{}
	for _, v := range p.Spec.Volumes {
		if v.EmptyDir != nil {
			out[v.Name] = v.EmptyDir.SizeLimit
		}
	}
	return out
}

// Without resource variables and pool limits a placed pod has no requests, limits or size limits;
// with a pool limit alone, both containers carry exactly that limit and no request (AC-05).
func TestChainWithoutDefaults(t *testing.T) {
	for _, tc := range []struct {
		name string
		pool *runnercontract.PoolSettings
		lim  map[string]string
	}{
		{name: "no pool limits"},
		{name: "a CPU-only pool limit", pool: &runnercontract.PoolSettings{CPULimit: "1"}, lim: map[string]string{"cpu": "1"}},
		{name: "a memory-only uppercase K pool limit", pool: &runnercontract.PoolSettings{MemoryLimit: "7000K"}, lim: map[string]string{"memory": "7000k"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := chainPod(t, nil, tc.pool)
			for _, c := range append([]k8s.Container{pod.Spec.Containers[0]}, pod.Spec.InitContainers...) {
				if c.Resources.Requests != nil || !maps.Equal(c.Resources.Limits, tc.lim) {
					t.Errorf("container %s resources = %+v, want limits %v and no requests", c.Name, c.Resources, tc.lim)
				}
			}
			for name, sl := range sizeLimits(pod) {
				if sl != "" {
					t.Errorf("emptyDir %s sizeLimit = %q, want none", name, sl)
				}
			}
		})
	}
}

// Six resource values that differ from the harness values reach the placed pod exactly as written,
// and the harness values reach it as theirs, so a launcher that validated the values and then used
// built-in defaults fails this test (AC-17).
func TestChainCarriesTheConfiguredValues(t *testing.T) {
	custom := map[string]string{
		EnvJobCPURequest: "300000u", EnvJobCPULimit: "1500m",
		EnvJobMemoryRequest: "640Mi", EnvJobMemoryLimit: "1536Mi",
		EnvJobEphemeralStorageRequest: "2Gi", EnvJobEphemeralStorageLimit: "6Gi",
	}
	for _, tc := range []struct {
		name     string
		env      map[string]string
		req, lim map[string]string
		size     string
	}{
		{
			name: "non-default values", env: custom,
			req:  map[string]string{"cpu": "300000u", "memory": "640Mi", "ephemeral-storage": "2Gi"},
			lim:  map[string]string{"cpu": "1500m", "memory": "1536Mi", "ephemeral-storage": "6Gi"},
			size: "6Gi",
		},
		{
			name: "harness values", env: harnessValues,
			req:  map[string]string{"cpu": "250m", "memory": "512Mi", "ephemeral-storage": "1Gi"},
			lim:  map[string]string{"cpu": "2", "memory": "2Gi", "ephemeral-storage": "8Gi"},
			size: "8Gi",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := chainPod(t, tc.env, nil)
			for _, c := range append([]k8s.Container{pod.Spec.Containers[0]}, pod.Spec.InitContainers...) {
				if !maps.Equal(c.Resources.Requests, tc.req) || !maps.Equal(c.Resources.Limits, tc.lim) {
					t.Errorf("container %s resources = %+v, want requests %v and limits %v", c.Name, c.Resources, tc.req, tc.lim)
				}
			}
			got := sizeLimits(pod)
			for _, name := range []string{"tmp", "work", "executor"} {
				if got[name] != tc.size {
					t.Errorf("emptyDir %s sizeLimit = %q, want %q", name, got[name], tc.size)
				}
			}
		})
	}
}

var containerDefaults = driver.Resources{CPULimit: "2", MemoryLimit: "2Gi", EphemeralStorageLimit: "8Gi"}

// Strict hosted isolation needs limits that hold, so the container driver refuses a placement whose
// limits its engine cannot enforce, whatever the pool says.
func TestStrictRequiresEnforcedLimits(t *testing.T) {
	for _, strict := range []bool{true, false} {
		l := New(Config{Strict: strict, JobResources: containerDefaults}, newFakeDriver(driver.NameContainer))
		if got := l.placementResources(&runnercontract.PoolSettings{}).Required; got != strict {
			t.Errorf("strict %t: required = %t", strict, got)
		}
	}
}
