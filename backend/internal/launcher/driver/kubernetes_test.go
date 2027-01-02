// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

// fakeKube stores what the driver applies, serves it back, lists by label and deletes, and lets a
// test finish a pod.
type fakeKube struct {
	mu      sync.Mutex
	objects map[string]map[string]any
	order   []string
	// beforePatch and beforePost run before a PATCH or a POST is applied, under the lock, as
	// another writer would act between a read and the launcher's write.
	beforePatch func(path string)
	beforePost  func(path string)
	// beforeDelete runs before a DELETE is applied, under the lock.
	beforeDelete func(path string)
	// failPatch answers a PATCH with a server error when it returns true.
	failPatch func(path string) bool
	// denyDelete answers a DELETE with a permission error when it returns true.
	denyDelete func(path string) bool
}

func writeJSON(w http.ResponseWriter, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil { //nolint:errchkjson // a test fake's answer
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (f *fakeKube) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.Path
	switch r.Method {
	case http.MethodPatch:
		var obj map[string]any
		_ = json.NewDecoder(r.Body).Decode(&obj)
		meta := obj["metadata"].(map[string]any)
		if f.failPatch != nil && f.failPatch(p) {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]any{"kind": "Status", "message": "injected failure", "code": http.StatusInternalServerError})
			return
		}
		if f.beforePatch != nil {
			f.beforePatch(p)
		}
		// Server-side apply honours metadata.resourceVersion as a precondition.
		if want, ok := meta["resourceVersion"].(string); ok && want != "" {
			current := ""
			if old, ok := f.objects[p]; ok {
				current, _ = old["metadata"].(map[string]any)["resourceVersion"].(string)
			}
			if current != want {
				w.WriteHeader(http.StatusConflict)
				writeJSON(w, map[string]any{"kind": "Status", "message": "the object has been modified", "code": http.StatusConflict})
				return
			}
		}
		meta["resourceVersion"] = fmt.Sprintf("%d", len(f.order)+1)
		meta["uid"] = "uid-" + meta["name"].(string)
		if old, ok := f.objects[p]; ok {
			if st, ok := old["status"]; ok {
				obj["status"] = st
			}
		}
		f.objects[p] = obj
		f.order = append(f.order, r.Method+" "+p)
		writeJSON(w, obj)
	case http.MethodPost:
		var obj map[string]any
		_ = json.NewDecoder(r.Body).Decode(&obj)
		meta := obj["metadata"].(map[string]any)
		path := p + "/" + meta["name"].(string)
		if f.beforePost != nil {
			f.beforePost(path)
		}
		if _, ok := f.objects[path]; ok {
			w.WriteHeader(http.StatusConflict)
			writeJSON(w, map[string]any{"kind": "Status", "reason": "AlreadyExists", "message": "already exists", "code": http.StatusConflict})
			return
		}
		meta["uid"] = "uid-" + meta["name"].(string)
		meta["resourceVersion"] = fmt.Sprintf("%d", len(f.order)+1)
		f.objects[path] = obj
		f.order = append(f.order, r.Method+" "+path)
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, obj)
	case http.MethodGet:
		if strings.HasSuffix(p, "/log") {
			_, _ = io.WriteString(w, "log\n")
			return
		}
		if obj, ok := f.objects[p]; ok {
			writeJSON(w, obj)
			return
		}
		if !strings.HasSuffix(p, "/pods") && !strings.HasSuffix(p, "/serviceaccounts") && !strings.HasSuffix(p, "/secrets") {
			http.NotFound(w, r)
			return
		}
		items := []any{}
		for path, obj := range f.objects {
			if !strings.HasPrefix(path, p+"/") {
				continue
			}
			labels, _ := obj["metadata"].(map[string]any)["labels"].(map[string]any)
			ok := true
			for _, kv := range strings.Split(r.URL.Query().Get("labelSelector"), ",") {
				k, v, _ := strings.Cut(kv, "=")
				if kv != "" && labels[k] != v {
					ok = false
				}
			}
			if ok {
				items = append(items, obj)
			}
		}
		writeJSON(w, map[string]any{"items": items})
	case http.MethodDelete:
		if _, ok := f.objects[p]; !ok {
			http.NotFound(w, r)
			return
		}
		if f.denyDelete != nil && f.denyDelete(p) {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, map[string]any{"kind": "Status", "reason": "Forbidden", "code": http.StatusForbidden})
			return
		}
		if f.beforeDelete != nil {
			f.beforeDelete(p)
		}
		var opts struct {
			Preconditions map[string]string `json:"preconditions"`
		}
		_ = json.NewDecoder(r.Body).Decode(&opts)
		for k, want := range opts.Preconditions {
			if got, _ := f.objects[p]["metadata"].(map[string]any)[k].(string); got != want {
				w.WriteHeader(http.StatusConflict)
				writeJSON(w, map[string]any{"kind": "Status", "message": "the object has been modified", "code": http.StatusConflict})
				return
			}
		}
		delete(f.objects, p)
		f.order = append(f.order, r.Method+" "+p)
		_, _ = io.WriteString(w, "{}")
	}
}

func (f *fakeKube) finish(pod string, code int, finishedAgo time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	obj := f.objects["/api/v1/namespaces/jobs/pods/"+pod]
	obj["status"] = map[string]any{"phase": "Failed", "containerStatuses": []any{map[string]any{
		"name": "executor", "state": map[string]any{"terminated": map[string]any{"exitCode": code, "finishedAt": time.Now().Add(-finishedAgo).UTC().Format(time.RFC3339)}},
	}}}
}

func (f *fakeKube) put(path string, obj map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[path] = obj
}

func (f *fakeKube) get(path string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objects[path]
}

func newKubeDriver(t *testing.T) (*fakeKube, *Kubernetes) {
	t.Helper()
	f := &fakeKube{objects: map[string]map[string]any{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, &Kubernetes{
		Client:    &k8s.Client{Server: srv.URL, HTTP: srv.Client(), Token: func() (string, error) { return "t", nil }},
		Namespace: "jobs", JobImages: sameJobImage("runner:1"), ExecutorPath: "/usr/local/bin/runner", PollInterval: 10 * time.Millisecond,
	}
}

func kubeRequest() Request {
	return Request{
		JobID: "run-Abc", Attempt: 1, Kind: "tofu", RunType: "plan",
		Env:    []string{"STACKWEAVER_SERVER=http://api", "STACKWEAVER_JOB_TOKEN=swj-secret"},
		Token:  "swj-secret",
		Labels: map[string]string{LabelManaged: "true", LabelRunner: "runner-1", LabelPool: "hosted-default", LabelJob: "run-Abc", LabelAttempt: "1"},
	}
}

// A job pod is placed with its token in a Secret the pod owns, never in the pod spec, and the
// placement reads back with the job id unchanged (#933, D4, D8, AC46).
func TestKubernetesPlaceKeepsTheTokenInTheJobSecret(t *testing.T) {
	f, d := newKubeDriver(t)
	p, err := d.Place(t.Context(), kubeRequest())
	if err != nil {
		t.Fatal(err)
	}
	pod := f.get("/api/v1/namespaces/jobs/pods/" + p.ID)
	if pod == nil {
		t.Fatalf("no pod %s; applied %v", p.ID, f.order)
	}
	raw, err := json.Marshal(pod) //nolint:errchkjson // the fake's own decoded document
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "swj-secret") {
		t.Error("the job token is in the pod spec")
	}
	secret := f.get("/api/v1/namespaces/jobs/secrets/" + p.ID)
	owners, _ := secret["metadata"].(map[string]any)["ownerReferences"].([]any)
	if secret["stringData"].(map[string]any)["token"] != "swj-secret" || len(owners) != 1 || owners[0].(map[string]any)["uid"] != "uid-"+p.ID {
		t.Errorf("job secret = %v", secret)
	}
	// The pod comes first, held by a scheduling gate, so the Secret is written once with its owner
	// and never exists unowned (an orphan to Argo CD, a leak if the launcher dies between two
	// writes); the gate is lifted last. This replaced the secret-before-pod order (AC46).
	if len(f.order) != 3 || !strings.HasPrefix(f.order[0], "PATCH /api/v1/namespaces/jobs/pods/") ||
		!strings.HasPrefix(f.order[1], "PATCH /api/v1/namespaces/jobs/secrets/") || !strings.HasPrefix(f.order[2], "PATCH /api/v1/namespaces/jobs/pods/") {
		t.Errorf("objects applied in order %v, want the gated pod, the owned secret, then the pod released", f.order)
	}
	list, err := d.List(t.Context(), map[string]string{LabelManaged: "true", LabelRunner: "runner-1"})
	if err != nil || len(list) != 1 || list[0].Labels[LabelJob] != "run-Abc" || list[0].Labels[LabelAttempt] != "1" {
		t.Errorf("list = %+v, %v", list, err)
	}
}

// Wait reads the executor's exit; a pod the driver killed and that is gone reads as stopped, not
// lost (#933, D3).
func TestKubernetesWaitAndKill(t *testing.T) {
	f, d := newKubeDriver(t)
	p, err := d.Place(t.Context(), kubeRequest())
	if err != nil {
		t.Fatal(err)
	}
	f.finish(p.ID, 1, 0)
	exit, err := d.Wait(t.Context(), p)
	if err != nil || exit.Code != 1 || !exit.Confirmed {
		t.Errorf("wait = %+v, %v", exit, err)
	}
	q, _ := d.Place(t.Context(), func() Request { r := kubeRequest(); r.JobID = "run-Def"; return r }())
	if err := d.Kill(t.Context(), q, time.Second); err != nil {
		t.Fatal(err)
	}
	if exit, err := d.Wait(t.Context(), q); err != nil || exit.Code != exitCodeStopped || !exit.Confirmed {
		t.Errorf("wait after kill = %+v, %v", exit, err)
	}
}

func TestKubernetesApplyDisappearanceDoesNotProveStop(t *testing.T) {
	for _, missing := range []bool{true, false} {
		name := "delete accepted"
		if missing {
			name = "delete returns not found"
		}
		t.Run(name, func(t *testing.T) {
			_, d := newKubeDriver(t)
			req := kubeRequest()
			req.RunType = "apply-destroy"
			p, err := d.Place(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			if missing {
				if err := d.Client.Delete(t.Context(), k8s.Pods, d.Namespace, p.ID, 0); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.Kill(t.Context(), p, time.Second); err != nil {
				t.Fatal(err)
			}
			exit, err := d.Wait(t.Context(), p)
			if exit.Confirmed || missing && !errors.Is(err, ErrNotFound) {
				t.Errorf("waiting for missing apply pod = %+v, %v, want an unproven stop", exit, err)
			}
		})
	}
}

func TestKubernetesRecoveredApplyRequiresOriginalPodExit(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		name := "original pod terminated"
		if replaced {
			name = "same name with a different UID"
		}
		t.Run(name, func(t *testing.T) {
			f, d := newKubeDriver(t)
			req := kubeRequest()
			req.RunType = "apply"
			p, err := d.Place(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			f.finish(p.ID, exitCodeStopped, 0)
			inventory, err := d.List(t.Context(), map[string]string{LabelJob: req.JobID})
			if err != nil || len(inventory) != 1 || !inventory[0].Ended {
				t.Fatalf("inventory = %+v, %v, want the ended apply", inventory, err)
			}
			p = inventory[0]
			if replaced {
				f.mu.Lock()
				f.objects["/api/v1/namespaces/jobs/pods/"+p.ID]["metadata"].(map[string]any)["uid"] = "replacement"
				f.mu.Unlock()
			}
			if err := d.Kill(t.Context(), p, time.Second); err != nil {
				t.Fatal(err)
			}
			exit, err := d.Wait(t.Context(), p)
			if replaced {
				if exit.Confirmed || !errors.Is(err, ErrNotFound) {
					t.Errorf("waiting for original pod = %+v, %v, want an unproven stop", exit, err)
				}
			} else if err != nil || exit.Code != exitCodeStopped || !exit.Confirmed {
				t.Errorf("waiting for terminated pod = %+v, %v, want its confirmed exit", exit, err)
			}
		})
	}
}

// A failed pod on a pool that keeps failures stays until its window has passed and the launcher
// sweeps it (#933, D4, AC25).
func TestKubernetesKeepsAFailedPodThenReapsIt(t *testing.T) {
	f, d := newKubeDriver(t)
	req := kubeRequest()
	req.KeepFailedFor = time.Hour
	p, err := d.Place(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	f.finish(p.ID, 1, time.Minute)
	if err := d.Remove(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if f.get("/api/v1/namespaces/jobs/pods/"+p.ID) == nil {
		t.Fatal("the failed pod was removed inside its keep window")
	}
	_ = d.Reap(t.Context(), map[string]string{LabelRunner: "runner-1"}, nil)
	if f.get("/api/v1/namespaces/jobs/pods/"+p.ID) == nil {
		t.Fatal("reaped inside its keep window")
	}
	f.finish(p.ID, 1, 2*time.Hour)
	_ = d.Reap(t.Context(), map[string]string{LabelRunner: "runner-1"}, nil)
	if f.get("/api/v1/namespaces/jobs/pods/"+p.ID) != nil {
		t.Error("the kept pod outlived its window")
	}
}

func TestKubernetesKeepsAPodWhoseInitContainerFailed(t *testing.T) {
	f, d := newKubeDriver(t)
	req := kubeRequest()
	req.Image = "registry.example/tofu:1"
	req.PullAuth = &RegistryAuth{Registry: "registry.example", Username: "robot", Password: "test-password"}
	req.KeepFailedFor = time.Hour
	p, err := d.Place(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/namespaces/jobs/pods/" + p.ID
	finishInit := func(age time.Duration) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.objects[path]["status"] = map[string]any{
			"phase": "Failed",
			"initContainerStatuses": []any{map[string]any{
				"name": "inject-executor",
				"state": map[string]any{"terminated": map[string]any{
					"exitCode": 1, "finishedAt": time.Now().Add(-age).UTC().Format(time.RFC3339),
				}},
			}},
		}
	}
	finishInit(time.Minute)
	secrets := []string{"/api/v1/namespaces/jobs/secrets/" + p.ID, "/api/v1/namespaces/jobs/secrets/" + p.ID + "-pull"}
	for _, secret := range secrets {
		if f.get(secret) == nil {
			t.Fatalf("placement did not create %s", secret)
		}
	}
	selector := map[string]string{LabelRunner: "runner-1"}
	if err := d.Reap(t.Context(), selector, nil); err != nil {
		t.Fatal(err)
	}
	if f.get(path) == nil {
		t.Fatal("reaped a pod inside the keep window after its init container failed")
	}
	for _, secret := range secrets {
		if f.get(secret) != nil {
			t.Errorf("the sweep left %s on a retained failed pod", secret)
		}
	}
	finishInit(2 * time.Hour)
	if err := d.Reap(t.Context(), selector, nil); err != nil {
		t.Fatal(err)
	}
	if f.get(path) != nil {
		t.Error("the failed pod outlived its keep window")
	}
}

// The sweep reads the job Secrets once, however many failed pods it keeps.
func TestKubernetesReapListsSecretsOnceForRetainedPods(t *testing.T) {
	f, d := newKubeDriver(t)
	req := kubeRequest()
	req.KeepFailedFor = time.Hour
	var secrets []string
	for _, job := range []string{"run-one", "run-two", "run-three"} {
		req.JobID = job
		p, err := d.Place(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		f.finish(p.ID, 1, time.Minute)
		secrets = append(secrets, "/api/v1/namespaces/jobs/secrets/"+p.ID)
	}
	var lists atomic.Int32
	base := d.Client.HTTP.Transport
	d.Client.HTTP.Transport = kubeRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/secrets") {
			lists.Add(1)
		}
		return base.RoundTrip(r)
	})
	if err := d.Reap(t.Context(), map[string]string{LabelRunner: "runner-1"}, nil); err != nil {
		t.Fatal(err)
	}
	if n := lists.Load(); n != 1 {
		t.Errorf("the sweep listed the Secrets %d times, want once", n)
	}
	for _, secret := range secrets {
		if f.get(secret) != nil {
			t.Errorf("the sweep left %s on a retained failed pod", secret)
		}
	}
}

func TestKubernetesReapsTimedOutImagePullAfterSuccessfulInit(t *testing.T) {
	f, d := newKubeDriver(t)
	d.PlacementTimeout = time.Minute
	req := kubeRequest()
	req.Image = "registry.example/tofu:1"
	req.KeepFailedFor = time.Hour
	p, err := d.Place(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/namespaces/jobs/pods/" + p.ID
	f.mu.Lock()
	f.objects[path]["spec"].(map[string]any)["nodeName"] = "node-1"
	f.objects[path]["status"] = map[string]any{
		"phase": "Pending",
		"conditions": []k8s.PodCondition{
			{Type: "PodScheduled", Status: "True", LastTransitionTime: time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339)},
			{Type: "Initialized", Status: "True"},
		},
		"initContainerStatuses": []k8s.ContainerStatus{{
			Name: "inject-executor",
			State: k8s.ContainerState{Terminated: &k8s.TerminatedState{
				ExitCode: 0, FinishedAt: time.Now().Add(-5 * time.Minute).UTC().Format(time.RFC3339),
			}},
		}},
		"containerStatuses": []k8s.ContainerStatus{{
			Name: "executor", State: k8s.ContainerState{Waiting: &k8s.WaitingContainer{Reason: "ImagePullBackOff"}},
		}},
	}
	f.mu.Unlock()
	selector := map[string]string{LabelRunner: "runner-1"}
	listed, err := d.List(t.Context(), selector)
	if err != nil || len(listed) != 1 || listed[0].ID != p.ID || !listed[0].Ended {
		t.Fatalf("List = %+v, %v, want the timed-out placement marked ended", listed, err)
	}
	if err := d.Reap(t.Context(), selector, nil); err != nil {
		t.Fatal(err)
	}
	if f.get(path) != nil {
		t.Error("the sweep kept a pending pod after its executor image pull timed out")
	}
}

func TestKubernetesReapReportsRefusedRemovalsAndContinues(t *testing.T) {
	f, d := newKubeDriver(t)
	req := kubeRequest()
	blocked, err := d.Place(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	req.JobID = "run-removable"
	removable, err := d.Place(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	req.JobID = "run-retained"
	req.KeepFailedFor = time.Hour
	retained, err := d.Place(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	f.finish(blocked.ID, 0, time.Minute)
	f.finish(removable.ID, 0, time.Minute)
	f.finish(retained.ID, 1, time.Minute)
	const namespace = "/api/v1/namespaces/jobs"
	const account = namespace + "/serviceaccounts/abandoned-account"
	retainedSecret := namespace + "/secrets/" + retained.ID
	f.put(account, map[string]any{"metadata": map[string]any{
		"name": "abandoned-account", "creationTimestamp": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		"labels": map[string]any{k8s.LabelManagedBy: k8s.ManagedByLauncher, k8s.LabelRole: k8s.RoleJob, k8s.LabelRunner: "runner-1"},
	}})
	f.mu.Lock()
	f.denyDelete = func(path string) bool {
		return path == namespace+"/pods/"+blocked.ID || path == account || path == retainedSecret
	}
	f.mu.Unlock()
	err = d.Reap(t.Context(), map[string]string{LabelRunner: "runner-1"}, nil)
	if f.get(namespace+"/pods/"+removable.ID) != nil {
		t.Error("the sweep did not remove the other ended pod")
	}
	var refusal *k8s.StatusError
	if !errors.As(err, &refusal) || refusal.Code != http.StatusForbidden ||
		!strings.Contains(err.Error(), blocked.ID) || !strings.Contains(err.Error(), "abandoned-account") ||
		!strings.Contains(err.Error(), "secrets jobs/"+retained.ID) {
		t.Errorf("Reap = %v, want the cluster's refusals naming the pod, service account and retained pod's Secret", err)
	}
}

func TestKubernetesReapContinuesWhenAnObjectListIsRefused(t *testing.T) {
	for blockedResource, availableResources := range map[string][]string{
		"pods":            {"secrets", "serviceaccounts"},
		"secrets":         {"serviceaccounts"},
		"serviceaccounts": {"secrets"},
	} {
		t.Run(blockedResource, func(t *testing.T) {
			f, d := newKubeDriver(t)
			const namespace = "/api/v1/namespaces/jobs/"
			const name = "abandoned-job-object"
			for _, resource := range availableResources {
				f.put(namespace+resource+"/"+name, map[string]any{"metadata": map[string]any{
					"name": name, "creationTimestamp": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
					"labels": map[string]any{k8s.LabelManagedBy: k8s.ManagedByLauncher, k8s.LabelRole: k8s.RoleJob, k8s.LabelRunner: "runner-1"},
				}})
			}
			base := d.Client.HTTP.Transport
			d.Client.HTTP.Transport = kubeRoundTrip(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet && r.URL.Path == namespace+blockedResource {
					return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(
						`{"kind":"Status","reason":"Forbidden","code":403}`))}, nil
				}
				return base.RoundTrip(r)
			})

			err := d.Reap(t.Context(), map[string]string{LabelRunner: "runner-1"}, nil)
			var refusal *k8s.StatusError
			if !errors.As(err, &refusal) || refusal.Code != http.StatusForbidden || !strings.Contains(err.Error(), blockedResource) {
				t.Errorf("Reap = %v, want the refused %s list", err, blockedResource)
			}
			for _, resource := range availableResources {
				if f.get(namespace+resource+"/"+name) != nil {
					t.Errorf("the sweep left an abandoned object in %s after the %s list was refused", resource, blockedResource)
				}
			}
		})
	}
}

// A canceled job is not a failure: its stopped pod is removed at once even on a pool that keeps
// failures, so the cancel removes it within its ten seconds (#933, AC12).
func TestKubernetesRemovesACanceledPodDespiteTheKeepWindow(t *testing.T) {
	f, d := newKubeDriver(t)
	req := kubeRequest()
	req.KeepFailedFor = time.Hour
	p, err := d.Place(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	f.finish(p.ID, exitCodeStopped, 0)
	p.Canceled = true
	if err := d.Remove(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if f.get("/api/v1/namespaces/jobs/pods/"+p.ID) != nil {
		t.Error("the canceled job's pod was kept as a failure")
	}
}

// A per_job_sa binding gets a ServiceAccount of its own, owned by the pod (#933, D8, AC43).
func TestKubernetesPerJobServiceAccount(t *testing.T) {
	f, d := newKubeDriver(t)
	req := kubeRequest()
	req.Identity = &Identity{Mechanism: "aws-irsa", ServiceAccount: "sw-identity-deploy", PerJob: true, Annotations: map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::1:role/deploy"}}
	p, err := d.Place(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	sa := f.get("/api/v1/namespaces/jobs/serviceaccounts/" + p.ID)
	if sa == nil {
		t.Fatal("no per-job service account")
	}
	meta := sa["metadata"].(map[string]any)
	if meta["annotations"].(map[string]any)["eks.amazonaws.com/role-arn"] == nil || len(meta["ownerReferences"].([]any)) != 1 {
		t.Errorf("per-job service account = %v", meta)
	}
	pod := f.get("/api/v1/namespaces/jobs/pods/" + p.ID)
	if pod["spec"].(map[string]any)["serviceAccountName"] != p.ID {
		t.Errorf("the pod runs as %v", pod["spec"].(map[string]any)["serviceAccountName"])
	}
}

// The driver reports the job namespace's long-lived ServiceAccounts and Secrets with who manages
// them, and creates a pool's identity ServiceAccount only while nothing else manages that name
// (#933, D8, AC49a, AC49b).
func TestKubernetesInventoryAndEnsure(t *testing.T) {
	f, d := newKubeDriver(t)
	f.put("/api/v1/namespaces/jobs/serviceaccounts/sw-argo", map[string]any{"metadata": map[string]any{
		"name": "sw-argo", "namespace": "jobs", "annotations": map[string]any{"argocd.argoproj.io/tracking-id": "platform:/ServiceAccount:jobs/sw-argo"},
	}})
	if _, err := d.Place(t.Context(), kubeRequest()); err != nil {
		t.Fatal(err)
	}
	inv, err := d.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(inv) != 1 || inv[0].Name != "sw-argo" || inv[0].ManagedBy != "external" || inv[0].ExternalManager != "Argo CD application platform" {
		t.Errorf("inventory = %+v, want the Argo CD account alone (per-job objects are not reported)", inv)
	}
	err = d.Ensure(t.Context(), []runnercontract.EnsureObject{
		{Kind: "ServiceAccount", Name: "sw-argo", PoolID: "pool-1", Annotations: map[string]string{"x": "y"}},
		{Kind: "ServiceAccount", Name: "sw-deploy", PoolID: "pool-1", Annotations: map[string]string{"eks.amazonaws.com/role-arn": "arn"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	argo := f.get("/api/v1/namespaces/jobs/serviceaccounts/sw-argo")
	if _, touched := argo["metadata"].(map[string]any)["annotations"].(map[string]any)["x"]; touched {
		t.Error("the driver wrote to an Argo CD object")
	}
	ours := f.get("/api/v1/namespaces/jobs/serviceaccounts/sw-deploy")
	meta := ours["metadata"].(map[string]any)
	if meta["labels"].(map[string]any)[k8s.LabelManagedBy] != k8s.ManagedByLauncher || meta["annotations"].(map[string]any)[k8s.AnnotationPoolID] != "pool-1" {
		t.Errorf("created account = %v", meta)
	}
}

// podContainers reads a placed pod's containers (or init containers) from the fake.
func podContainers(t *testing.T, f *fakeKube, pod, field string) []map[string]any {
	t.Helper()
	obj := f.get("/api/v1/namespaces/jobs/pods/" + pod)
	if obj == nil {
		t.Fatalf("no pod %s", pod)
	}
	list, _ := obj["spec"].(map[string]any)[field].([]any)
	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		out = append(out, c.(map[string]any))
	}
	return out
}

// Each job runs in its engine's job image, started with the command the launcher sends for that
// engine, and a run image's executor-copy init container runs that engine's job image (one-launcher
// spec, A3, AC7).
func TestKubernetesPlacesEachEngineInItsJobImage(t *testing.T) {
	f, d := newKubeDriver(t)
	d.JobImages = map[string]string{"tofu": "ghcr.io/vhco-pro/stackweaver-opentofu-runner:latest", "ansible": "ghcr.io/vhco-pro/stackweaver-ansible-runner:latest"}
	d.ExecutorPath = "/not-the-executor"
	command := []string{"/usr/local/bin/stackweaver-launcher", "executor"}
	for i, tc := range []struct{ kind, runType, image string }{
		{"tofu", "plan", ""}, {"ansible", "", ""}, {"tofu", "apply", "registry.example.test/acme/tofu-custom:2"}, {"ansible", "", "registry.example.test/acme/ee:3"},
	} {
		req := kubeRequest()
		req.JobID, req.Attempt, req.Kind, req.RunType, req.Image, req.Command = fmt.Sprintf("job-%d", i), 1, tc.kind, tc.runType, tc.image, command
		p, err := d.Place(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		main := podContainers(t, f, p.ID, "containers")[0]
		inits := podContainers(t, f, p.ID, "initContainers")
		if tc.image == "" {
			if main["image"] != d.JobImages[tc.kind] {
				t.Errorf("the %s job runs %v, want its job image %s", tc.kind, main["image"], d.JobImages[tc.kind])
			}
			if got := fmt.Sprint(main["command"]); got != fmt.Sprint(command) {
				t.Errorf("the %s job's command = %s, want %v", tc.kind, got, command)
			}
			if len(inits) != 0 {
				t.Errorf("the %s job in its own job image has init containers %v", tc.kind, inits)
			}
			continue
		}
		if main["image"] != tc.image {
			t.Errorf("the %s run image job runs %v, want %s", tc.kind, main["image"], tc.image)
		}
		if len(inits) != 2 || inits[0]["image"] != d.JobImages[tc.kind] || inits[1]["image"] != tc.image {
			t.Errorf("the %s run image's init containers = %v, want the executor copy from %s and the user entry in %s", tc.kind, inits, d.JobImages[tc.kind], tc.image)
		} else if got := fmt.Sprint(inits[0]["command"]); !strings.Contains(got, command[0]) {
			t.Errorf("the executor copy runs %s, want it to copy %s", got, command[0])
		}
	}
}

// A hosted launcher's nodes are shared by the organizations it serves: a run image's containers are
// pulled every time, with the job's own pull secret, unless the policy is Never. The executor-copy
// init container keeps the launcher's policy, and so does every container on an agent pool.
func TestKubernetesPullsARunImageEveryTimeWhenHosted(t *testing.T) {
	for _, tc := range []struct {
		pull       PullPolicy
		hosted     bool
		run, copy_ string
	}{
		{PullMissing, true, "Always", "IfNotPresent"},
		{"", true, "Always", ""},
		{PullNever, true, "Never", "Never"},
		{PullAlways, true, "Always", "Always"},
		{PullMissing, false, "IfNotPresent", "IfNotPresent"},
		{"", false, "", ""},
	} {
		f, d := newKubeDriver(t)
		d.JobImagePull, d.Hosted = tc.pull, tc.hosted
		req := kubeRequest()
		req.Image = "registry.example.test/acme/tofu-custom:2"
		p, err := d.Place(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		main := podContainers(t, f, p.ID, "containers")[0]
		inits := podContainers(t, f, p.ID, "initContainers")
		if got, _ := main["imagePullPolicy"].(string); got != tc.run {
			t.Errorf("%q hosted %t: run image container imagePullPolicy = %q, want %q", tc.pull, tc.hosted, got, tc.run)
		}
		if got, _ := inits[1]["imagePullPolicy"].(string); got != tc.run {
			t.Errorf("%q hosted %t: user entry imagePullPolicy = %q, want %q", tc.pull, tc.hosted, got, tc.run)
		}
		if got, _ := inits[0]["imagePullPolicy"].(string); got != tc.copy_ {
			t.Errorf("%q hosted %t: executor copy imagePullPolicy = %q, want %q", tc.pull, tc.hosted, got, tc.copy_)
		}
	}
	// The launcher's own job image keeps the policy on a hosted launcher too.
	f, d := newKubeDriver(t)
	d.JobImagePull, d.Hosted = PullMissing, true
	p, err := d.Place(t.Context(), kubeRequest())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := podContainers(t, f, p.ID, "containers")[0]["imagePullPolicy"].(string); got != "IfNotPresent" {
		t.Errorf("the job image on a hosted launcher: imagePullPolicy = %q, want IfNotPresent", got)
	}
}

// RUNNER_JOB_IMAGE_PULL becomes the job pod's imagePullPolicy, on the job container and the
// executor-copy init container; unset leaves the cluster's default (OD18, AC40).
func TestKubernetesSetsTheImagePullPolicy(t *testing.T) {
	for pull, want := range map[PullPolicy]string{PullAlways: "Always", PullMissing: "IfNotPresent", PullNever: "Never", "": ""} {
		f, d := newKubeDriver(t)
		d.JobImagePull = pull
		req := kubeRequest()
		req.Image = "registry.example.test/acme/tofu-custom:2"
		p, err := d.Place(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		main := podContainers(t, f, p.ID, "containers")[0]
		inits := podContainers(t, f, p.ID, "initContainers")
		got, _ := main["imagePullPolicy"].(string)
		if got != want {
			t.Errorf("%q: job container imagePullPolicy = %q, want %q", pull, got, want)
		}
		if len(inits) != 2 {
			t.Fatalf("%q: init containers = %v", pull, inits)
		}
		if got, _ := inits[1]["imagePullPolicy"].(string); got != want {
			t.Errorf("%q: user entry imagePullPolicy = %q, want %q", pull, got, want)
		}
		if got, _ := inits[0]["imagePullPolicy"].(string); got != want {
			t.Errorf("%q: executor copy imagePullPolicy = %q, want %q", pull, got, want)
		}
	}
}

// podRequest hands the renderer all six requests and limits of the placement (AC-01).
func TestKubernetesPodRequestCopiesAllSixResources(t *testing.T) {
	_, d := newKubeDriver(t)
	req := kubeRequest()
	req.Resources = Resources{
		CPURequest: "250m", CPULimit: "2", MemoryRequest: "512Mi", MemoryLimit: "2Gi",
		EphemeralStorageRequest: "1Gi", EphemeralStorageLimit: "8Gi",
	}
	got := d.podRequest(req).Resources
	want := k8s.Resources{
		CPURequest: "250m", CPULimit: "2", MemoryRequest: "512Mi", MemoryLimit: "2Gi",
		EphemeralStorageRequest: "1Gi", EphemeralStorageLimit: "8Gi",
	}
	if got != want {
		t.Errorf("pod request resources = %+v, want %+v", got, want)
	}
}

// Where the cluster assigns each pod's user, the pod the driver submits asks for none, and the job
// gets its passwd record in the platform's own image too.
func TestKubernetesPlaceAsksForNoUserWhereTheClusterAssignsOne(t *testing.T) {
	_, d := newKubeDriver(t)
	d.UserAssigned = true
	pod := k8s.RenderPod(d.podRequest(kubeRequest()), d.Template)
	if sc := pod.Spec.SecurityContext; sc.RunAsUser != nil || sc.RunAsGroup != nil || sc.FSGroup != nil {
		t.Errorf("pod security context = %+v, want no user, group or fsGroup", sc)
	}
	if inits := pod.Spec.InitContainers; len(inits) != 1 || inits[0].Name != k8s.UserEntryContainer || inits[0].Image != "runner:1" {
		t.Errorf("init containers = %+v, want the user entry in the job image", inits)
	}
}

type kubeRoundTrip func(*http.Request) (*http.Response, error)

func (f kubeRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
