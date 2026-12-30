// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

// leftoverEngine is an engine that keeps what is created and deleted. refuse answers a request with
// 400 when it returns true.
type leftoverEngine struct {
	mu      sync.Mutex
	created []containerConfig
	deleted []string
	listed  string
	status  string // the inspected container's
	refuse  func(r *http.Request, creates int) bool
	// running makes the engine refuse to remove a container without force, as one that has started.
	running bool
	exit    int
}

func (f *leftoverEngine) start(t *testing.T) *Container {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.refuse != nil && f.refuse(r, len(f.created)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		path := r.URL.Path[strings.Index(r.URL.Path[1:], "/")+1:]
		switch {
		case r.Method == http.MethodDelete && f.running && r.URL.Query().Get("force") != "1":
			// It started since it was inspected, and has ended by the next look.
			f.status, f.exit = "exited", 4
			w.WriteHeader(http.StatusConflict)
		case r.Method == http.MethodDelete && strings.Contains(path, "/volumes/") && len(f.created) > 0 && !slices.Contains(f.deleted, "/containers/c1"):
			// A volume that a container still names cannot be removed.
			w.WriteHeader(http.StatusConflict)
		case r.Method == http.MethodDelete:
			f.deleted = append(f.deleted, path)
		case strings.Contains(path, "/images/"):
			_, _ = io.WriteString(w, `{"Id":"sha256:1","Config":{"User":"1001"}}`)
		case path == "/containers/create":
			var cfg containerConfig
			_ = json.NewDecoder(r.Body).Decode(&cfg)
			f.created = append(f.created, cfg)
			_, _ = fmt.Fprintf(w, `{"Id":"c%d"}`, len(f.created))
		case path == "/containers/json":
			_, _ = io.WriteString(w, f.listed)
		case strings.HasSuffix(path, "/wait"):
			_, _ = fmt.Fprintf(w, `{"StatusCode":%d}`, f.exit)
		case strings.HasSuffix(path, "/json"):
			_, _ = fmt.Fprintf(w, `{"Id":"c1","State":{"Status":%q}}`, f.status)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	socket := engineSocketPath(t)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return &Container{Socket: socket, JobImages: map[string]string{"tofu": "job:1"}, JobImagePull: PullMissing, ExecutorPath: "/bin/x"}
}

func (f *leftoverEngine) removed(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.deleted, path)
}

// A placement in a custom image that fails takes its executor volume with it, wherever it fails.
func TestContainerFailedPlacementLeavesNoVolume(t *testing.T) {
	for name, refuse := range map[string]func(*http.Request, int) bool{
		"copy": func(r *http.Request, creates int) bool {
			return strings.HasSuffix(r.URL.Path, "/start") && creates == 1
		},
		// The copy is the first container, the user entry the second and the job the third; the job
		// is created again when the engine does not show the passwd mount it was asked for.
		"create": func(r *http.Request, creates int) bool {
			return strings.HasSuffix(r.URL.Path, "/containers/create") && creates == 2
		},
		"start": func(r *http.Request, creates int) bool {
			return strings.HasSuffix(r.URL.Path, "/start") && creates >= 3
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := &leftoverEngine{refuse: refuse}
			d := f.start(t)
			req := Request{JobID: "run-1", Attempt: 1, Kind: "tofu", Image: "custom:1"}
			if _, err := d.Place(t.Context(), req); err == nil {
				t.Fatal("the placement succeeded")
			}
			if vol := "/volumes/" + containerName(req) + "-executor"; !f.removed(vol) {
				t.Errorf("deleted %v, want %s among them", f.deleted, vol)
			}
			if f.created[0].Labels[labelRole] != roleCopy {
				t.Errorf("the executor copy's labels are %v, want its role, so that a sweep finds it", f.created[0].Labels)
			}
		})
	}
}

func TestContainerCanceledBeforeExecutorCopyLeavesNoVolume(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := &leftoverEngine{refuse: func(r *http.Request, _ int) bool {
		if strings.HasSuffix(r.URL.Path, "/containers/create") {
			// The volume already exists, but the engine has not created the copy container.
			cancel()
			return true
		}
		return false
	}}
	d := f.start(t)
	req := Request{JobID: "run-1", Attempt: 1, Kind: "tofu", Image: "custom:1"}
	if _, err := d.Place(ctx, req); err == nil || ctx.Err() == nil {
		t.Fatalf("Place = %v, context = %v, want the copy creation canceled", err, ctx.Err())
	}
	if vol := "/volumes/" + containerName(req) + "-executor"; !f.removed(vol) {
		t.Errorf("the canceled placement left its executor volume %s", vol)
	}
}

func TestContainerReapReportsRefusedRemovalAndContinues(t *testing.T) {
	f := &leftoverEngine{
		listed: `[
			{"Id":"blocked","State":"exited","Labels":{"sh.stackweaver.managed":"true"}},
			{"Id":"with-volume","State":"exited","Labels":{"sh.stackweaver.managed":"true","sh.stackweaver.executor-volume":"job-executor"}},
			{"Id":"removable","State":"exited","Labels":{"sh.stackweaver.managed":"true"}}
		]`,
		refuse: func(r *http.Request, _ int) bool {
			return r.Method == http.MethodDelete &&
				(strings.HasSuffix(r.URL.Path, "/containers/blocked") || strings.HasSuffix(r.URL.Path, "/volumes/job-executor"))
		},
	}
	err := f.start(t).Reap(t.Context(), nil, nil)
	if !f.removed("/containers/removable") {
		t.Error("the sweep did not remove the other ended container")
	}
	if !f.removed("/containers/with-volume") {
		t.Error("the engine did not remove the container whose volume deletion was refused")
	}
	var refusal *APIError
	if !errors.As(err, &refusal) || !strings.Contains(err.Error(), "blocked") {
		t.Errorf("Reap = %v, want the engine's refusal naming the blocked container", err)
	}
	if err == nil || !strings.Contains(err.Error(), "removing job volume job-executor") {
		t.Errorf("Reap = %v, want the engine's refusal naming the executor volume", err)
	}
}

// A container its launcher created and never started did not run its job: Wait says so instead of
// reading the engine's 0 as a success, and Reap removes an old one.
func TestContainerThatWasNeverStarted(t *testing.T) {
	f := &leftoverEngine{status: "created"}
	d := f.start(t)
	exit, err := d.Wait(t.Context(), Placement{ID: "c1"})
	if err != nil || !exit.NeverRan || exit.Code != exitCodeUnreported || !f.removed("/containers/c1") {
		t.Errorf("Wait = %+v, %v (deleted %v); want a job that never ran and its container gone", exit, err, f.deleted)
	}
	// It starts between the inspection and the removal: then it runs its job, and Wait goes on.
	f = &leftoverEngine{status: "created", running: true}
	d = f.start(t)
	d.waitBackoff = time.Millisecond
	if exit, err := d.Wait(t.Context(), Placement{ID: "c1"}); err != nil || exit.NeverRan || exit.Code != 4 || f.removed("/containers/c1") {
		t.Errorf("a container that started late = %+v, %v (deleted %v); want the end of its own job", exit, err, f.deleted)
	}
	f = &leftoverEngine{status: "exited"}
	if exit, err := f.start(t).Wait(t.Context(), Placement{ID: "c1"}); err != nil || exit.Code != 0 || exit.NeverRan {
		t.Errorf("a finished job = %+v, %v; want its exit code", exit, err)
	}

	f = &leftoverEngine{listed: fmt.Sprintf(`[{"Id":"old","State":"created","Created":%d},{"Id":"new","State":"created","Created":%d}]`,
		time.Now().Add(-time.Hour).Unix(), time.Now().Unix())}
	if err := f.start(t).Reap(t.Context(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if !f.removed("/containers/old") || f.removed("/containers/new") {
		t.Errorf("Reap removed %v, want the old container and not the one being placed", f.deleted)
	}
}

// A panic in one job's executor ends that job, not the launcher and the jobs beside it.
func TestInProcessSurvivesAPanic(t *testing.T) {
	d := &InProcess{Executors: map[string]ExecutorFunc{"tofu": func(context.Context, Invocation) int { panic("boom") }}, Logf: t.Logf}
	p, err := d.Place(t.Context(), Request{JobID: "run-1", Attempt: 1, Kind: "tofu"})
	if err != nil {
		t.Fatal(err)
	}
	if exit, err := d.Wait(t.Context(), p); err != nil || exit.Code != exitCodeUnreported {
		t.Errorf("Wait = %+v, %v; want an unreported end", exit, err)
	}
}

// An evicted job says that it was evicted, not only that its process was killed.
func TestKubernetesEvictionKeepsItsReason(t *testing.T) {
	p := pod(k8s.PodStatus{Phase: "Failed", Reason: "Evicted", Message: "the node was low on memory", ContainerStatuses: []k8s.ContainerStatus{
		{Name: "executor", State: k8s.ContainerState{Terminated: &k8s.TerminatedState{ExitCode: 137, Reason: "Error"}}},
	}}, false, time.Now())
	if exit, done := exitOf(p, DefaultPlacementTimeout); !done || exit.Code != 137 || !strings.Contains(exit.Reason, "Evicted: the node was low on memory") {
		t.Errorf("exitOf = %+v, %t; want the eviction", exit, done)
	}
}

// A failed pod kept for inspection does not keep its job's credentials.
func TestKubernetesKeptPodLosesItsSecrets(t *testing.T) {
	f, d := newKubeDriver(t)
	req := kubeRequest()
	req.KeepFailedFor = time.Hour
	p, err := d.Place(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	other := kubeRequest()
	other.JobID = "run-other"
	q, err := d.Place(t.Context(), other)
	if err != nil {
		t.Fatal(err)
	}
	f.finish(p.ID, 1, 0)
	if err := d.Remove(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	owners := map[string]int{}
	for path, obj := range f.objects {
		if strings.Contains(path, "/secrets/") {
			for _, o := range obj["metadata"].(map[string]any)["ownerReferences"].([]any) {
				owners[o.(map[string]any)["name"].(string)]++
			}
		}
	}
	if f.objects["/api/v1/namespaces/jobs/pods/"+p.ID] == nil || owners[p.ID] != 0 || owners[q.ID] == 0 {
		t.Errorf("Secrets by pod = %v; want the kept pod without any and the other job's in place", owners)
	}
	if len(d.killed) != 0 {
		t.Errorf("pods still listed as stopped: %v", d.killed)
	}
}

// A pod that was stopped while it pulled its image can still start until it is gone, so its end is
// reported only then.
func TestKubernetesStopOfAPullingPodWaitsUntilItIsGone(t *testing.T) {
	f, d := newKubeDriver(t)
	d.PlacementTimeout = time.Minute
	p, err := d.Place(t.Context(), kubeRequest())
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/namespaces/jobs/pods/" + p.ID
	f.mu.Lock()
	meta := f.objects[path]["metadata"].(map[string]any)
	meta["creationTimestamp"] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	meta["deletionTimestamp"] = time.Now().UTC().Format(time.RFC3339)
	f.objects[path]["status"] = map[string]any{"phase": "Pending", "containerStatuses": []any{map[string]any{
		"name": "executor", "state": map[string]any{"waiting": map[string]any{"reason": "ImagePullBackOff", "message": "x"}},
	}}}
	kept := f.objects[path]
	// The kubelet has not confirmed yet: the deleted pod stays listed.
	f.beforeDelete = func(p string) { go func() { f.mu.Lock(); f.objects[p] = kept; f.mu.Unlock() }() }
	f.mu.Unlock()
	for _, killed := range []bool{true, false} {
		d.mu.Lock()
		d.killed = map[string]bool{p.ID: killed}
		d.mu.Unlock()

		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		if exit, err := d.Wait(ctx, p); err == nil {
			t.Errorf("stopped %t: Wait = %+v while the pod is still there", killed, exit)
		}
		if d.wasKilled(p.ID) != killed {
			t.Errorf("a Wait that gave up changed whether the pod was stopped (%t)", killed)
		}
	}
	f.mu.Lock()
	f.beforeDelete = nil
	delete(f.objects, path)
	f.mu.Unlock()
	d.mu.Lock()
	d.killed = map[string]bool{p.ID: true}
	d.mu.Unlock()
	if exit, err := d.Wait(t.Context(), p); err != nil || exit.Code != exitCodeStopped {
		t.Errorf("Wait after the pod is gone = %+v, %v; want it stopped", exit, err)
	}
}

// Secrets of another pod that had the same name, and those of a pod whose node may still run it, stay.
func TestKubernetesSecretsOfAnotherPodStay(t *testing.T) {
	_, d := newKubeDriver(t)
	p, err := d.Place(t.Context(), kubeRequest())
	if err != nil {
		t.Fatal(err)
	}
	secrets := func() int {
		var list k8s.PodList
		if err := d.Client.List(t.Context(), k8s.Secrets, d.Namespace, podSelector(nil), &list); err != nil {
			t.Fatal(err)
		}
		return len(list.Items)
	}
	before := secrets()
	var running k8s.Pod
	if err := d.Client.Get(t.Context(), k8s.Pods, d.Namespace, p.ID, &running); err != nil {
		t.Fatal(err)
	}
	earlier := running
	earlier.UID, earlier.Status.Phase = "another-uid", "Failed"
	all := func() ([]k8s.ObjectMeta, error) { return d.listMeta(t.Context(), k8s.Secrets, podSelector(nil)) }
	for name, pod := range map[string]k8s.Pod{"another pod": earlier, "a pod that has not ended": running} {
		if err := d.deleteSecretsOf(t.Context(), pod, all); err != nil || secrets() != before {
			t.Errorf("%s: %d Secrets left of %d (%v)", name, secrets(), before, err)
		}
	}
}

// A stop the engine does not confirm in time is unconfirmed, not failed: the engine carries it out.
func TestContainerStopWithoutAnAnswerIsUnconfirmed(t *testing.T) {
	d, _ := waitingEngine(t, answer(http.StatusOK, `{"StatusCode":0}`))
	hold := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hold }))
	d.Socket = engineSocketPath(t)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", d.Socket)
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(hold) })
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := d.Kill(ctx, Placement{ID: "c1"}, time.Second); !errors.Is(err, ErrStopUnconfirmed) {
		t.Errorf("Kill = %v, want ErrStopUnconfirmed", err)
	}
}
