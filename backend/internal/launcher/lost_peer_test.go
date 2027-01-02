// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

// stopGraceSeconds is the grace every stop of a pod that may still run gives it.
const stopGraceSeconds = int(runnercontract.StopGrace / time.Second)

// lostPeerCluster is a job namespace whose pods and ServiceAccounts the test sets, and every delete
// it was asked for. A deleted running pod terminates: it stays, with its deletion time.
type lostPeerCluster struct {
	mu       sync.Mutex
	pods     []map[string]any
	accounts []map[string]any
	lists    int // of every runner's pods, which only the lost peers' list asks for
	deleted  map[string][]int
	// failGet and failDelete refuse every read of one pod, and every delete.
	failGet, failDelete bool
	slowDelete          time.Duration
}

func newLostPeerCluster(t *testing.T) (*lostPeerCluster, *driver.Kubernetes) {
	t.Helper()
	c := &lostPeerCluster{deleted: map[string][]int{}}
	srv := httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(srv.Close)
	return c, &driver.Kubernetes{
		Client:    &k8s.Client{Server: srv.URL, HTTP: srv.Client(), Token: func() (string, error) { return "t", nil }},
		Namespace: "jobs", PollInterval: 10 * time.Millisecond,
	}
}

func (c *lostPeerCluster) serve(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	name := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	find := func(items []map[string]any) map[string]any {
		for _, o := range items {
			if o["metadata"].(map[string]any)["name"] == name {
				return o
			}
		}
		return nil
	}
	answer := func(v any) {
		if err := json.NewEncoder(w).Encode(v); err != nil { //nolint:errchkjson // a test fake's answer
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}
	list := func(items []map[string]any) {
		out := []any{}
		for _, o := range items {
			labels, _ := o["metadata"].(map[string]any)["labels"].(map[string]any)
			ok := true
			for _, kv := range strings.Split(r.URL.Query().Get("labelSelector"), ",") {
				if k, v, _ := strings.Cut(kv, "="); kv != "" && labels[k] != v {
					ok = false
				}
			}
			if ok {
				out = append(out, o)
			}
		}
		answer(map[string]any{"items": out})
	}
	switch {
	case c.failGet && r.Method == http.MethodGet && find(c.pods) != nil, c.failDelete && r.Method == http.MethodDelete:
		w.WriteHeader(http.StatusForbidden)
		answer(map[string]any{"kind": "Status", "message": "injected failure", "code": http.StatusForbidden})
	case r.Method == http.MethodDelete:
		if c.slowDelete > 0 {
			time.Sleep(c.slowDelete)
		}
		var opts struct {
			GracePeriodSeconds int `json:"gracePeriodSeconds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&opts)
		c.deleted[name] = append(c.deleted[name], opts.GracePeriodSeconds)
		if pod := find(c.pods); pod != nil {
			pod["metadata"].(map[string]any)["deletionTimestamp"] = time.Now().UTC().Format(time.RFC3339)
		}
		answer(map[string]any{})
	case r.Method == http.MethodGet && name == "pods":
		if !strings.Contains(r.URL.Query().Get("labelSelector"), k8s.LabelRunner+"=") {
			c.lists++
		}
		list(c.pods)
	case r.Method == http.MethodGet && name == "serviceaccounts":
		list(c.accounts)
	case r.Method == http.MethodGet && name == "secrets":
		answer(map[string]any{"items": []any{}})
	case r.Method == http.MethodGet && find(c.pods) != nil:
		answer(find(c.pods))
	default:
		http.NotFound(w, r)
	}
}

func (c *lostPeerCluster) set(pods ...map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pods = pods
}

func (c *lostPeerCluster) podLists() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lists
}

// graces are the grace periods of every delete of name.
func (c *lostPeerCluster) graces(name string) []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]int(nil), c.deleted[name]...)
}

// grace is the shortest grace period job's pod was deleted with.
func (c *lostPeerCluster) grace(job string) (int, bool) {
	g := c.graces("sw-job-" + job + "-1")
	if len(g) == 0 {
		return 0, false
	}
	return slices.Min(g), true
}

func peerPod(job string, state map[string]any, phase string) map[string]any {
	return map[string]any{
		"metadata": map[string]any{
			"name": "sw-job-" + job + "-1", "namespace": "jobs",
			"creationTimestamp": time.Now().UTC().Format(time.RFC3339),
			"labels": map[string]any{
				k8s.LabelManagedBy: k8s.ManagedByLauncher, k8s.LabelRole: k8s.RoleJob, k8s.LabelRunner: "runner-old", k8s.LabelAttempt: "1",
			},
			"annotations": map[string]any{k8s.AnnotationJobID: job},
		},
		"status": map[string]any{"phase": phase, "containerStatuses": []any{map[string]any{"name": "executor", "state": state}}},
	}
}

func runningPod(job string) map[string]any {
	return peerPod(job, map[string]any{"running": map[string]any{}}, "Running")
}

func killedPod(job string) map[string]any {
	return peerPod(job, map[string]any{"terminated": map[string]any{"exitCode": 137, "finishedAt": time.Now().Add(-time.Second).UTC().Format(time.RFC3339)}}, "Failed")
}

// lostPeerLauncher runs a launcher whose API names runner-old lost. The test holds each heartbeat
// from the second on: it is told when one is sent, and lets it through.
func lostPeerLauncher(t *testing.T, d driver.Driver) (*Launcher, *fakeAPI, <-chan struct{}, chan<- struct{}) {
	t.Helper()
	return lostPeerLauncherEvery(t, d, 10*time.Millisecond)
}

// lostPeerLauncherEvery is lostPeerLauncher with its sweep interval.
func lostPeerLauncherEvery(t *testing.T, d driver.Driver, interval time.Duration) (*Launcher, *fakeAPI, <-chan struct{}, chan<- struct{}) {
	t.Helper()
	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	api.reapRunners = []string{"runner-old"}
	cfg := testConfig(api)
	cfg.KillGrace = 0 // as main leaves it
	cfg.ReapInterval = interval
	l := New(cfg, d)
	l.goos = "linux"
	var beats atomic.Int32
	sent, release := make(chan struct{}), make(chan struct{})
	l.client.http.Transport = claimRecoveryRoundTrip(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/heartbeat") && beats.Add(1) > 1 {
			for _, step := range []func() bool{
				func() bool {
					select {
					case sent <- struct{}{}:
						return true
					case <-r.Context().Done():
						return false
					}
				},
				func() bool {
					select {
					case <-release:
						return true
					case <-r.Context().Done():
						return false
					}
				},
			} {
				if !step() {
					return nil, r.Context().Err()
				}
			}
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	runLauncher(t, l)
	return l, api, sent, release
}

// awaitSent waits for the next heartbeat after a list of the lost peers' placements.
func awaitSent(t *testing.T, sent <-chan struct{}) {
	t.Helper()
	select {
	case <-sent:
	case <-time.After(10 * time.Second):
		t.Fatal("the launcher sent no heartbeat")
	}
}

// settle is longer than several sweep intervals.
const settle = 150 * time.Millisecond

// A running pod of a lost peer is stopped with the kill grace every other stop gives, once the
// answer to a heartbeat sent after it was listed still names its runner.
func TestLostPeerSweepStopsAConfirmedOrphanWithTheKillGrace(t *testing.T) {
	c, d := newLostPeerCluster(t)
	c.set(runningPod("run-orphan"))
	_, _, sent, release := lostPeerLauncher(t, d)
	awaitSent(t, sent)
	time.Sleep(settle)
	if _, ok := c.grace("run-orphan"); ok {
		t.Fatal("stopped before the answer confirmed its runner lost")
	}
	release <- struct{}{}
	eventually(t, "the orphan stopped", func() bool { _, ok := c.grace("run-orphan"); return ok })
	// It terminates under that grace: later sweeps find it again and must not shorten it.
	for len(c.graces("sw-job-run-orphan-1")) < 3 {
		awaitSent(t, sent)
		release <- struct{}{}
		time.Sleep(20 * time.Millisecond)
	}
	if g, _ := c.grace("run-orphan"); g != stopGraceSeconds {
		t.Errorf("stopped with a shortest grace of %ds, want %d", g, stopGraceSeconds)
	}
}

// A peer that comes back and claims an apply keeps it, whatever the older answer said: while the
// next heartbeat is held, and after the answer that no longer names it.
func TestLostPeerSweepLeavesAReturnedPeersNewWork(t *testing.T) {
	c, d := newLostPeerCluster(t)
	_, api, sent, release := lostPeerLauncher(t, d)
	awaitSent(t, sent)
	c.set(runningPod("run-apply"), killedPod("run-ended"))
	api.mu.Lock()
	api.reapRunners = nil
	api.mu.Unlock()
	time.Sleep(settle)
	release <- struct{}{}
	awaitSent(t, sent)
	time.Sleep(settle)
	for _, job := range []string{"run-apply", "run-ended"} {
		if _, ok := c.grace(job); ok {
			t.Errorf("deleted %s of a peer that is back", job)
		}
	}
}

// A listed placement is left when the answer no longer names its runner: the peer is back, or holds
// an active claim that may be this one.
func TestLostPeerSweepLeavesAListedPlacementTheAnswerDoesNotConfirm(t *testing.T) {
	c, d := newLostPeerCluster(t)
	c.set(runningPod("run-apply"), killedPod("run-ended"))
	_, api, sent, release := lostPeerLauncher(t, d)
	awaitSent(t, sent)
	if c.podLists() == 0 {
		t.Fatal("the peer's placements were not listed before the heartbeat")
	}
	api.mu.Lock()
	api.reapRunners = nil
	api.mu.Unlock()
	release <- struct{}{}
	awaitSent(t, sent)
	time.Sleep(settle)
	for _, job := range []string{"run-apply", "run-ended"} {
		if _, ok := c.grace(job); ok {
			t.Errorf("deleted %s, whose runner the answer did not name", job)
		}
	}
}

// Of a peer an answer names lost, only what was listed before that heartbeat is stopped or removed:
// a pod that appears later belongs to a claim made after the answer, and its own launcher reports
// how it ended.
func TestLostPeerSweepTakesOnlyWhatWasListedBeforeTheAnswer(t *testing.T) {
	c, d := newLostPeerCluster(t)
	c.set(runningPod("run-orphan"), killedPod("run-orphan-ended"))
	_, api, sent, release := lostPeerLauncher(t, d)
	awaitSent(t, sent)
	if c.podLists() == 0 {
		t.Fatal("the lost peer's placements were not listed before the heartbeat")
	}
	c.set(runningPod("run-orphan"), killedPod("run-orphan-ended"), runningPod("run-apply"), killedPod("run-ended"))
	release <- struct{}{}
	for _, job := range []string{"run-orphan", "run-orphan-ended"} {
		eventually(t, job+" gone", func() bool { _, ok := c.grace(job); return ok })
	}
	// The next answer, like the API's once the peer is back, names nobody.
	awaitSent(t, sent)
	api.mu.Lock()
	api.reapRunners = nil
	api.mu.Unlock()
	release <- struct{}{}
	time.Sleep(settle)
	for _, job := range []string{"run-apply", "run-ended"} {
		if _, ok := c.grace(job); ok {
			t.Errorf("deleted %s, which was not listed before the answer", job)
		}
	}
}

// A lost peer that left no pods still has its leftovers swept: a launcher can die between writing a
// per-job ServiceAccount and its pod.
func TestLostPeerSweepRemovesObjectsOfAPeerWithoutPods(t *testing.T) {
	c, d := newLostPeerCluster(t)
	account := func(name, runner string) map[string]any {
		return map[string]any{"metadata": map[string]any{
			"name": name, "namespace": "jobs", "creationTimestamp": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
			"labels": map[string]any{k8s.LabelManagedBy: k8s.ManagedByLauncher, k8s.LabelRole: k8s.RoleJob, k8s.LabelRunner: runner},
		}}
	}
	c.accounts = []map[string]any{account("sa-lost", "runner-old"), account("sa-live", "runner-live")}
	_, _, sent, release := lostPeerLauncher(t, d)
	awaitSent(t, sent)
	time.Sleep(settle)
	if len(c.graces("sa-lost")) != 0 {
		t.Fatal("swept before the answer confirmed its runner lost")
	}
	release <- struct{}{}
	eventually(t, "the lost peer's ServiceAccount removed", func() bool { return len(c.graces("sa-lost")) > 0 })
	if len(c.graces("sa-live")) != 0 {
		t.Error("removed the ServiceAccount of a runner that is not lost")
	}
}

// A pod whose image pull timed out when it was listed can still start: the pull may recover before
// the sweep reads it again. It is stopped with the kill grace, whatever the second read says.
func TestLostPeerSweepStopsATimedOutPullThatCanStillStart(t *testing.T) {
	pulling := func(reason string) map[string]any {
		p := peerPod("run-orphan", map[string]any{"waiting": map[string]any{"reason": reason}}, "Pending")
		p["spec"] = map[string]any{"nodeName": "node-1"}
		p["status"].(map[string]any)["conditions"] = []any{map[string]any{
			"type": "PodScheduled", "status": "True", "lastTransitionTime": time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339),
		}}
		return p
	}
	for name, second := range map[string]string{
		"still failing": "ImagePullBackOff",
		"recovered":     "ContainerCreating",
	} {
		t.Run(name, func(t *testing.T) {
			c, d := newLostPeerCluster(t)
			d.PlacementTimeout = time.Minute
			c.set(pulling("ImagePullBackOff"))
			l := New(Config{ServerURL: "http://api.invalid", RegistrationToken: "launcher-token"}, d)
			peers := []string{"runner-old"}
			l.lostPeers.Store(&peers)
			l.listOrphans(t.Context())
			listed := l.listed.Swap(nil)
			if listed == nil || len(listed.placed) != 1 || !listed.placed[0].Ended {
				t.Fatalf("listed = %+v, want the timed-out placement marked ended", listed)
			}
			c.set(pulling(second))
			l.confirmOrphans(listed, peers)
			l.reapOrphans(t.Context(), d, <-l.orphans)
			if got := c.graces("sw-job-run-orphan-1"); !slices.Equal(got, []int{stopGraceSeconds}) {
				t.Errorf("deleted with graces %v, want one stop with %d", got, stopGraceSeconds)
			}
		})
	}
}

// Of two listed peers, only the one the answer still names has its placements and objects taken.
func TestLostPeerSweepTakesOnlyTheConfirmedPeer(t *testing.T) {
	c, d := newLostPeerCluster(t)
	back := runningPod("run-apply")
	back["metadata"].(map[string]any)["labels"].(map[string]any)[k8s.LabelRunner] = "runner-back"
	c.set(runningPod("run-orphan"), back)
	for _, runner := range []string{"runner-old", "runner-back"} {
		c.accounts = append(c.accounts, map[string]any{"metadata": map[string]any{
			"name": "sa-" + runner, "namespace": "jobs", "creationTimestamp": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
			"labels": map[string]any{k8s.LabelManagedBy: k8s.ManagedByLauncher, k8s.LabelRole: k8s.RoleJob, k8s.LabelRunner: runner},
		}})
	}
	l := New(Config{ServerURL: "http://api.invalid", RegistrationToken: "launcher-token"}, d)
	peers := []string{"runner-old", "runner-back"}
	l.lostPeers.Store(&peers)
	l.listOrphans(t.Context())
	l.confirmOrphans(l.listed.Swap(nil), []string{"runner-old"})
	select {
	case found := <-l.orphans:
		l.reapOrphans(t.Context(), d, found)
	default:
		t.Fatal("the confirmed peer was not handed to the sweep")
	}
	if _, ok := c.grace("run-orphan"); !ok || len(c.graces("sa-runner-old")) == 0 {
		t.Error("the confirmed peer's pod or ServiceAccount was left")
	}
	if _, ok := c.grace("run-apply"); ok || len(c.graces("sa-runner-back")) != 0 {
		t.Error("took the pod or ServiceAccount of a peer the answer did not name")
	}
}

// The lost peers are listed in one request, so a slow one cannot starve the others.
func TestLostPeerSweepListsEveryPeerAtOnce(t *testing.T) {
	c, d := newLostPeerCluster(t)
	other := runningPod("run-other")
	other["metadata"].(map[string]any)["labels"].(map[string]any)[k8s.LabelRunner] = "runner-older"
	live := runningPod("run-live")
	live["metadata"].(map[string]any)["labels"].(map[string]any)[k8s.LabelRunner] = "runner-live"
	c.set(runningPod("run-orphan"), other, live)
	l := New(Config{ServerURL: "http://api.invalid", RegistrationToken: "launcher-token"}, d)
	peers := []string{"runner-old", "runner-older"}
	l.lostPeers.Store(&peers)
	l.listOrphans(t.Context())
	var ids []string
	for _, p := range l.listed.Load().placed {
		ids = append(ids, p.ID)
	}
	slices.Sort(ids)
	if want := []string{"sw-job-run-orphan-1", "sw-job-run-other-1"}; !slices.Equal(ids, want) {
		t.Errorf("listed %v, want %v", ids, want)
	}
	if n := c.podLists(); n != 1 {
		t.Errorf("%d pod lists for two peers, want 1", n)
	}
}

// A placement stopped with the kill grace keeps it: removing it afterwards does not delete it again
// with none, on recovery or when a drain runs out.
func TestStoppingARunningPodNeverShortensItsGrace(t *testing.T) {
	for name, stop := range map[string]func(*Launcher, driver.Placement){
		"recovery": func(l *Launcher, p driver.Placement) {
			// The pod outlives the wait for its end, which a drain cuts short.
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			l.removeRecovered(ctx, p)
		},
		"hard drain": func(l *Launcher, p driver.Placement) {
			l.stopPlacement(context.Background(), &supervised{jobID: "run-apply", placement: p})
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, d := newLostPeerCluster(t)
			c.set(runningPod("run-apply"))
			l := New(Config{ServerURL: "http://api.invalid", RegistrationToken: "launcher-token", KillGrace: 2 * time.Second}, d)
			stop(l, driver.Placement{ID: "sw-job-run-apply-1"})
			if g := c.graces("sw-job-run-apply-1"); len(g) == 0 || slices.Min(g) != 2 {
				t.Errorf("deleted with graces %v, want 2 and none shorter", g)
			}
		})
	}
}

// A pod whose end is not known, or that a stop did not reach, is never removed with no grace.
func TestRemoveGivesARunningPodItsGrace(t *testing.T) {
	t.Run("the read fails", func(t *testing.T) {
		c, d := newLostPeerCluster(t)
		c.set(runningPod("run-apply"))
		c.failGet = true
		if err := d.Remove(t.Context(), driver.Placement{ID: "sw-job-run-apply-1"}); err != nil {
			t.Fatal(err)
		}
		if g := c.graces("sw-job-run-apply-1"); !slices.Equal(g, []int{stopGraceSeconds}) {
			t.Errorf("deleted with graces %v, want %d: it may still run, or may have ended and be left for good", g, stopGraceSeconds)
		}
	})
	t.Run("it still runs", func(t *testing.T) {
		c, d := newLostPeerCluster(t)
		c.set(runningPod("run-apply"))
		if err := d.Remove(t.Context(), driver.Placement{ID: "sw-job-run-apply-1"}); err != nil {
			t.Fatal(err)
		}
		if g := c.graces("sw-job-run-apply-1"); !slices.Equal(g, []int{stopGraceSeconds}) {
			t.Errorf("deleted with graces %v, want %d", g, stopGraceSeconds)
		}
	})
	t.Run("it has ended", func(t *testing.T) {
		c, d := newLostPeerCluster(t)
		c.set(killedPod("run-apply"))
		if err := d.Remove(t.Context(), driver.Placement{ID: "sw-job-run-apply-1"}); err != nil {
			t.Fatal(err)
		}
		if g := c.graces("sw-job-run-apply-1"); !slices.Equal(g, []int{0}) {
			t.Errorf("deleted with graces %v, want 0", g)
		}
	})
}

// A launcher that learns of a lost peer lists it at once: one that serves a single job can exit before
// its next sweep.
func TestALostPeerIsListedWithoutWaitingForTheNextSweep(t *testing.T) {
	c, d := newLostPeerCluster(t)
	c.set(runningPod("run-orphan"))
	_, _, sent, release := lostPeerLauncherEvery(t, d, time.Hour)
	for range 50 {
		if c.podLists() > 0 {
			break
		}
		awaitSent(t, sent)
		release <- struct{}{}
		time.Sleep(20 * time.Millisecond)
	}
	awaitSent(t, sent)
	release <- struct{}{}
	eventually(t, "the orphan stopped", func() bool { _, ok := c.grace("run-orphan"); return ok })
}
