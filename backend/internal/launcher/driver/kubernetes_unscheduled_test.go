// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"context"
	"strings"
	"testing"
	"time"

	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

func scheduled(p k8s.Pod, status, reason, message string, since time.Time) k8s.Pod {
	p.Status.Conditions = []k8s.PodCondition{{Type: "PodScheduled", Status: status, Reason: reason, Message: message, LastTransitionTime: since.UTC().Format(time.RFC3339)}}
	return p
}

// A pod that finds no node, or whose node never confirmed its deletion, ends its job with the reason.
// The image pull has its whole time from when the pod got its node.
func TestKubernetesExitOfReadsSchedulingAndLostNodes(t *testing.T) {
	const timeout = 5 * time.Minute
	now := time.Now()
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	deleted := func(phase string, deadline time.Time) k8s.Pod {
		p := pod(k8s.PodStatus{Phase: phase}, false, ago(time.Hour))
		p.DeletionTimestamp = deadline.UTC().Format(time.RFC3339)
		return p
	}
	apply := func(p k8s.Pod) k8s.Pod {
		p.Labels = map[string]string{k8s.LabelRunType: "apply"}
		return p
	}
	onNode := func(p k8s.Pod) k8s.Pod {
		p.Spec.NodeName = "node-1"
		return p
	}
	full := "0/3 nodes are available: 3 Insufficient cpu."
	for _, c := range []struct {
		name     string
		pod      k8s.Pod
		timeout  time.Duration
		done     bool
		neverRan bool
		reason   string
	}{
		{"waits for a node", scheduled(pod(k8s.PodStatus{Phase: "Pending"}, false, ago(10*time.Minute)), "False", "Unschedulable", full, ago(10*time.Minute)), timeout, false, false, ""},
		{"found no node", scheduled(pod(k8s.PodStatus{Phase: "Pending"}, false, ago(16*time.Minute)), "False", "Unschedulable", full, ago(16*time.Minute)), timeout, true, true, "Insufficient cpu"},
		{"a longer placement timeout", scheduled(pod(k8s.PodStatus{Phase: "Pending"}, false, ago(16*time.Minute)), "False", "Unschedulable", full, ago(16*time.Minute)), time.Hour, false, false, ""},
		{"still gated", scheduled(pod(k8s.PodStatus{Phase: "Pending"}, true, now), "False", "SchedulingGated", "", ago(16*time.Minute)), timeout, false, false, ""},
		{"pull failing since it got its node", scheduled(waitingPod(false, "ImagePullBackOff", "timeout", ago(8*time.Minute)), "True", "", "", ago(2*time.Minute)), timeout, false, false, ""},
		{"pull failing for too long on its node", scheduled(waitingPod(false, "ImagePullBackOff", "timeout", ago(20*time.Minute)), "True", "", "", ago(6*time.Minute)), timeout, true, false, "ImagePullBackOff"},
		{"being deleted", deleted("Running", now.Add(30*time.Second)), timeout, false, false, ""},
		{"has a node, the condition is old", onNode(scheduled(pod(k8s.PodStatus{Phase: "Pending"}, false, ago(16*time.Minute)), "False", "Unschedulable", full, ago(16*time.Minute))), timeout, false, false, ""},
		// The node may only be cut off, and the apply still run on it: its lock must not go early.
		{"an apply whose deletion was never confirmed", apply(deleted("Running", ago(time.Hour))), timeout, false, false, ""},
		{"deletion never confirmed", deleted("Running", ago(3*time.Minute)), timeout, true, false, "NodeLost"},
	} {
		t.Run(c.name, func(t *testing.T) {
			exit, done := exitOf(c.pod, c.timeout)
			if done != c.done || exit.NeverRan != c.neverRan || !strings.Contains(exit.Reason, c.reason) {
				t.Errorf("exitOf = %+v, %t; want done %t, never ran %t and a reason with %q", exit, done, c.done, c.neverRan, c.reason)
			}
		})
	}
}

// Wait removes a pod that found no node before it says that the job never ran, so that the pod cannot
// start later. A pod the launcher itself stopped stays a stopped one when its node is gone.
func TestKubernetesWaitOnAPodWithoutANode(t *testing.T) {
	place := func(t *testing.T) (*fakeKube, *Kubernetes, Placement, map[string]any) {
		t.Helper()
		f, d := newKubeDriver(t)
		p, err := d.Place(t.Context(), kubeRequest())
		if err != nil {
			t.Fatal(err)
		}
		return f, d, p, f.objects["/api/v1/namespaces/jobs/pods/"+p.ID]
	}
	wait := func(t *testing.T, d *Kubernetes, p Placement) Exit {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		exit, err := d.Wait(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		return exit
	}
	t.Run("found no node", func(t *testing.T) {
		f, d, p, obj := place(t)
		f.mu.Lock()
		obj["status"] = map[string]any{"phase": "Pending", "conditions": []any{map[string]any{
			"type": "PodScheduled", "status": "False", "reason": "Unschedulable", "message": "no room", "lastTransitionTime": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		}}}
		f.mu.Unlock()
		if exit := wait(t, d, p); !exit.NeverRan || exit.Code != exitCodeUnreported {
			t.Errorf("exit = %+v, want one that never ran", exit)
		}
		if f.get("/api/v1/namespaces/jobs/pods/"+p.ID) != nil {
			t.Error("the pod was left in place and can still start")
		}
	})
	t.Run("gets its node before the delete", func(t *testing.T) {
		f, d, p, obj := place(t)
		f.mu.Lock()
		obj["status"] = map[string]any{"phase": "Pending", "conditions": []any{map[string]any{
			"type": "PodScheduled", "status": "False", "reason": "Unschedulable", "message": "no room", "lastTransitionTime": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		}}}
		f.beforeDelete = func(string) {
			obj["spec"].(map[string]any)["nodeName"] = "node-1"
			obj["metadata"].(map[string]any)["resourceVersion"] = "99999"
		}
		f.mu.Unlock()
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		if exit, err := d.Wait(ctx, p); err == nil {
			t.Errorf("exit = %+v, want the wait to go on for a pod that has a node", exit)
		}
		if f.get("/api/v1/namespaces/jobs/pods/"+p.ID) == nil {
			t.Error("a pod with a node was deleted as one that never ran")
		}
	})
	t.Run("ended while the launcher stopped it", func(t *testing.T) {
		f, d, p, obj := place(t)
		d.mu.Lock()
		d.killed = map[string]bool{p.ID: true}
		d.mu.Unlock()
		f.mu.Lock()
		obj["metadata"].(map[string]any)["deletionTimestamp"] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
		obj["status"] = map[string]any{"phase": "Failed", "containerStatuses": []any{map[string]any{"name": "executor", "state": map[string]any{"terminated": map[string]any{"exitCode": 137, "reason": "OOMKilled"}}}}}
		f.mu.Unlock()
		if exit := wait(t, d, p); exit.Code != 137 {
			t.Errorf("exit = %+v, want the executor's own", exit)
		}
	})
	t.Run("stopped by the launcher", func(t *testing.T) {
		f, d, p, obj := place(t)
		d.mu.Lock()
		d.killed = map[string]bool{p.ID: true}
		d.mu.Unlock()
		f.mu.Lock()
		obj["metadata"].(map[string]any)["deletionTimestamp"] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
		obj["status"] = map[string]any{"phase": "Running"}
		f.mu.Unlock()
		if exit := wait(t, d, p); exit.Code != exitCodeStopped {
			t.Errorf("exit = %+v, want the stopped code", exit)
		}
	})
}
