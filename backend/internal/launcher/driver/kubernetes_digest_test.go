// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"context"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
)

// The kubelet pulls a job pod's image, so its digest is known only from the pod's status once the
// executor container exists (#933, D4, AC27, AC77): a pulled image reports its repository digest
// (`<repo>@sha256:...`), a node-loaded one its image id (`sha256:...`), and a container still
// waiting for its image none.
func TestKubernetesImageDigestComesFromTheExecutorsStatus(t *testing.T) {
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name    string
		imageID string
		want    string
	}{
		{"pulled from a registry", "sw-e2e-registry:5000/stackweaver-runner-private@" + digest, digest},
		{"a docker-pullable reference", "docker-pullable://registry.example.test/tofu@" + digest, digest},
		{"loaded onto the node", digest, digest},
		{"not pulled yet", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, d := newKubeDriver(t)
			p, err := d.Place(t.Context(), kubeRequest())
			if err != nil {
				t.Fatal(err)
			}
			obj := f.get("/api/v1/namespaces/jobs/pods/" + p.ID)
			f.mu.Lock()
			obj["status"] = map[string]any{"phase": "Running", "containerStatuses": []any{
				map[string]any{"name": "sidecar", "imageID": "sha256:" + "f"},
				map[string]any{"name": "executor", "imageID": tc.imageID},
			}}
			f.mu.Unlock()
			got, err := d.ImageDigest(t.Context(), p)
			if err != nil || got != tc.want {
				t.Errorf("ImageDigest = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestKubernetesReportsImagePullReasons(t *testing.T) {
	for _, tc := range []struct{ waiting, message, reason string }{
		{"ErrImagePull", "manifest unknown", "not found"},
		{"ImagePullBackOff", "authorization failed: 401 Unauthorized", "access refused"},
		{"ErrImagePull", "dial tcp: i/o timeout", "registry not reachable"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			f, d := newKubeDriver(t)
			req := kubeRequest()
			req.Image = "registry.example.test/team/runner:1"
			p, err := d.Place(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			path := "/api/v1/namespaces/jobs/pods/" + p.ID
			setStatus := func(status map[string]any) {
				f.mu.Lock()
				defer f.mu.Unlock()
				f.objects[path]["status"] = map[string]any{"containerStatuses": []any{status}}
			}
			setStatus(map[string]any{"name": "executor", "state": map[string]any{
				"waiting": map[string]any{"reason": tc.waiting, "message": tc.message + " private-registry-response"},
			}})
			reporter, ok := any(d).(interface {
				ImageStatus(context.Context, Placement) (string, models.ImagePull, error)
			})
			if !ok {
				t.Fatal("the driver has no pending image pull report")
			}
			digest, pull, err := reporter.ImageStatus(t.Context(), p)
			if want := "Pulling image " + req.Image + ": " + tc.reason; err != nil || digest != "" || pull.Message(true) != want {
				t.Errorf("image status = %q, %q, %v; want %q", digest, pull, err, want)
			}
			setStatus(map[string]any{"name": "executor", "imageID": "sha256:recovered"})
			digest, pull, err = reporter.ImageStatus(t.Context(), p)
			if err != nil || digest != "sha256:recovered" || pull.Reason != "" {
				t.Errorf("image status after recovery = %q, %q, %v", digest, pull, err)
			}
		})
	}
}

func TestKubernetesReportsAnImageStillPendingAfterStartup(t *testing.T) {
	for _, waiting := range []string{"ContainerCreating", "PodInitializing"} {
		t.Run(waiting, func(t *testing.T) {
			f, d := newKubeDriver(t)
			req := kubeRequest()
			p, err := d.Place(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			image := d.JobImages[req.Kind]
			path := "/api/v1/namespaces/jobs/pods/" + p.ID
			setStatus := func(age time.Duration, sandboxReady bool, reason, imageID string) {
				f.mu.Lock()
				defer f.mu.Unlock()
				scheduled := time.Now().Add(-age).Format(time.RFC3339)
				conditions := []any{map[string]any{"type": "PodScheduled", "status": "True", "lastTransitionTime": scheduled}}
				if sandboxReady {
					conditions = append(conditions, map[string]any{"type": "PodReadyToStartContainers", "status": "True", "lastTransitionTime": scheduled})
				}
				f.objects[path]["status"] = map[string]any{"phase": "Pending", "conditions": conditions, "containerStatuses": []any{
					map[string]any{"name": "executor", "imageID": imageID, "state": map[string]any{"waiting": map[string]any{"reason": reason}}},
				}}
			}
			for _, step := range []struct {
				age           time.Duration
				sandboxReady  bool
				imageID, want string
			}{
				{31 * time.Second, false, "", ""},
				{25 * time.Second, true, "", ""},
				{31 * time.Second, true, "", "image not ready"},
				{32 * time.Second, true, "sha256:recovered", ""},
			} {
				setStatus(step.age, step.sandboxReady, waiting, step.imageID)
				digest, pull, err := d.ImageStatus(t.Context(), p)
				if err != nil || digest != step.imageID || pull.Reason != step.want || step.want != "" && pull.Image != image {
					t.Errorf("image status at %+v = %q, %+v, %v", step, digest, pull, err)
				}
			}
		})
	}
}

func TestKubernetesRestoredPullReasonSurvivesOnlyForTheSameImage(t *testing.T) {
	f, d := newKubeDriver(t)
	req := kubeRequest()
	req.Image = "registry.example.test/team/runner:1"
	p, err := d.Place(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	saved := models.ImagePull{Image: req.Image, Reason: "access refused"}
	path := "/api/v1/namespaces/jobs/pods/" + p.ID
	setBackoff := func(age time.Duration) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.objects[path]["status"] = map[string]any{
			"phase": "Pending",
			"conditions": []any{map[string]any{
				"type": "PodScheduled", "status": "True", "lastTransitionTime": time.Now().Add(-age).Format(time.RFC3339),
			}},
			"containerStatuses": []any{
				map[string]any{"name": "executor", "state": map[string]any{"waiting": map[string]any{"reason": "ImagePullBackOff", "message": "Back-off pulling image"}}},
			},
		}
	}
	setBackoff(time.Minute)
	for _, tc := range []struct {
		image, reason string
	}{
		{req.Image, "access refused"},
		{"registry.example.test/team/other:1", "pull failed"},
	} {
		list, err := d.List(t.Context(), map[string]string{LabelJob: req.JobID})
		if err != nil || len(list) != 1 || list[0].Ended {
			t.Fatalf("listing the recovered pod: %v, %v", list, err)
		}
		p := &list[0]
		p.RestoreImagePull(models.ImagePull{Image: tc.image, Reason: saved.Reason})
		_, pull, err := d.ImageStatus(t.Context(), *p)
		if err != nil || pull.Image != req.Image || pull.Reason != tc.reason {
			t.Errorf("image status with saved reason for %s = %+v, %v, want %q", tc.image, pull, err, tc.reason)
		}
	}
	// The expired pod takes the same path even if its first read since recovery is by Wait.
	setBackoff(d.placementTimeout() + time.Second)
	list, err := d.List(t.Context(), map[string]string{LabelJob: req.JobID})
	if err != nil || len(list) != 1 || !list[0].Ended {
		t.Fatalf("listing the expired pod: %v, %v", list, err)
	}
	list[0].RestoreImagePull(saved)
	exit, err := d.Wait(t.Context(), list[0])
	if err != nil || exit.ImagePull != saved {
		t.Errorf("waiting on the expired pod = %+v, %v, want %+v", exit, err, saved)
	}
}
