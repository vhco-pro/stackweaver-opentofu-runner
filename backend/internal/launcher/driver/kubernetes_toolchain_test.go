// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"slices"
	"testing"
)

// A preparation's default image and toolchain are pulled as the job image is, with the launcher's
// credential: one Secret for the job with an entry for each repository (D3, AC-10).
func TestKubernetesPreparationPullSecret(t *testing.T) {
	f, d := newKubeDriver(t)
	d.JobImages = map[string]string{"tofu": privateJobImage}
	d.Auth = RegistryCredentials{"ghcr.io": {Registry: "ghcr.io", Username: "launcher", Password: "s3cret"}}
	d.JobImagePull = PullMissing

	req := kubeRequest()
	req.Image, req.RunImage, req.PlatformImage = "ghcr.io/mirror/python@sha256:a", true, true
	req.Toolchain = "ghcr.io/mirror/node@sha256:b"
	p, err := d.Place(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	name := p.ID + "-job-image-pull"
	auths := dockerConfigAuths(t, f.get("/api/v1/namespaces/jobs/secrets/"+name))
	for _, repository := range []string{"ghcr.io/vhco-pro/stackweaver-opentofu-runner", "ghcr.io/mirror/python", "ghcr.io/mirror/node"} {
		if auths[repository]["username"] != "launcher" {
			t.Errorf("no entry for %s in %v", repository, auths)
		}
	}
	if len(auths) != 3 {
		t.Errorf("auths = %v, want the three platform images alone", auths)
	}
	if names := pullSecretNames(t, f, p.ID); !slices.Equal(names, []string{name}) {
		t.Errorf("the pod lists %v", names)
	}
	spec := f.get("/api/v1/namespaces/jobs/pods/" + p.ID)["spec"].(map[string]any)
	if user := spec["securityContext"].(map[string]any)["runAsUser"]; user != float64(1001) {
		t.Errorf("the pod runs as %v, want 1001 for an official image", user)
	}
	for _, c := range spec["containers"].([]any) {
		if policy := c.(map[string]any)["imagePullPolicy"]; policy != "IfNotPresent" {
			t.Errorf("the job container pulls %v, want the job images' policy", policy)
		}
	}
}
