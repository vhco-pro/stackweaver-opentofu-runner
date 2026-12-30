// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// A default image of a preparation is the platform's choice (D3): it follows the pull policy of the
// job images and is pulled with the launcher's own credential, its job runs as a job in a run image
// does, and a pull that fails refuses only this job.
func TestContainerPlacesAPlatformImage(t *testing.T) {
	const platform, job = "mirror.example.test/library/node:26-alpine", "registry.example.test/platform/job:1"
	request := Request{JobID: "wi-1", Attempt: 1, Kind: "tofu", Image: platform, RunImage: true, PlatformImage: true}
	driver := func(t *testing.T, s *scriptedEngine, policy PullPolicy) *Container {
		d := scriptedDriver(t, s)
		d.Hosted, d.JobImagePull = true, policy
		d.JobImages = map[string]string{"tofu": job}
		d.Auth = RegistryCredentials{"mirror.example.test": {Username: "launcher", Password: "p"}}
		return d
	}
	pulls := func(s *scriptedEngine) []string {
		var out []string
		for _, call := range s.calls {
			if strings.HasPrefix(call, "PULL ") {
				out = append(out, call)
			}
		}
		return out
	}

	s := &scriptedEngine{}
	_, err := driver(t, s, PullAlways).Place(t.Context(), request)
	if err != nil && len(s.created) == 0 {
		t.Fatalf("Place: %v", err)
	}
	if !slices.Contains(pulls(s), "PULL "+platform+" with a credential") {
		t.Errorf("pulled %v, want the platform image with the launcher's credential", pulls(s))
	}
	if last := s.created[len(s.created)-1]; last.Image != platform || last.User != "1001:1001" {
		t.Errorf("the job was created from %s as %q", last.Image, last.User)
	}

	// Present on the engine and the policy missing: a hosted launcher does not pull it again.
	s = &scriptedEngine{}
	_, _ = driver(t, s, PullMissing).Place(t.Context(), request)
	if len(pulls(s)) != 0 {
		t.Errorf("pulled %v although the images are on the engine", pulls(s))
	}

	s = &scriptedEngine{refuse: map[string]bool{"PULL " + platform + " with a credential": true}}
	_, err = driver(t, s, PullAlways).Place(t.Context(), request)
	var refused *JobError
	var unavailable *UnavailableError
	if !errors.As(err, &refused) || errors.As(err, &unavailable) || !strings.Contains(refused.Public, platform) {
		t.Errorf("a refused pull is %v (%T), want a refusal of this job that names the image", err, err)
	}
}
