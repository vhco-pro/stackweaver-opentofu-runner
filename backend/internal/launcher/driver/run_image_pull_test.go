// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"slices"
	"strings"
	"testing"
)

// A hosted launcher's engine or node is shared by the organizations it serves, so there a run
// image is pulled with the job's own credential on every job, whatever the policy says about an
// image that is already present. Never stays never: such a launcher pulls nothing, and every image
// on its engine is one its operator put there. A launcher of an agent pool serves one organization
// and keeps its policy.
func TestRunImagePull(t *testing.T) {
	for _, tc := range []struct {
		policy PullPolicy
		hosted bool
		want   PullPolicy
	}{
		{PullAlways, true, PullAlways},
		{PullMissing, true, PullAlways},
		{"", true, PullAlways},
		{PullNever, true, PullNever},
		{PullAlways, false, PullAlways},
		{PullMissing, false, PullMissing},
		{"", false, ""},
		{PullNever, false, PullNever},
	} {
		if got := RunImagePull(tc.policy, tc.hosted); got != tc.want {
			t.Errorf("RunImagePull(%q, hosted %t) = %q, want %q", tc.policy, tc.hosted, got, tc.want)
		}
	}
}

// With the policy missing and the image on the engine, a hosted launcher still pulls a run image
// with the job's credential and refuses the job when the pull is refused; it does not run the copy
// the engine holds. Its own job image, and a run image on an agent pool's launcher, are not pulled.
func TestHostedLauncherPullsARunImageThatIsPresent(t *testing.T) {
	const run, job = "registry.example.test/acme/tools:1", "registry.example.test/platform/job:1"
	auth := &RegistryAuth{Username: "u", Password: "p"}
	pulled := func(s *scriptedEngine) []string {
		var out []string
		for _, call := range s.calls {
			if strings.HasPrefix(call, "PULL ") {
				out = append(out, call)
			}
		}
		return out
	}

	s := &scriptedEngine{}
	d := scriptedDriver(t, s)
	d.Hosted, d.JobImagePull = true, PullMissing
	if _, err := d.ensureRunImage(t.Context(), run, auth, false); err != nil {
		t.Fatalf("ensureRunImage: %v", err)
	}
	if got := pulled(s); !slices.Equal(got, []string{"PULL registry.example.test/acme/tools:1 with a credential"}) {
		t.Errorf("a hosted launcher pulled %v, want the run image with the job's credential", got)
	}
	if _, err := d.ensureImage(t.Context(), job, d.JobImagePull, nil, true); err != nil || len(pulled(s)) != 1 {
		t.Errorf("the launcher's own job image was pulled although it is present: %v, %v", pulled(s), err)
	}

	// A refused pull refuses the job, with a reason that says what a hosted launcher needs.
	s = &scriptedEngine{refuse: map[string]bool{"PULL registry.example.test/acme/tools:1": true}}
	d = scriptedDriver(t, s)
	d.Hosted, d.JobImagePull = true, PullMissing
	_, err := d.ensureRunImage(t.Context(), run, nil, false)
	if err == nil {
		t.Fatal("a run image whose pull was refused ran from the engine's copy")
	}
	if reason := runImageRefusal(run, d.Hosted, d.JobImagePull); !strings.Contains(reason, run) || !strings.Contains(reason, "before every job") || !strings.Contains(reason, "RUNNER_JOB_IMAGE_PULL=never") {
		t.Errorf("the refusal %q does not say that the image is pulled before every job and how an engine without registry access is set up", reason)
	}

	// A launcher of an agent pool keeps the policy.
	s = &scriptedEngine{}
	d = scriptedDriver(t, s)
	d.JobImagePull = PullMissing
	if _, err := d.ensureRunImage(t.Context(), run, auth, false); err != nil || len(pulled(s)) != 0 {
		t.Errorf("an agent pool's launcher pulled %v (%v), want the image it holds", pulled(s), err)
	}
	if reason := runImageRefusal(run, false, PullMissing); strings.Contains(reason, "before every job") {
		t.Errorf("an agent pool's refusal %q speaks of a pull before every job", reason)
	}
}
