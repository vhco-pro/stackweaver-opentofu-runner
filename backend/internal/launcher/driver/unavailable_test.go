// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"

	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

// What the cluster refuses every job for makes the launcher unavailable; what it refuses one pod
// for does not, because a job's author could otherwise hold the launcher back.
func TestClusterRefusalsAreToldApart(t *testing.T) {
	noAnswer := &url.Error{Op: "Patch", URL: "https://cluster", Err: errors.New("connection refused")}
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"no answer":      {noAnswer, true},
		"launcher stops": {&url.Error{Op: "Patch", URL: "https://cluster", Err: context.Canceled}, false},
		"no namespace":   {k8s.ErrNotFound, true},
		"quota":          {&k8s.StatusError{Code: 403, Message: `pods "sw-job-1" is forbidden: exceeded quota: jobs, requested: pods=1`}, true},
		"role":           {&k8s.StatusError{Code: 403, Message: `pods "sw-job-1" is forbidden: User "x" cannot patch resource "pods" in API group "" in the namespace "jobs"`}, true},
		"broken webhook": {&k8s.StatusError{Code: 500, Message: "failed calling webhook"}, true},
		"policy denial":  {&k8s.StatusError{Code: 403, Message: `admission webhook "policy" denied the request: image registry not allowed`}, false},
		"invalid pod":    {&k8s.StatusError{Code: 422, Message: "invalid image name"}, false},
	} {
		if got := clusterRefuses(fmt.Errorf("creating the job pod: %w", c.err), true); got != c.want {
			t.Errorf("%s: unavailable = %t, want %t", name, got, c.want)
		}
	}
	// A webhook that verifies images fails for the registry a job names.
	if clusterRefuses(&k8s.StatusError{Code: 500, Message: "failed calling webhook"}, false) {
		t.Error("a 5xx for a run image counts as the cluster's failure")
	}
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"no answer":   {noAnswer, true},
		"engine 500":  {&APIError{Code: 500, Message: "no space left on device"}, true},
		"bad request": {&APIError{Code: 400, Message: "invalid reference format"}, false},
	} {
		if got := engineFailed(fmt.Errorf("creating the job container: %w", c.err)); got != c.want {
			t.Errorf("%s: unavailable = %t, want %t", name, got, c.want)
		}
	}
}
