// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

// The retained recovery volume needs a user known before the pod starts. A launcher configured for
// it and for a user the cluster assigns does not start; were a driver ever built with both, it
// refuses the apply and submits nothing, rather than placing it without its retention.
func TestAssignedUserNeverPlacesAnApplyWithoutItsRetention(t *testing.T) {
	for _, runType := range []string{"apply", "apply-destroy"} {
		for name, uid := range map[string]int64{"no job user": 0, "a job user left over": 1001} {
			t.Run(runType+"/"+name, func(t *testing.T) {
				var asked atomic.Int64
				cluster := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					asked.Add(1)
					w.WriteHeader(http.StatusNotFound)
				}))
				t.Cleanup(cluster.Close)
				_, d := newKubeDriver(t)
				d.Client = &k8s.Client{Server: cluster.URL, HTTP: cluster.Client()}
				d.JobImages = sameJobImage("runner@sha256:" + sha256Hex)
				d.UserAssigned, d.RunAsUser = true, uid
				d.recovery = &kubernetesRecovery{
					pool:   k8s.RetainedPool{Client: d.Client, Namespace: "ledger", Name: "ledger", UID: "ledger-uid"},
					policy: k8s.RecoveryPodPolicy{AppArmorProfile: "recovery", RuntimeClass: "recovery", NodeLabels: map[string]string{"recovery": "yes"}},
				}
				req := kubeRequest()
				req.RunType = runType
				if _, err := d.Place(t.Context(), req); !errors.Is(err, k8s.ErrUnqualifiedRecovery) {
					t.Errorf("Place = %v, want %v", err, k8s.ErrUnqualifiedRecovery)
				}
				if n := asked.Load(); n != 0 {
					t.Errorf("the refused apply sent the cluster %d requests, want none: no pod and no reserved volume", n)
				}
			})
		}
	}
}

const sha256Hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
