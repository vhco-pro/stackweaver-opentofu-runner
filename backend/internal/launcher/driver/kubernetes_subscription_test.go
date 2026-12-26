// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job pod's environment, built by the launcher from its own and rendered by the Kubernetes driver,
// carries no Azure subscription (#1600, D3, AC-10): not the launcher's, which belongs to another
// identity, and not the binding's, which only the API gives, with the job's variables. External to the
// package, because the launcher that builds the environment imports the driver.
package driver_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/launcher"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/models"
	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

// recordingCluster accepts every object applied to it and keeps the last body of each path.
type recordingCluster struct {
	mu      sync.Mutex
	applied map[string]string
}

func (c *recordingCluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPatch && r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	c.applied[r.URL.Path] = string(body)
	c.mu.Unlock()
	_, _ = w.Write(body)
}

func TestKubernetesPod_CarriesNoSubscription(t *testing.T) {
	const launchers = "aaaaaaaa-0000-4000-8000-0000000000aa"
	bound := &driver.Identity{
		Mechanism: models.IdentityMechanismAzureWorkloadIdentity, ServiceAccount: "sw-deploy",
		Annotations: map[string]string{"azure.workload.identity/client-id": "11111111-2222-3333-4444-555555555555"},
	}
	for _, tt := range []struct {
		name     string
		kind     string
		identity *driver.Identity
	}{
		{"an Ansible job with an Azure binding", "ansible", bound},
		{"an Ansible job without a binding", "ansible", nil},
		{"an OpenTofu run with an Azure binding", "tofu", bound},
		{"an OpenTofu run without a binding", "tofu", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cluster := &recordingCluster{applied: map[string]string{}}
			srv := httptest.NewServer(cluster)
			t.Cleanup(srv.Close)
			d := &driver.Kubernetes{
				Client:    &k8s.Client{Server: srv.URL, HTTP: srv.Client(), Token: func() (string, error) { return "t", nil }},
				Namespace: "jobs", JobImages: map[string]string{tt.kind: "runner:1"}, ExecutorPath: "/usr/local/bin/runner",
			}
			req := driver.Request{
				JobID: "job-1", Attempt: 1, Kind: tt.kind, Server: "http://api", Token: "swj-1", Identity: tt.identity,
				Env: launcher.ExecutorEnv([]string{"TZ=UTC", "AZURE_SUBSCRIPTION_ID=" + launchers, "ARM_SUBSCRIPTION_ID=" + launchers},
					launcher.ExecutorInvocation{ServerURL: "http://api", JobID: "job-1", Token: "swj-1"}),
			}
			if _, err := d.Place(t.Context(), req); err != nil {
				t.Fatal(err)
			}
			pods := 0
			for path, body := range cluster.applied {
				if strings.Contains(body, launchers) || strings.Contains(body, "SUBSCRIPTION_ID") {
					t.Errorf("%s names a subscription: %s", path, body)
				}
				var pod k8s.Pod
				if !strings.Contains(path, "/pods/") {
					continue
				}
				if err := json.Unmarshal([]byte(body), &pod); err != nil {
					t.Fatal(err)
				}
				pods++
				if got := pod.Spec.ServiceAccountName == "sw-deploy"; got != (tt.identity != nil) {
					t.Errorf("the pod runs as %q, bound %v", pod.Spec.ServiceAccountName, tt.identity != nil)
				}
				// The environment is really the launcher's, so an absent subscription means something.
				if !strings.Contains(body, `"TZ"`) {
					t.Errorf("the pod lost the launcher's base environment: %s", body)
				}
			}
			if pods != 1 {
				t.Errorf("%d pods applied, want 1", pods)
			}
		})
	}
}
