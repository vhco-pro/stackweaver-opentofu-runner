// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The production launcher with the real Kubernetes driver, on a kind cluster, against a job
// namespace without the hosted ServiceAccount (#1113, D3; AC-10): the API server rejects the job
// pod naming the ServiceAccount, the job is reported failed with that rejection through the
// attempt's job token, and the namespace never holds a job pod.
//
// Gated behind `integration` and SW_KIND_CONTEXT, like the driver's kind tests:
//
//	SW_KIND_CONTEXT=kind-<cluster> go test -tags integration ./internal/launcher/ -run TestHostedIdentity_MissingServiceAccountOnKind

//go:build integration

package launcher

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

const kindLauncherSA = "sw-identity-launcher"

func kindKubectl(t *testing.T, kctx, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "kubectl", append([]string{"--context", kctx}, args...)...) //nolint:gosec // G204: the test's own kubectl arguments
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.Output()
	if err != nil {
		var stderr []byte
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			stderr = ee.Stderr
		}
		t.Fatalf("kubectl %s: %v: %s", strings.Join(args, " "), err, stderr)
	}
	return strings.TrimSpace(string(out))
}

// kindJobNamespace creates a job namespace with the launcher chart's Role bound to a ServiceAccount
// of the test and no other ServiceAccount, and returns it and a Kubernetes client that talks as that
// ServiceAccount. The namespace and everything in it are deleted when the test ends.
func kindJobNamespace(t *testing.T, kctx string) (string, *k8s.Client) {
	t.Helper()
	ns := "sw-identity-" + uuid.NewString()[:8]
	manifest := `apiVersion: v1
kind: Namespace
metadata:
  name: ` + ns + `
  labels:
    stackweaver.io/test: hosted-identity
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: ` + kindLauncherSA + `
  namespace: ` + ns + `
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: ` + kindLauncherSA + `
  namespace: ` + ns + `
rules:
  - apiGroups: [""]
    resources: ["pods", "secrets", "serviceaccounts"]
    verbs: ["get", "list", "create", "patch", "delete"]
  - apiGroups: [""]
    resources: ["pods/log", "configmaps"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: ` + kindLauncherSA + `
  namespace: ` + ns + `
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: ` + kindLauncherSA + `
subjects:
  - kind: ServiceAccount
    name: ` + kindLauncherSA + `
    namespace: ` + ns + `
`
	kindKubectl(t, kctx, manifest, "apply", "-f", "-")
	t.Cleanup(func() {
		out, err := exec.CommandContext(context.Background(), "kubectl", "--context", kctx, "delete", "namespace", ns, "--wait=true", "--timeout=120s").CombinedOutput() //nolint:gosec // G204: the test's own namespace
		if err != nil {
			t.Errorf("removing namespace %s: %v: %s", ns, err, out)
		}
	})

	var cfg struct {
		Clusters []struct {
			Cluster struct {
				Server string `json:"server"`
				CAData string `json:"certificate-authority-data"`
			} `json:"cluster"`
		} `json:"clusters"`
	}
	raw := kindKubectl(t, kctx, "", "config", "view", "--raw", "--minify", "--flatten", "-o", "json")
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil || len(cfg.Clusters) != 1 {
		t.Fatalf("reading the cluster of context %s: %v", kctx, err)
	}
	ca, err := base64.StdEncoding.DecodeString(cfg.Clusters[0].Cluster.CAData)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatalf("the kubeconfig of context %s holds no PEM cluster CA", kctx)
	}
	token := kindKubectl(t, kctx, "", "-n", ns, "create", "token", kindLauncherSA, "--duration=1h")
	client := &k8s.Client{
		Server: cfg.Clusters[0].Cluster.Server,
		HTTP:   &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}},
		Token:  func() (string, error) { return token, nil },
	}
	return ns, client
}

func TestHostedIdentity_MissingServiceAccountOnKind(t *testing.T) {
	kctx := os.Getenv("SW_KIND_CONTEXT")
	if kctx == "" {
		t.Skip("set SW_KIND_CONTEXT to a kind cluster's kubectl context")
	}
	if _, err := exec.LookPath("kubectl"); err != nil {
		t.Fatalf("SW_KIND_CONTEXT=%s needs kubectl on PATH: %v", kctx, err)
	}
	ns, client := kindJobNamespace(t, kctx)
	const hostedSA = "stackweaver-hosted-identity"

	api := newFakeAPI(t, runnercontract.CapabilityJobToken, runnercontract.CapabilityClaimRecovery)
	api.mu.Lock()
	api.identities = map[string]*runnercontract.Identity{"job-kind-no-sa": {
		BindingID: "4f2c1a0e-0000-5000-8000-000000000001", Mechanism: "azure-workload-identity", ServiceAccount: hostedSA,
		Annotations: map[string]string{"azure.workload.identity/client-id": "11111111-2222-3333-4444-555555555555"},
	}}
	api.mu.Unlock()
	d := &driver.Kubernetes{
		Client: client, Namespace: ns, JobImages: map[string]string{"tofu": "platform:1", "ansible": "platform:1"},
		ExecutorPath: "/usr/local/bin/stackweaver-launcher", PollInterval: 500 * time.Millisecond,
	}
	if err := d.Ping(t.Context()); err != nil {
		t.Fatalf("the launcher Role does not let the driver list the job namespace's pods: %v", err)
	}

	// Watch the namespace for any pod while the launcher runs.
	var podsSeen atomic.Int64
	watchCtx, stopWatch := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for watchCtx.Err() == nil {
			out, err := exec.CommandContext(watchCtx, "kubectl", "--context", kctx, "-n", ns, "get", "pods", "-o", "name").Output() //nolint:gosec // G204: the test's own namespace
			if err == nil && strings.TrimSpace(string(out)) != "" {
				podsSeen.Add(1)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()

	l := New(testConfig(api), d)
	l.goos = "linux"
	api.offer(runnercontract.PendingJob{JobID: "job-kind-no-sa", JobType: "ansible_job"})
	runLauncher(t, l)

	deadline := time.Now().Add(60 * time.Second)
	for {
		_, _, failed, _ := api.snapshot()
		if failed["job-kind-no-sa"] != "" {
			break
		}
		if time.Now().After(deadline) {
			stopWatch()
			t.Fatal("timed out waiting for the job to be reported failed")
		}
		time.Sleep(100 * time.Millisecond)
	}
	// One more look after the report, then stop watching.
	time.Sleep(time.Second)
	stopWatch()
	<-watched

	_, _, failed, _ := api.snapshot()
	msg := failed["job-kind-no-sa"]
	if !strings.Contains(msg, hostedSA) || !strings.Contains(strings.ToLower(msg), "serviceaccount") {
		t.Errorf("failure = %q, want the API server's rejection naming the ServiceAccount %s", msg, hostedSA)
	}
	api.mu.Lock()
	by := api.failedBy["job-kind-no-sa"]
	api.mu.Unlock()
	if by != "swj-job-kind-no-sa" {
		t.Errorf("failure reported with %q, want the attempt's job token", by)
	}
	if n := podsSeen.Load(); n != 0 {
		t.Errorf("the job namespace held a pod in %d samples, want none", n)
	}
}
