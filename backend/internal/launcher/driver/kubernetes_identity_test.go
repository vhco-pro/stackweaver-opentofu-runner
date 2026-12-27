// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/launcher"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

// submittedPod is the pod the cluster receives for one job from a launcher whose environment is env:
// read, built and placed as the launcher does it. It is the pod as sent, indented.
func submittedPod(t *testing.T, env map[string]string) []byte {
	t.Helper()
	cluster := &recordingCluster{applied: map[string]string{}}
	srv := httptest.NewServer(cluster)
	t.Cleanup(srv.Close)
	driver.UseCluster(t, &k8s.Client{Server: srv.URL, HTTP: srv.Client(), Token: func() (string, error) { return "t", nil }}, "jobs")

	full := map[string]string{
		launcher.EnvServer: "http://192.0.2.1", launcher.EnvToken: "swa-agent", launcher.EnvPoolID: "pool-1",
		launcher.EnvDriver: driver.NameKubernetes, launcher.EnvTofuImage: "tofu:1", launcher.EnvAnsibleImage: "ansible:1",
		launcher.EnvManageNetPolicy: "false", launcher.EnvCacheDir: "off",
	}
	maps.Copy(full, env)
	getenv := func(name string) string { return full[name] }
	cfg, err := launcher.ConfigFromEnv(launcher.Binary{}, getenv)
	if err != nil {
		t.Fatal(err)
	}
	d, err := launcher.DriverFromEnv(t.Context(), launcher.Binary{}, cfg, getenv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Place(t.Context(), driver.Request{
		JobID: "job-1", Attempt: 1, Kind: launcher.EngineAnsible, Server: "http://192.0.2.1", Token: "swj-1",
		Env: []string{"TZ=UTC"},
	}); err != nil {
		t.Fatal(err)
	}
	var pods []string
	for path, body := range cluster.applied {
		if strings.Contains(path, "/pods/") {
			pods = append(pods, body)
		}
	}
	if len(pods) != 1 {
		t.Fatalf("%d pods submitted, want 1", len(pods))
	}
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(pods[0]), "", "  "); err != nil {
		t.Fatal(err)
	}
	return append(bytes.TrimSpace(out.Bytes()), '\n')
}

// RUNNER_JOB_IDENTITY=assigned reaches the pod the cluster receives: it asks for no user, group or
// fsGroup, and gives the job its passwd record in the platform's own image.
func TestKubernetesSubmitsAPodWithoutAUserWhereThePlatformAssignsOne(t *testing.T) {
	var pod k8s.Pod
	if err := json.Unmarshal(submittedPod(t, map[string]string{launcher.EnvJobIdentity: "assigned"}), &pod); err != nil {
		t.Fatal(err)
	}
	if sc := pod.Spec.SecurityContext; sc == nil || sc.RunAsUser != nil || sc.RunAsGroup != nil || sc.FSGroup != nil {
		t.Errorf("pod security context = %+v, want one without a user, group or fsGroup", sc)
	}
	if inits := pod.Spec.InitContainers; len(inits) != 1 || inits[0].Name != k8s.UserEntryContainer || inits[0].Image != "ansible:1" {
		t.Errorf("init containers = %+v, want the user entry in the job image", inits)
	}
	mounted := false
	for _, m := range pod.Spec.Containers[0].VolumeMounts {
		mounted = mounted || m.MountPath == "/etc/passwd" && m.ReadOnly
	}
	if !mounted {
		t.Errorf("job container mounts = %+v, want the user entry read-only over /etc/passwd", pod.Spec.Containers[0].VolumeMounts)
	}
}

// Without the setting, and with it at its default, the cluster receives the pod it received before
// the setting existed. testdata/submitted-*.json was recorded from a launcher without it.
func TestKubernetesSubmitsTheSamePodWithoutAJobIdentity(t *testing.T) {
	for golden, env := range map[string]map[string]string{
		"submitted-job-user.json":    {launcher.EnvJobUID: "1001"},
		"submitted-no-job-user.json": {},
	} {
		want, err := os.ReadFile(filepath.Join("testdata", golden)) //nolint:gosec // G304: this test's own golden file
		if err != nil {
			t.Fatal(err)
		}
		for _, identity := range []string{"", "fixed"} {
			t.Run(golden+"/"+identity, func(t *testing.T) {
				with := map[string]string{launcher.EnvJobIdentity: identity}
				maps.Copy(with, env)
				if got := submittedPod(t, with); !bytes.Equal(got, want) {
					t.Errorf("the submitted pod differs from testdata/%s:\n%s", golden, got)
				}
			})
		}
	}
}
