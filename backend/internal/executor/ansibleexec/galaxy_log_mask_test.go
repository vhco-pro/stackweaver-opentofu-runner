// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
)

// The executor logs why a Galaxy install failed for its operator, without the job's secret values.
func TestInstallGalaxyRequirements_LogsNoSecretValues(t *testing.T) {
	stub := newGalaxyStub(t)
	stub.failCollections(t)
	playbookDir := t.TempDir()
	writeRequirements(t, playbookDir, "requirements.yml")
	mask := &outputmask.Mask{}
	mask.Add("stub collection") // stands for a secret in what ansible-galaxy printed

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	logger.Init("")
	_, _, installErr := InstallGalaxyRequirements(t.Context(), &recordingSink{}, GalaxyInstall{
		JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{}, Mask: mask,
	})
	os.Stdout = stdout
	logger.Init("")
	_ = w.Close()
	logged, err := io.ReadAll(r)
	if err != nil || installErr == nil {
		t.Fatalf("reading the log: %v; install error: %v, want one", err, installErr)
	}
	if !strings.Contains(string(logged), "ERROR! *** install failed") || strings.Contains(string(logged), "stub collection") {
		t.Errorf("log = %s", logged)
	}
}

// ansible-galaxy runs with the deployment's proxy, whose password it can print when it fails.
func TestExecute_AFailedGalaxyInstallHoldsNoProxyPassword(t *testing.T) {
	newJobStubs(t)
	stub := newGalaxyStub(t)
	script := "#!/bin/sh\necho \"ERROR! no route through $HTTPS_PROXY\" >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(stub.dir, "ansible-galaxy"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
	cp := &fakeControlPlane{
		artifacts: map[string]any{
			"playbook_path":   "site.yml",
			"playbook_source": map[string]any{"mode": "cached", "commit": "abc1234", "captured_at": time.Now().UTC()},
			"mirror":          map[string]any{"https_proxy": "http://me:proxy-pw-1@proxy.example:3128"}, //nolint:gosec // G101: a made-up value
		},
		snapshot: testSnapshot(t, map[string]string{"site.yml": "- hosts: all\n", "requirements.yml": "---\ncollections: []\n"}),
	}
	if run := runJob(t, cp, Options{}); run.result.Status != "failed" {
		t.Fatalf("result = %+v, want failed", run.result)
	}
	var shown string
	for _, ev := range cp.recorded() {
		shown += ev.Stderr
	}
	if strings.Contains(shown, "proxy-pw-1") || !strings.Contains(shown, "me:***@proxy.example") {
		t.Errorf("events show %q", shown)
	}
}
