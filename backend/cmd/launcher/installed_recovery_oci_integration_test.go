// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux && integration

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestInstalledOCIRecoveryScope(t *testing.T) {
	path := os.Getenv(ociRecoveryEnv)
	if path == "" {
		t.Skip("requires a provisioned OCI recovery fixture")
	}
	_, closeStore, err := waitForOCIRecovery(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeStore()
	t.Cleanup(func() { executor.SetAuxiliaryCommandEntry("") })
	raw, err := readProtectedOCIFile(path, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	var cfg ociRecoveryConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	testInstalledOCIRecoveryScope(t, cfg, "")
}

func TestInstalledCSIPoolScope(t *testing.T) {
	path := os.Getenv(ociRecoveryEnv)
	if os.Getenv("STACKWEAVER_TEST_CSI_POOL") == "" {
		t.Skip("requires an installed in-process CSI pool")
	}
	supervisor, closeStore, err := waitForOCIRecovery(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeStore()
	t.Cleanup(func() { executor.SetAuxiliaryCommandEntry("") })
	pool, ok := supervisor.(*csiRecoveryPool)
	if !ok || len(pool.volumes) != 2 {
		t.Fatal("expected the two sealed CSI slots")
	}
	input, err := readProtectedOCIFile(path, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Pool csiPoolConfig `json:"pool"`
	}
	if err := decodeProtectedOCIDocument(input, &document); err != nil {
		t.Fatal(err)
	}
	mounts := make(map[string]ociRecoveryConfig)
	for name, cfg := range document.Pool.Slots {
		other := "slot-00"
		if name == other {
			other = "slot-01"
		}
		mounts[name] = document.Pool.Slots[other]
		if err := os.WriteFile(filepath.Join(cfg.WorkRoot, "private-sibling-canary"), []byte("synthetic fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, cfg := range document.Pool.Slots {
		allocated, err := pool.allocator.Reserve(t.Context(), "fixture-"+name, 1, []runnercontract.CSIVolumeIdentity{*cfg.CSIVolume}, pool.trust)
		if err != nil || allocated.Volume != *cfg.CSIVolume {
			t.Fatalf("reserve the exact pool slot %s: %v", name, err)
		}
		t.Run(name, func(t *testing.T) {
			testInstalledOCIRecoveryScope(t, cfg, filepath.Join(mounts[name].WorkRoot, "private-sibling-canary"))
		})
	}
	if _, err := pool.allocator.Reserve(t.Context(), "exhausted-fixture", 1, pool.volumes, pool.trust); err == nil {
		t.Fatal("an unsettled pool slot was assigned twice")
	}
}

func testInstalledOCIRecoveryScope(t *testing.T, cfg ociRecoveryConfig, siblingCanary string) {
	t.Helper()
	if cfg.Driver == driver.NameInProcess {
		aux := executor.AuxiliaryCommand(t.Context(), "/bin/sh", "-ec",
			`if (cat "$1" > /dev/null) 2>/dev/null; then echo 'auxiliary can read the authority key'; exit 11; fi
			  if (umask 077; : > "$2"/auxiliary-canary) 2>/dev/null; then echo 'auxiliary can write the vault'; exit 12; fi
			  printf 'the confined auxiliary command succeeded\n'`,
			"sh", cfg.AuthoritySeed, cfg.RetainedRoot)
		aux.Env = []string{"PATH=/usr/bin:/bin"}
		if output, err := aux.CombinedOutput(); err != nil || !bytes.Contains(output, []byte("the confined auxiliary command succeeded")) {
			t.Fatalf("installed in-process auxiliary isolation: %v\n%s", err, output)
		}
	}
	scopeConfig := retention.OCIScopeConfig{
		DelegatedGroup: cfg.DelegatedGroup, Membership: cfg.Membership, OriginalBoot: cfg.OriginalBoot,
		EntryPath: cfg.EntryPath, EntrySHA256: cfg.EntrySHA256, EnginePath: cfg.Engine, EngineSHA256: cfg.EngineSHA256,
		Policy: cfg.ProcessPolicy,
	}
	scope, err := retention.OpenOCIScope(scopeConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer scope.Close()
	working, err := os.MkdirTemp(cfg.WorkRoot, "oci-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	data := `resource "terraform_data" "fixture" {
  input = "guarded OCI fixture"
  provisioner "local-exec" {
    command = "if (printf invalid > terraform.tfstate) 2>/dev/null; then exit 13; fi"
  }
}`
	if siblingCanary != "" {
		if clean := filepath.Clean(siblingCanary); clean != siblingCanary || !strings.HasPrefix(clean, csiPoolMount+"/") {
			t.Fatal("invalid installed sibling probe")
		}
		data = strings.Replace(data, "exit 13; fi", "exit 13; fi; if (cat "+siblingCanary+" > /dev/null) 2>/dev/null; then exit 14; fi", 1)
	}
	if err := os.WriteFile(filepath.Join(working, "main.tf"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	environment := []string{"PATH=/usr/bin:/bin", "HOME=" + working, "TF_IN_AUTOMATION=1"}
	var output bytes.Buffer
	if err := scope.Init(t.Context(), working, environment, false, &output, &output); err != nil {
		t.Fatalf("installed init: %v\n%s", err, output.String())
	}
	buildPlan := func(args ...string) {
		prefix := []string{
			"recovery-scope-entry", cfg.DelegatedGroup, cfg.Membership, cfg.OriginalBoot, cfg.Engine, cfg.EngineSHA256,
			"plan", "-input=false", "-no-color",
		}
		cmd := exec.CommandContext(t.Context(), cfg.EntryPath, append(prefix, args...)...) //nolint:gosec // the installed scope verifies the exact binary and runtime identity
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = working, environment, &output, &output
		if err := cmd.Run(); err != nil {
			t.Fatalf("installed plan: %v\n%s", err, output.String())
		}
	}
	buildPlan("-out=apply.plan")
	if err := scope.Run(t.Context(), working, []string{"apply", "-input=false", "apply.plan"}, environment, &output, &output); err != nil {
		t.Fatalf("installed apply: %v\n%s", err, output.String())
	}
	initial, err := os.ReadFile(filepath.Join(working, "terraform.tfstate"))
	if err != nil || !bytes.Contains(initial, []byte("guarded OCI fixture")) {
		t.Fatalf("the state after guarded apply is unusable: %v", err)
	}
	buildPlan("-destroy", "-out=destroy.plan")
	second, err := retention.OpenOCIScope(scopeConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := second.Run(t.Context(), working, []string{"apply", "-input=false", "destroy.plan"}, environment, &output, &output); err != nil {
		t.Fatalf("installed destroy: %v\n%s", err, output.String())
	}
	if err := second.Isolate(t.Context()); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(filepath.Join(working, "terraform.tfstate.backup"))
	if err != nil || !json.Valid(backup) {
		t.Fatalf("installed backup was lost: %v", err)
	}
	after, err := os.Open(filepath.Join(working, "terraform.tfstate"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = after.Close() }()
	current, err := io.ReadAll(after)
	if err != nil || bytes.Contains(current, []byte("guarded OCI fixture")) {
		t.Fatalf("installed destroy did not clear the resource: %v", err)
	}
	t.Logf("real apply and destroy produced %d state and %d backup bytes under the exact private OCI scope", len(current), len(backup))
}
