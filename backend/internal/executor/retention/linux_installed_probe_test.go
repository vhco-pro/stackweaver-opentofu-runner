// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux && integration

package retention

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestInstalledNativeEncryptedRetention(t *testing.T) {
	root, engine, profile := os.Getenv("TEST_RETENTION_ROOT"), os.Getenv("TEST_RETENTION_TOFU"), os.Getenv("TEST_RETENTION_PROFILE")
	if root == "" || engine == "" || profile == "" {
		t.Skip("requires the isolated installed retention fixture")
	}
	const engineUID = 51498
	t.Setenv("HOME", root)
	ctx := t.Context()
	work := filepath.Join(root, "work")
	vault := filepath.Join(root, "vault")
	if err := os.Chown(work, engineUID, engineUID); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Open(engine)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, binary); err != nil {
		t.Fatal(err)
	}
	if err := binary.Close(); err != nil {
		t.Fatal(err)
	}
	group, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || !bytes.HasPrefix(group, []byte("0::/")) {
		t.Fatalf("read delegated service cgroup: %v", err)
	}
	volume := EncryptedMount{LUKSUUID: os.Getenv("TEST_RETENTION_LUKS"), KeyID: "test-offline-key"}
	catalogue := &fixtureCatalog{}
	budget := Budget{Scopes: 1, Bytes: 5 * MaxSnapshotBytes}
	store, err := Open(vault, volume, catalogue, budget)
	if err != nil {
		t.Fatal(err)
	}
	original := fixturePlacement()
	boot, err := LinuxBootID()
	if err != nil {
		t.Fatal(err)
	}
	scopeName := "state-" + original.HoldID.String()
	runtime, err := json.Marshal(runnercontract.MutationRuntimeIdentity{BootID: boot, ScopeID: scopeName})
	if err != nil {
		t.Fatal(err)
	}
	original.Original.RuntimeIdentity = string(runtime)
	reservation, err := store.Reserve(ctx, original, "native-fixture")
	if err != nil {
		t.Fatal(err)
	}
	cgroup := filepath.Join("/sys/fs/cgroup", strings.TrimSpace(string(group[3:])))
	scope, err := OpenLinuxScope(LinuxScopeConfig{
		DelegatedCgroup: cgroup, Scope: scopeName, EnginePath: engine, EngineSHA256: hex.EncodeToString(hash.Sum(nil)),
		EngineUID: engineUID, EngineGID: engineUID,
		Policy: installedFixturePolicy(profile),
	})
	if err != nil {
		t.Fatal(err)
	}
	config := `terraform {
  backend "local" {}
}
resource "terraform_data" "fixture" {
  input = "native retention fixture"
  provisioner "local-exec" {
    command = "if (printf invalid > terraform.tfstate) 2>/dev/null; then exit 13; fi; printf permitted > ordinary.txt"
  }
}`
	configPath := filepath.Join(work, "test.tf")
	if err := os.WriteFile(configPath, []byte(config), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(configPath, engineUID, engineUID); err != nil {
		t.Fatal(err)
	}
	environment := []string{"HOME=" + work, "PATH=/usr/bin:/bin", "TF_IN_AUTOMATION=1"}
	var output bytes.Buffer
	if err := scope.Init(ctx, work, environment, false, &output, &output); err != nil {
		t.Fatalf("installed init: %v\n%s", err, output.String())
	}
	if err := scope.command(ctx, work, []string{"plan", "-input=false", "-out=apply.plan"}, environment, &output, &output); err != nil {
		t.Fatalf("installed plan: %v\n%s", err, output.String())
	}
	if err := scope.Run(ctx, work, []string{"apply", "-input=false", "apply.plan"}, environment, &output, &output); err != nil {
		t.Fatalf("installed apply: %v\n%s", err, output.String())
	}
	marker, err := os.ReadFile(filepath.Join(work, "ordinary.txt"))
	if err != nil || string(marker) != "permitted" {
		t.Fatalf("restricted descendant did not complete its ordinary write: %v", err)
	}
	stateBytes, err := os.ReadFile(filepath.Join(work, "terraform.tfstate"))
	if err != nil || !json.Valid(stateBytes) {
		t.Fatalf("read exact retained state source: %v", err)
	}
	captured, err := store.Capture(ctx, reservation, Normal, bytes.NewReader(stateBytes))
	if err != nil || captured.SHA256 != fmtDigest(stateBytes) {
		t.Fatalf("capture installed state: %v", err)
	}
	if err := scope.Isolate(ctx); err != nil {
		t.Fatal(err)
	}
	scope.Close()
	if err := VerifyOriginalLinuxScope(cgroup, scopeName, boot); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(work); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(vault, volume, catalogue, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	var restored bytes.Buffer
	if err := reopened.CopyVerified(ctx, reservation, captured, &restored); err != nil || !bytes.Equal(stateBytes, restored.Bytes()) {
		t.Fatalf("restore exact state after worker directory removal: %v", err)
	}
	t.Logf("verified encrypted retention, installed descendant denial, and exact original cgroup isolation for %d bytes", captured.SizeBytes)
	key, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	disposition, err := json.Marshal(DisposalAuthorization{
		Reservation: reservation, Disposition: "state-settled", DecisionID: "test-exact-settlement", DecidedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	approved := SignedDisposalAuthorization{Evidence: disposition, Signature: ed25519.Sign(signer, append([]byte(DisposalDomain), disposition...))}
	verify := func(r Reservation) error {
		if r.ID != reservation.ID {
			return ErrIsolationUnconfirmed
		}
		return VerifyOriginalLinuxScope(cgroup, scopeName, boot)
	}
	final, err := reopened.Dispose(ctx, approved, key, verify, nil)
	if err != nil || final.AuthorizationSHA256 == "" {
		t.Fatalf("verified disposal on the original encrypted mount: %v", err)
	}
	after := fixturePlacement()
	nextName := "state-" + after.HoldID.String()
	nextRuntime, err := json.Marshal(runnercontract.MutationRuntimeIdentity{BootID: boot, ScopeID: nextName})
	if err != nil {
		t.Fatal(err)
	}
	after.Original.RuntimeIdentity = string(nextRuntime)
	next, err := reopened.Reserve(ctx, after, "native-fixture")
	if err != nil || next.Slot != reservation.Slot || next.ID == reservation.ID {
		t.Fatalf("verified disposal failed to replenish retention: %v", err)
	}
	t.Log("verified signed disposal after exact isolation and allocated a new physical scope")
}

func TestInstalledNativePolicyMeasurement(t *testing.T) {
	profile := os.Getenv("TEST_RETENTION_PROFILE")
	if profile == "" {
		t.Skip("requires the isolated installed retention fixture")
	}
	policy := installedFixturePolicy(profile)
	wrong := policy
	wrong.DescendantSHA256 = strings.Repeat("0", sha256.Size*2)
	if _, err := MeasureLinuxPolicy(wrong); err == nil {
		t.Fatal("policy qualification accepted a different live descendant profile")
	}
	measured, err := MeasureLinuxPolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy.RevisionFile, []byte(measured), 0o600); err != nil {
		t.Fatal(err)
	}
}

func installedFixturePolicy(profile string) LinuxPolicy {
	return LinuxPolicy{
		RevisionFile: os.Getenv("TEST_RETENTION_POLICY_REVISION"),
		Supervisor:   profile + "-supervisor", SupervisorSHA256: os.Getenv("TEST_RETENTION_SUPERVISOR_SHA256"),
		Engine: profile + "-engine", EngineSHA256: os.Getenv("TEST_RETENTION_ENGINE_SHA256"),
		Descendant: profile + "-descendant", DescendantSHA256: os.Getenv("TEST_RETENTION_DESCENDANT_SHA256"),
	}
}

func fmtDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
