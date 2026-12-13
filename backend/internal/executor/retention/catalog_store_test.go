// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestExternalCatalogOfflineRecovery(t *testing.T) {
	catalogueVolume := &fixtureVolume{backing: Backing{Handle: "luks2:catalog-fixture", KeyID: "catalog-key"}}
	stateVolume := &fixtureVolume{backing: Backing{Handle: "luks2:state-fixture", KeyID: "state-key"}}
	catalogueDir, err := os.MkdirTemp(t.TempDir(), "catalogue-")
	if err != nil {
		t.Fatal(err)
	}
	stateDir, err := os.MkdirTemp(t.TempDir(), "retained-")
	if err != nil {
		t.Fatal(err)
	}
	proveExternalCatalogOfflineRecovery(t, catalogueDir, stateDir, catalogueVolume, stateVolume)
}

func proveExternalCatalogOfflineRecovery(t *testing.T, catalogueDir, stateDir string, catalogueVolume, stateVolume Verifier) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := map[string]ed25519.PublicKey{"recovery-authority": public}
	catalogue, err := OpenCatalogStore(t.Context(), catalogueDir, catalogueVolume, trust)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(catalogue)
	defer server.Close()
	defer func() { _ = catalogue.Close() }()
	remote, err := NewHTTPSCatalog(server.URL+"/reservations", "recovery-authority", private, server.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	budget := Budget{Scopes: 1, Bytes: 5 * MaxSnapshotBytes}
	store, err := Open(stateDir, stateVolume, remote, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	placement := fixturePlacement()
	reservation, err := store.Reserve(t.Context(), placement, "offline-recovery-v1")
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("{\n  \"version\": 4, \"serial\": 17, \"lineage\": \"fixture\"\n}\n")
	snapshot, err := store.Capture(t.Context(), reservation, Normal, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.AcknowledgeReservation(t.Context(), reservation); err != nil {
		t.Fatalf("repeated signed reservation: %v", err)
	}
	untrusted := reservation
	untrusted.Placement.WorkspaceID = "another-workspace"
	if err := remote.AcknowledgeReservation(t.Context(), untrusted); err == nil {
		t.Fatal("a different signed reservation reused the original identity")
	}
	sameKey := reservation
	catalogueBacking, err := catalogueVolume.Verify(t.Context(), catalogueDir)
	if err != nil {
		t.Fatal(err)
	}
	sameKey.Backing.KeyID = catalogueBacking.KeyID
	if err := remote.AcknowledgeReservation(t.Context(), sameKey); err == nil {
		t.Fatal("the work volume was allowed to reuse the catalogue encryption key")
	}
	server.Close()
	if err := errors.Join(catalogue.Close(), store.Close()); err != nil {
		t.Fatal(err)
	}
	clear(private)

	// Offline recovery has the independently managed mount identities and
	// pinned verification key, and no catalog or management HTTP connection.
	offline, err := OpenCatalogStore(t.Context(), catalogueDir, catalogueVolume, trust)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = offline.Close() }()
	saved, err := offline.Reservation(t.Context(), reservation.ID)
	if err != nil || saved != reservation {
		t.Fatalf("verify the original reservation offline: %v", err)
	}
	readOnly, err := Open(stateDir, stateVolume, &fixtureCatalog{fail: true}, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = readOnly.Close() }()
	record, err := readOnly.Describe(t.Context(), saved, Normal)
	if err != nil || record != snapshot {
		t.Fatalf("read retained receipt: %+v, %v", record, err)
	}
	var restored bytes.Buffer
	if err := readOnly.CopyVerified(t.Context(), saved, snapshot, &restored); err != nil || !bytes.Equal(restored.Bytes(), data) {
		t.Fatalf("restore exact bytes offline: %v", err)
	}
	wrongVolume := &fixtureVolume{backing: Backing{Handle: "luks2:wrong", KeyID: saved.Backing.KeyID}}
	unqualified, err := Open(stateDir, wrongVolume, &fixtureCatalog{fail: true}, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unqualified.Close() }()
	restored.Reset()
	if err := unqualified.CopyVerified(t.Context(), saved, snapshot, &restored); !errors.Is(err, ErrScopeUnavailable) || restored.Len() != 0 {
		t.Fatalf("a substituted backing returned state: %v", err)
	}
	t.Logf("verified SHA-256 %s for %d exact bytes with the catalog endpoint offline", snapshot.SHA256, snapshot.SizeBytes)
	if executable := os.Getenv("STACKWEAVER_TEST_RECOVERY_BINARY"); executable != "" {
		proveOfflineRecoveryCommand(t, executable, catalogueDir, stateDir, public, reservation, data)
	}
}

func proveOfflineRecoveryCommand(t *testing.T, executable, catalogueDir, stateDir string, public ed25519.PublicKey, reservation Reservation, data []byte) {
	t.Helper()
	protectedDir := os.Getenv("STACKWEAVER_TEST_RECOVERY_CONFIG")
	config := filepath.Join(protectedDir, "restore.json")
	input := map[string]any{
		"catalogue":   map[string]string{"path": catalogueDir, "luks_uuid": os.Getenv("STACKWEAVER_TEST_CATALOGUE_LUKS_ID"), "key_id": "fixture-catalogue-key"},
		"vault":       map[string]string{"path": stateDir, "luks_uuid": os.Getenv("STACKWEAVER_TEST_VAULT_LUKS_ID"), "key_id": "fixture-vault-key"},
		"authorities": map[string]ed25519.PublicKey{"recovery-authority": public},
	}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, raw, 0o600); err != nil { //nolint:gosec // the installed fixture supplies its exclusive root-owned staging directory
		t.Fatal(err)
	}
	result := filepath.Join(protectedDir, "recovered.tfstate")
	command := func() ([]byte, error) {
		cmd := exec.CommandContext(t.Context(), executable, "recovery-copy", reservation.ID.String(), string(Normal), result) //nolint:gosec // the lab selects the exact installed launcher executable
		cmd.Env = append(os.Environ(), "STACKWEAVER_RECOVERY_CATALOG_FILE="+config)
		return cmd.CombinedOutput()
	}
	if out, err := command(); err != nil {
		t.Fatalf("restore from the installed offline command: %v\n%s", err, out)
	}
	restored, err := os.ReadFile(result) //nolint:gosec // the installed fixture supplies its exclusive root-owned output path
	if err != nil || !bytes.Equal(restored, data) {
		t.Fatalf("installed command changed the restored bytes: %v", err)
	}
	if out, err := command(); err == nil {
		t.Fatalf("installed command overwrote a prior restore: %s", out)
	}
	t.Log("installed offline command restored the same bytes and refused to replace its existing output")
}

func TestExternalCatalogInstalledEncryptedMounts(t *testing.T) {
	catalogueDir, stateDir := os.Getenv("STACKWEAVER_TEST_RECOVERY_CATALOGUE"), os.Getenv("STACKWEAVER_TEST_RECOVERY_VAULT")
	if catalogueDir == "" || stateDir == "" {
		t.Skip("requires separately provisioned encrypted lab mounts")
	}
	catalogueVolume := EncryptedMount{LUKSUUID: os.Getenv("STACKWEAVER_TEST_CATALOGUE_LUKS_ID"), KeyID: "fixture-catalogue-key"}
	stateVolume := EncryptedMount{LUKSUUID: os.Getenv("STACKWEAVER_TEST_VAULT_LUKS_ID"), KeyID: "fixture-vault-key"}
	proveExternalCatalogOfflineRecovery(t, catalogueDir, stateDir, catalogueVolume, stateVolume)
}
