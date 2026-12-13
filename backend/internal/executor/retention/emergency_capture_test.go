// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedEmergencyStateRestoresOnlyExactFramePayload(t *testing.T) {
	dir, err := os.MkdirTemp(t.TempDir(), "emergency-")
	if err != nil {
		t.Fatal(err)
	}
	volume := &fixtureVolume{backing: Backing{Handle: "luks2:emergency-fixture", KeyID: "state-key"}}
	store, err := Open(dir, volume, &fixtureCatalog{}, Budget{Scopes: 1, Bytes: 5 * MaxSnapshotBytes})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	res, err := store.Reserve(t.Context(), fixturePlacement(), "emergency-v1")
	if err != nil {
		t.Fatal(err)
	}
	payload := `{ "version":4, "serial": 12, "lineage":"exact", "resources":[] }`
	frame := `{"@level":"error","@message":"Emergency state dump","@module":"tofu.ui","state":` + payload + `,"type":"log"}` + "\n"
	snapshot, err := store.CaptureEmergencyFrame(t.Context(), res, strings.NewReader(frame))
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Frame == nil || snapshot.Frame.StateSizeBytes != int64(len(payload)) ||
		snapshot.Frame.FrameSizeBytes != int64(len(frame)) || snapshot.Frame.FrameSHA256 != snapshot.SHA256 {
		t.Fatalf("the receipt did not bind both frame and payload: %+v", snapshot)
	}
	var restored bytes.Buffer
	if err := store.CopyEmbeddedEmergencyState(t.Context(), res, &restored); err != nil || restored.String() != payload {
		t.Fatalf("restore exact embedded bytes: %v", err)
	}
	path := filepath.Join(dir, res.ID.String(), string(EmergencyOutput))
	if err := os.WriteFile(path, []byte(strings.Replace(frame, "exact", "other", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	restored.Reset()
	if err := store.CopyEmbeddedEmergencyState(t.Context(), res, &restored); !errors.Is(err, ErrIncompleteSnapshot) || restored.Len() != 0 {
		t.Fatalf("an altered raw frame provided a state value: %v", err)
	}
}

func TestInstalledEmergencyCaptureWithCatalog(t *testing.T) {
	framePath, vaultPath := os.Getenv("STACKWEAVER_TEST_EMERGENCY_FRAME"), os.Getenv("STACKWEAVER_TEST_RECOVERY_VAULT")
	cataloguePath, recoveryPath := os.Getenv("STACKWEAVER_TEST_RECOVERY_CATALOGUE"), os.Getenv("STACKWEAVER_TEST_RECOVERY_CONFIG")
	if framePath == "" || vaultPath == "" || cataloguePath == "" || recoveryPath == "" {
		t.Skip("requires an exact renderer frame and independently encrypted fixture volumes")
	}
	catalogVolume := EncryptedMount{LUKSUUID: os.Getenv("STACKWEAVER_TEST_CATALOGUE_LUKS_ID"), KeyID: "fixture-catalogue-key"}
	vaultVolume := EncryptedMount{LUKSUUID: os.Getenv("STACKWEAVER_TEST_VAULT_LUKS_ID"), KeyID: "fixture-vault-key"}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	catalogue, err := OpenCatalogStore(t.Context(), cataloguePath, catalogVolume, map[string]ed25519.PublicKey{"fixture-renderer": public})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = catalogue.Close() }()
	srv := httptest.NewTLSServer(catalogue)
	t.Cleanup(srv.Close)
	catalogClient, err := NewHTTPSCatalog(srv.URL+"/reservations", "fixture-renderer", private, srv.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := Open(vaultPath, vaultVolume, catalogClient, Budget{Scopes: 1, Bytes: 5 * MaxSnapshotBytes})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vault.Close() }()
	res, err := vault.Reserve(t.Context(), fixturePlacement(), "installed-renderer-proof")
	if err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(framePath) //nolint:gosec // the installed fixture supplies its bound synthetic engine frame
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = input.Close() }()
	stored, err := vault.CaptureEmergencyFrame(t.Context(), res, input)
	if err != nil || stored.Frame == nil || stored.Frame.StateSizeBytes != MaxSnapshotBytes {
		t.Fatalf("capture exact installed frame: %+v, %v", stored, err)
	}
	catalogued, err := catalogue.Snapshot(t.Context(), res.ID, EmergencyOutput)
	if err != nil || !sameCatalogSnapshot(catalogued, stored) {
		t.Fatalf("external frame digest differs from the original capture: %+v, %v", catalogued, err)
	}
	srv.Close()
	root, err := os.OpenRoot(recoveryPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	output, err := root.OpenFile("emergency-restored.tfstate", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	restored, err := catalogue.RestoreOffline(t.Context(), res.ID, EmergencyState, vaultPath, vaultVolume, io.MultiWriter(output, digest))
	if err := errors.Join(err, output.Close()); err != nil || restored.SizeBytes != MaxSnapshotBytes ||
		restored.SHA256 != stored.Frame.StateSHA256 || restored.SHA256 != hex.EncodeToString(digest.Sum(nil)) {
		t.Fatalf("restore exact emergency snapshot from the encrypted vault: %+v, %v", restored, err)
	}
	t.Logf("restored %d exact bytes with SHA-256 %s from signed frame %s while the HTTPS endpoint was offline",
		restored.SizeBytes, restored.SHA256, stored.SHA256)
}
