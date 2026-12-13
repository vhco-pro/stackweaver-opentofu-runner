// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRetainedDisposalRequiresIndependentSettlementAndIsolation(t *testing.T) {
	dir, err := os.MkdirTemp(t.TempDir(), "vault-")
	if err != nil {
		t.Fatal(err)
	}
	volume := &fixtureVolume{backing: Backing{Handle: "luks2:synthetic", KeyID: "test-key"}}
	store, err := Open(dir, volume, &fixtureCatalog{}, Budget{Scopes: 1, Bytes: 5 * MaxSnapshotBytes})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	placement := fixturePlacement()
	reservation, err := store.Reserve(t.Context(), placement, "test-recovery")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Capture(t.Context(), reservation, Normal, strings.NewReader("exact original bytes")); err != nil {
		t.Fatal(err)
	}
	key, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	auth := DisposalAuthorization{Reservation: reservation, Disposition: "state-settled", DecisionID: "test-save", DecidedAt: time.Now().UTC()}
	evidence, err := json.Marshal(auth)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(signer, append([]byte(DisposalDomain), evidence...))
	request := SignedDisposalAuthorization{Evidence: evidence, Signature: sig}
	confirmed := func(original Reservation) error {
		if original.ID != reservation.ID || original.Backing != volume.backing {
			return ErrScopeUnavailable
		}
		return nil
	}
	if _, err := store.Dispose(t.Context(), SignedDisposalAuthorization{Evidence: evidence}, key, confirmed, nil); !errors.Is(err, ErrScopeUnavailable) {
		t.Fatalf("disposed without independent evidence: %v", err)
	}
	if _, err := store.Dispose(t.Context(), request, key, func(Reservation) error { return ErrIsolationUnconfirmed }, nil); !errors.Is(err, ErrIsolationUnconfirmed) {
		t.Fatalf("disposed before verifying original isolation: %v", err)
	}
	if _, err := store.Reserve(t.Context(), fixturePlacement(), "test-recovery"); !errors.Is(err, ErrScopeUnavailable) {
		t.Fatalf("released capacity for unsettled scope: %v", err)
	}
	if _, err := store.Describe(t.Context(), reservation, Normal); err != nil {
		t.Fatalf("retention was lost while held: %v", err)
	}
	released, err := store.Dispose(t.Context(), request, key, confirmed, nil)
	if err != nil || released.AuthorizationSHA256 == "" {
		t.Fatalf("dispose exact settled reservation: %v", err)
	}
	if replay, err := store.Dispose(t.Context(), request, key, confirmed, nil); err != nil || replay != released {
		t.Fatalf("disposal replay mismatch: %v, %v", replay, err)
	}
	if _, err := store.Reserve(t.Context(), placement, "test-recovery"); !errors.Is(err, ErrScopeUnavailable) {
		t.Fatalf("reused a disposed hold identity: %v", err)
	}
	successor, err := store.Reserve(t.Context(), fixturePlacement(), "test-recovery")
	if err != nil || successor.Slot != reservation.Slot || successor.ID == reservation.ID {
		t.Fatalf("verified release did not replenish capacity: %v", err)
	}
	if _, err := store.Describe(t.Context(), reservation, Normal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disposed payload still visible: %v", err)
	}
}
