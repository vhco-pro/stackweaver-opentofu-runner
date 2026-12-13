// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package retention

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/tofu"
)

// CatalogStore is the outside-the-platform reservation registry. The operator
// supplies a separately encrypted filesystem and supervisor public keys.
type CatalogStore struct {
	root     *os.Root
	path     string
	backing  Backing
	verifier Verifier
	keys     map[string]ed25519.PublicKey
}

type offlineRecoveryCatalog struct{}

func (offlineRecoveryCatalog) AcknowledgeReservation(context.Context, Reservation) error {
	return ErrScopeUnavailable
}

// RestoreOffline checks the independently catalogued reservation against the
// mounted original backing volume and writes its verified snapshot.
func (s *CatalogStore) RestoreOffline(ctx context.Context, id uuid.UUID, kind SnapshotKind, vault string, verifier Verifier, output io.Writer) (Snapshot, error) {
	record, err := s.Reservation(ctx, id)
	if err != nil {
		return Snapshot{}, err
	}
	store, err := Open(vault, verifier, offlineRecoveryCatalog{}, Budget{Scopes: 1, Bytes: 5 * MaxSnapshotBytes})
	if err != nil {
		return Snapshot{}, err
	}
	defer func() { _ = store.Close() }()
	storedKind := kind
	if kind == EmergencyState {
		storedKind = EmergencyOutput
	}
	snapshot, err := store.Describe(ctx, record, storedKind)
	if err != nil {
		return Snapshot{}, err
	}
	if remote, err := s.Snapshot(ctx, id, storedKind); err == nil {
		if !sameCatalogSnapshot(remote, snapshot) {
			return Snapshot{}, ErrIncompleteSnapshot
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Snapshot{}, err
	}
	if kind == EmergencyState {
		if snapshot.Frame == nil {
			return Snapshot{}, ErrIncompleteSnapshot
		}
		if err := store.CopyEmbeddedEmergencyState(ctx, record, output); err != nil {
			return Snapshot{}, err
		}
		return Snapshot{
			Kind: EmergencyState, SizeBytes: snapshot.Frame.StateSizeBytes, SHA256: snapshot.Frame.StateSHA256,
			Complete: true, CapturedAt: snapshot.CapturedAt,
		}, nil
	}
	if err := store.CopyVerified(ctx, record, snapshot, output); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

func OpenCatalogStore(ctx context.Context, path string, verifier Verifier, keys map[string]ed25519.PublicKey) (*CatalogStore, error) {
	if verifier == nil || len(keys) == 0 {
		return nil, ErrScopeUnavailable
	}
	backing, err := verifier.Verify(ctx, path)
	if err != nil || backing.Handle == "" || backing.KeyID == "" {
		return nil, errors.Join(ErrScopeUnavailable, err)
	}
	for signerID, key := range keys {
		if signerID == "" || len(key) != ed25519.PublicKeySize {
			return nil, ErrScopeUnavailable
		}
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	dir, err := root.Stat(".")
	if err != nil || dir.Mode().Perm()&0o077 != 0 {
		_ = root.Close()
		return nil, errors.Join(ErrScopeUnavailable, err)
	}
	trust := make(map[string]ed25519.PublicKey, len(keys))
	for id, key := range keys {
		trust[id] = bytes.Clone(key)
	}
	return &CatalogStore{root: root, path: path, backing: backing, verifier: verifier, keys: trust}, nil
}

func (s *CatalogStore) Close() error {
	return s.root.Close()
}

func (s *CatalogStore) Reservation(ctx context.Context, id uuid.UUID) (Reservation, error) {
	envelope, err := s.reservationEnvelope(ctx, id)
	if err != nil {
		return Reservation{}, err
	}
	record, err := s.verifyEnvelope(envelope)
	if err != nil || record.ID != id {
		return Reservation{}, errors.Join(ErrScopeUnavailable, err)
	}
	return record, nil
}

func (s *CatalogStore) reservationEnvelope(ctx context.Context, id uuid.UUID) (CatalogReservation, error) {
	if id == uuid.Nil {
		return CatalogReservation{}, ErrScopeUnavailable
	}
	backing, err := s.verifier.Verify(ctx, s.path)
	if err != nil || backing != s.backing {
		return CatalogReservation{}, errors.Join(ErrScopeUnavailable, err)
	}
	return s.readEnvelope(id.String() + ".reservation.json")
}

func (s *CatalogStore) readEnvelope(path string) (CatalogReservation, error) {
	raw, err := s.root.ReadFile(path)
	if err != nil {
		return CatalogReservation{}, err
	}
	var envelope CatalogReservation
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return CatalogReservation{}, err
	}
	return envelope, nil
}

func (s *CatalogStore) Snapshot(ctx context.Context, id uuid.UUID, kind SnapshotKind) (Snapshot, error) {
	if !validSnapshot(kind) {
		return Snapshot{}, ErrIncompleteSnapshot
	}
	envelope, err := s.readEnvelope(snapshotCatalogPath(id, kind))
	if err != nil {
		return Snapshot{}, err
	}
	record, err := s.verifySnapshotEnvelope(ctx, envelope)
	if err != nil || record.ReservationID != id || record.Snapshot.Kind != kind {
		return Snapshot{}, errors.Join(ErrIncompleteSnapshot, err)
	}
	return record.Snapshot, nil
}

func snapshotCatalogPath(id uuid.UUID, kind SnapshotKind) string {
	return id.String() + "." + string(kind) + ".snapshot.json"
}

func sameCatalogSnapshot(a, b Snapshot) bool {
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}
	y, err := json.Marshal(b)
	return err == nil && bytes.Equal(x, y)
}

func (s *CatalogStore) verifySnapshotEnvelope(ctx context.Context, envelope CatalogReservation) (CatalogSnapshot, error) {
	key := s.keys[envelope.SignerID]
	var record CatalogSnapshot
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(CatalogSnapshotDomain), envelope.Record...), envelope.Signature) ||
		json.Unmarshal(envelope.Record, &record) != nil || !record.Snapshot.Complete || !validSnapshot(record.Snapshot.Kind) ||
		record.Snapshot.SizeBytes <= 0 || record.Snapshot.CapturedAt.IsZero() {
		return CatalogSnapshot{}, ErrIncompleteSnapshot
	}
	limit := MaxSnapshotBytes
	if record.Snapshot.Kind == DiagnosticStdout || record.Snapshot.Kind == DiagnosticStderr {
		limit = MaxDiagnosticStreamBytes
	}
	if frame := record.Snapshot.Frame; frame != nil {
		if record.Snapshot.Kind != EmergencyOutput || frame.FrameSizeBytes != record.Snapshot.SizeBytes ||
			frame.FrameSHA256 != record.Snapshot.SHA256 || frame.StateSizeBytes <= 0 || frame.StateSizeBytes > MaxSnapshotBytes ||
			frame.StateOffset <= 0 || frame.StateOffset > frame.FrameSizeBytes-frame.StateSizeBytes {
			return CatalogSnapshot{}, ErrIncompleteSnapshot
		}
		limit += tofu.EmergencyJSONFramingBytes
	}
	if record.Snapshot.SizeBytes > limit {
		return CatalogSnapshot{}, ErrIncompleteSnapshot
	}
	if digest, err := hex.DecodeString(record.Snapshot.SHA256); err != nil || len(digest) != sha256.Size {
		return CatalogSnapshot{}, ErrIncompleteSnapshot
	}
	original, err := s.reservationEnvelope(ctx, record.ReservationID)
	if err != nil || original.SignerID != envelope.SignerID {
		return CatalogSnapshot{}, errors.Join(ErrIncompleteSnapshot, err)
	}
	reserved, err := s.verifyEnvelope(original)
	if err != nil || reserved.ID != record.ReservationID || record.Snapshot.CapturedAt.Before(reserved.ReservedAt) {
		return CatalogSnapshot{}, errors.Join(ErrIncompleteSnapshot, err)
	}
	return record, nil
}

func (s *CatalogStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	if r.Method != http.MethodPost || (r.URL.Path != "/reservations" && r.URL.Path != "/snapshots") || r.TLS == nil {
		http.Error(w, "recovery catalogue endpoint unavailable", http.StatusNotFound)
		return
	}
	parser := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	parser.DisallowUnknownFields()
	var envelope CatalogReservation
	if err := parser.Decode(&envelope); err != nil || !errors.Is(parser.Decode(new(any)), io.EOF) {
		http.Error(w, "invalid signed reservation", http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/snapshots" {
		snapshot, err := s.verifySnapshotEnvelope(r.Context(), envelope)
		if err != nil {
			http.Error(w, "snapshot authority refused", http.StatusForbidden)
			return
		}
		s.persistEnvelope(w, snapshotCatalogPath(snapshot.ReservationID, snapshot.Snapshot.Kind), snapshot.ReservationID, envelope)
		return
	}
	record, err := s.verifyEnvelope(envelope)
	if err != nil {
		http.Error(w, "reservation authority refused", http.StatusForbidden)
		return
	}
	backing, err := s.verifier.Verify(r.Context(), s.path)
	if err != nil || backing != s.backing {
		http.Error(w, "encrypted recovery catalogue unavailable", http.StatusServiceUnavailable)
		return
	}
	s.persistEnvelope(w, record.ID.String()+".reservation.json", record.ID, envelope)
}

func (s *CatalogStore) persistEnvelope(w http.ResponseWriter, path string, id uuid.UUID, envelope CatalogReservation) {
	status := http.StatusCreated
	if err := writeRecord(s.root, path, envelope); errors.Is(err, os.ErrExist) {
		var saved CatalogReservation
		raw, readErr := s.root.ReadFile(path)
		if readErr != nil || json.Unmarshal(raw, &saved) != nil || saved.SignerID != envelope.SignerID ||
			!bytes.Equal(saved.Record, envelope.Record) || !bytes.Equal(saved.Signature, envelope.Signature) {
			http.Error(w, "reservation identity already contains other evidence", http.StatusConflict)
			return
		}
		status = http.StatusOK
	} else if err != nil {
		http.Error(w, "recovery catalogue could not persist the reservation", http.StatusServiceUnavailable)
		return
	}
	hash := sha256.Sum256(envelope.Record)
	receipt, err := json.Marshal(CatalogReceipt{ReservationID: id, RecordSHA256: hex.EncodeToString(hash[:])})
	if err != nil {
		http.Error(w, "recovery catalogue receipt could not be encoded", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(receipt)
}

func (s *CatalogStore) verifyEnvelope(envelope CatalogReservation) (Reservation, error) {
	key := s.keys[envelope.SignerID]
	var record Reservation
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(CatalogReservationDomain), envelope.Record...), envelope.Signature) ||
		json.Unmarshal(envelope.Record, &record) != nil || record.ID == uuid.Nil || record.ID != record.Placement.HoldID ||
		record.Backing.Handle == "" || record.Backing.KeyID == "" ||
		record.Backing.Handle == s.backing.Handle || record.Backing.KeyID == s.backing.KeyID ||
		record.RunbookVersion == "" || record.ReservedAt.IsZero() || record.Placement.RunID == "" || record.Placement.WorkspaceID == "" {
		return Reservation{}, ErrScopeUnavailable
	}
	if _, ok := runnercontract.ParseMutationRuntimeIdentity(record.Placement.Original.Driver, record.Placement.Original.RuntimeIdentity); !ok {
		return Reservation{}, ErrScopeUnavailable
	}
	return record, nil
}
