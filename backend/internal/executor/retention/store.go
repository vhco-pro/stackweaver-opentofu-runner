// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package retention records immutable snapshots on installation-owned encrypted storage.
package retention

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/tofu"
)

const MaxSnapshotBytes int64 = 512 << 20

const MaxDiagnosticStreamBytes int64 = 2 << 20

type SnapshotKind string

const (
	Normal           SnapshotKind = "normal"
	Backup           SnapshotKind = "backup"
	EmergencyFile    SnapshotKind = "emergency-file"
	EmergencyOutput  SnapshotKind = "emergency-output"
	EmergencyState   SnapshotKind = "emergency-state"
	DiagnosticStdout SnapshotKind = "diagnostic-stdout"
	DiagnosticStderr SnapshotKind = "diagnostic-stderr"
)

var (
	ErrScopeUnavailable = errors.New("retained execution scope is unavailable")
	// ErrIsolationUnconfirmed is declared here, not in a Linux-only file, because the non-Linux
	// launcher stubs return it too.
	ErrIsolationUnconfirmed = errors.New("retained execution scope isolation is unconfirmed")
	ErrIncompleteSnapshot   = errors.New("retained snapshot is incomplete")
	ErrSnapshotConflict     = errors.New("retained snapshot already has different bytes")
)

type Placement struct {
	HoldID         uuid.UUID                        `json:"hold_id"`
	WorkspaceID    string                           `json:"workspace_id"`
	RunID          string                           `json:"run_id"`
	OrganizationID uuid.UUID                        `json:"organization_id"`
	PoolID         uuid.UUID                        `json:"pool_id"`
	LauncherID     uuid.UUID                        `json:"launcher_id"`
	Original       runnercontract.MutationPlacement `json:"original_placement"`
}

type Backing struct {
	Handle string `json:"handle"`
	KeyID  string `json:"key_id"`
}

type Reservation struct {
	ID             uuid.UUID `json:"id"`
	Placement      Placement `json:"placement"`
	Backing        Backing   `json:"backing"`
	Slot           int       `json:"slot"`
	Bytes          int64     `json:"bytes"`
	RunbookVersion string    `json:"runbook_version"`
	ReservedAt     time.Time `json:"reserved_at"`
}

// Catalog durably acknowledges the original reservation before first-start.
type Catalog interface {
	AcknowledgeReservation(context.Context, Reservation) error
}

type snapshotCatalog interface {
	AcknowledgeSnapshot(context.Context, Reservation, Snapshot) error
}

func (s *Store) acknowledgeSnapshot(ctx context.Context, reservation Reservation, snapshot Snapshot, err error) (Snapshot, error) {
	if err != nil {
		return snapshot, err
	}
	if catalog, registered := s.catalog.(snapshotCatalog); registered {
		if err := catalog.AcknowledgeSnapshot(ctx, reservation, snapshot); err != nil {
			return snapshot, fmt.Errorf("acknowledge retained snapshot: %w", err)
		}
	}
	return snapshot, nil
}

// Verifier checks the live backing identity using the installation runtime.
type Verifier interface {
	Verify(context.Context, string) (Backing, error)
}

type diskAllocator interface {
	allocate(file *os.File, bytes int64) error
}

type Store struct {
	root     *os.Root
	path     string
	verifier Verifier
	catalog  Catalog
	maximum  int64
	budget   Budget
}

type Budget struct {
	Scopes int
	Bytes  int64
}

type Snapshot struct {
	Kind       SnapshotKind              `json:"kind"`
	SizeBytes  int64                     `json:"size_bytes"`
	SHA256     string                    `json:"sha256,omitempty"`
	Complete   bool                      `json:"complete"`
	CapturedAt time.Time                 `json:"captured_at"`
	Frame      *tofu.EmergencyStateFrame `json:"frame,omitempty"`
}

func Open(path string, verifier Verifier, catalog Catalog, budget Budget) (*Store, error) {
	if verifier == nil || catalog == nil || budget.Scopes < 1 || budget.Bytes < 5*MaxSnapshotBytes {
		return nil, ErrScopeUnavailable
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		_ = root.Close()
		return nil, ErrScopeUnavailable
	}
	return &Store{root: root, path: path, verifier: verifier, catalog: catalog, maximum: MaxSnapshotBytes, budget: budget}, nil
}

func (s *Store) Close() error {
	return s.root.Close()
}

// Reservation opens the exact persisted binding or leaves recovery pending.
func (s *Store) Reservation(ctx context.Context, id uuid.UUID) (Reservation, error) {
	scope, err := s.root.OpenRoot(id.String())
	if err != nil {
		return Reservation{}, err
	}
	defer func() { _ = scope.Close() }()
	saved, err := readReservation(scope)
	if err != nil || saved.ID != id {
		return Reservation{}, errors.Join(ErrScopeUnavailable, err)
	}
	validated, err := s.openScope(ctx, saved)
	if err != nil {
		return Reservation{}, err
	}
	_ = validated.Close()
	return saved, nil
}

func (s *Store) Placement(ctx context.Context, runID string, attempt int, placementID string) (Reservation, error) {
	dir, err := s.root.Open(".")
	if err != nil {
		return Reservation{}, err
	}
	defer func() { _ = dir.Close() }()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return Reservation{}, err
	}
	var matched Reservation
	for _, entry := range entries {
		id, err := uuid.Parse(entry.Name())
		if !entry.IsDir() || err != nil {
			continue
		}
		saved, err := s.Reservation(ctx, id)
		if err != nil || saved.Placement.RunID != runID || saved.Placement.Original.Attempt != attempt ||
			(placementID != "" && saved.Placement.Original.PlacementID != placementID) {
			continue
		}
		if matched.ID != uuid.Nil {
			return Reservation{}, ErrScopeUnavailable
		}
		matched = saved
	}
	if matched.ID == uuid.Nil {
		return Reservation{}, ErrScopeUnavailable
	}
	return matched, nil
}

func (s *Store) VerifyBacking(ctx context.Context, res Reservation, path string) error {
	actual, err := s.verifier.Verify(ctx, path)
	if err != nil || actual != res.Backing {
		return errors.Join(ErrScopeUnavailable, err)
	}
	return nil
}

// Reserve creates one protected directory and syncs its reservation across both
// authorities. An unacknowledged reservation cannot authorize execution.
func (s *Store) Reserve(ctx context.Context, placement Placement, runbook string) (Reservation, error) {
	if placement.HoldID == uuid.Nil || placement.RunID == "" || placement.WorkspaceID == "" ||
		placement.Original.Attempt < 1 || runbook == "" {
		return Reservation{}, ErrScopeUnavailable
	}
	if _, ok := runnercontract.ParseMutationRuntimeIdentity(placement.Original.Driver, placement.Original.RuntimeIdentity); !ok {
		return Reservation{}, ErrScopeUnavailable
	}
	backing, err := s.verifier.Verify(ctx, s.path)
	if err != nil || backing.Handle == "" || backing.KeyID == "" {
		return Reservation{}, errors.Join(ErrScopeUnavailable, err)
	}
	res := Reservation{
		ID: placement.HoldID, Placement: placement, Backing: backing, Bytes: 5 * s.maximum,
		RunbookVersion: runbook, ReservedAt: time.Now().UTC(),
	}
	release, err := lockRecord(s.root, "budget.lock")
	if err != nil {
		return Reservation{}, err
	}
	defer release()
	if _, err := s.root.Lstat("disposal-" + res.ID.String() + ".json"); !errors.Is(err, os.ErrNotExist) {
		return Reservation{}, errors.Join(ErrScopeUnavailable, err)
	}
	if scope, err := s.root.OpenRoot(res.ID.String()); err == nil {
		defer func() { _ = scope.Close() }()
		saved, err := readReservation(scope)
		if err != nil || !sameReservation(saved, res) || saved.Slot < 0 || saved.Slot >= s.budget.Scopes {
			return Reservation{}, errors.Join(ErrScopeUnavailable, err)
		}
		if err := s.acknowledgeReservation(ctx, scope, saved); err != nil {
			return Reservation{}, err
		}
		return saved, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return Reservation{}, err
	}
	res.Slot, err = s.nextSlot(res.Bytes)
	if err != nil {
		return Reservation{}, err
	}
	if err := s.root.Mkdir(res.ID.String(), 0o700); err != nil {
		return Reservation{}, err
	}
	if err := syncDirectory(s.root); err != nil {
		return Reservation{}, err
	}
	scope, err := s.root.OpenRoot(res.ID.String())
	if err != nil {
		return Reservation{}, err
	}
	defer func() { _ = scope.Close() }()
	if err := writeRecord(scope, "reservation.json", res); err != nil {
		return Reservation{}, err
	}
	if err := s.acknowledgeReservation(ctx, scope, res); err != nil {
		return Reservation{}, err
	}
	return res, nil
}

func sameReservation(saved, res Reservation) bool {
	return saved.ID == res.ID && saved.Placement == res.Placement && saved.Backing == res.Backing &&
		saved.Bytes == res.Bytes && saved.RunbookVersion == res.RunbookVersion
}

func (s *Store) acknowledgeReservation(ctx context.Context, scope *os.Root, res Reservation) error {
	found, err := reservationAcknowledged(scope, res.ID)
	if found || err != nil {
		return err
	}
	if allocator, ok := s.verifier.(diskAllocator); ok {
		files := []struct {
			kind SnapshotKind
			size int64
		}{
			{Normal, s.maximum},
			{Backup, s.maximum},
			{EmergencyFile, s.maximum},
			{EmergencyOutput, s.maximum + tofu.EmergencyJSONFramingBytes},
			{DiagnosticStdout, MaxDiagnosticStreamBytes},
			{DiagnosticStderr, MaxDiagnosticStreamBytes},
			{"capture-framing", s.maximum - tofu.EmergencyJSONFramingBytes - 2*MaxDiagnosticStreamBytes},
		}
		for _, region := range files {
			file, err := reserveCaptureFile(scope, allocator, string(region.kind)+".allocated", region.size)
			if err != nil {
				return errors.Join(ErrScopeUnavailable, err)
			}
			if err := errors.Join(file.Sync(), file.Close()); err != nil {
				return err
			}
		}
		if err := syncDirectory(scope); err != nil {
			return err
		}
	}
	if err := s.catalog.AcknowledgeReservation(ctx, res); err != nil {
		return fmt.Errorf("acknowledge retained scope: %w", err)
	}
	return writeRecord(scope, "catalogue-acknowledged.json", res.ID)
}

func reserveCaptureFile(scope *os.Root, allocator diskAllocator, name string, limit int64) (*os.File, error) {
	file, err := scope.OpenFile(name, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := allocator.allocate(file, limit); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func reservationAcknowledged(scope *os.Root, id uuid.UUID) (bool, error) {
	ack, err := scope.ReadFile("catalogue-acknowledged.json")
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	var accepted uuid.UUID
	if err != nil || json.Unmarshal(ack, &accepted) != nil || accepted != id {
		return false, errors.Join(ErrScopeUnavailable, err)
	}
	return true, nil
}

func (s *Store) nextSlot(requested int64) (int, error) {
	dir, err := s.root.Open(".")
	if err != nil {
		return 0, err
	}
	defer func() { _ = dir.Close() }()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return 0, err
	}
	used := make(map[int]bool)
	var allocated int64
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "disposing-") {
			return 0, ErrScopeUnavailable
		}
		if id, found := strings.CutPrefix(entry.Name(), "disposal-"); found {
			// A crash after removal needs a verified completion record
			// before the reservation may stop charging capacity.
			if _, err := s.root.Stat("disposed-" + id); err != nil {
				return 0, errors.Join(ErrScopeUnavailable, err)
			}
		}
		if _, err := uuid.Parse(entry.Name()); err == nil && entry.IsDir() {
			scope, err := s.root.OpenRoot(entry.Name())
			if err != nil {
				return 0, err
			}
			record, err := readReservation(scope)
			_ = scope.Close()
			if err != nil || record.Bytes <= 0 || record.Slot < 0 || record.Slot >= s.budget.Scopes ||
				used[record.Slot] || record.Bytes > s.budget.Bytes-allocated {
				return 0, errors.Join(ErrScopeUnavailable, err)
			}
			allocated += record.Bytes
			used[record.Slot] = true
		}
	}
	if requested > s.budget.Bytes-allocated {
		return 0, ErrScopeUnavailable
	}
	for slot := range s.budget.Scopes {
		if !used[slot] {
			return slot, nil
		}
	}
	return 0, ErrScopeUnavailable
}

func (s *Store) openScope(ctx context.Context, res Reservation) (*os.Root, error) {
	if res.ID == uuid.Nil || res.Backing.Handle == "" {
		return nil, ErrScopeUnavailable
	}
	backing, err := s.verifier.Verify(ctx, s.path)
	if err != nil || backing != res.Backing {
		return nil, errors.Join(ErrScopeUnavailable, err)
	}
	scope, err := s.root.OpenRoot(res.ID.String())
	if err != nil {
		return nil, err
	}
	saved, err := readReservation(scope)
	if err != nil || !sameReservation(saved, res) || saved.Slot != res.Slot ||
		!saved.ReservedAt.Equal(res.ReservedAt) {
		_ = scope.Close()
		return nil, ErrScopeUnavailable
	}
	acknowledged, err := reservationAcknowledged(scope, res.ID)
	if err != nil || !acknowledged {
		_ = scope.Close()
		return nil, errors.Join(ErrScopeUnavailable, err)
	}
	return scope, nil
}

func readReservation(scope *os.Root) (Reservation, error) {
	var saved Reservation
	committed, err := scope.ReadFile("reservation.json")
	if err != nil {
		return saved, err
	}
	return saved, json.Unmarshal(committed, &saved)
}

func (s *Store) MarkIncomplete(ctx context.Context, res Reservation, kind SnapshotKind) error {
	if !validSnapshot(kind) {
		return ErrIncompleteSnapshot
	}
	scope, err := s.openScope(ctx, res)
	if err != nil {
		return err
	}
	defer func() { _ = scope.Close() }()
	return markIncomplete(scope, kind)
}

func markIncomplete(scope *os.Root, kind SnapshotKind) error {
	started := Snapshot{Kind: kind, CapturedAt: time.Now().UTC()}
	err := writeRecord(scope, string(kind)+".incomplete.json", started)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	return err
}

// Capture stores one exact complete snapshot or an explicit incomplete record.
// The payload key cannot be replaced after an interrupted or repeated capture.
func (s *Store) Capture(ctx context.Context, res Reservation, kind SnapshotKind, source io.Reader) (Snapshot, error) {
	snapshot, err := s.capture(ctx, res, kind, source, s.snapshotLimit(kind), false)
	return s.acknowledgeSnapshot(ctx, res, snapshot, err)
}

func (s *Store) CaptureEmergencyFrame(ctx context.Context, res Reservation, source io.Reader) (Snapshot, error) {
	snapshot, err := s.capture(ctx, res, EmergencyOutput, source, s.maximum+tofu.EmergencyJSONFramingBytes, true)
	return s.acknowledgeSnapshot(ctx, res, snapshot, err)
}

func (s *Store) capture(ctx context.Context, res Reservation, kind SnapshotKind, source io.Reader, limit int64, verifyFrame bool) (Snapshot, error) {
	if !validSnapshot(kind) {
		return Snapshot{}, ErrIncompleteSnapshot
	}
	scope, err := s.openScope(ctx, res)
	if err != nil {
		return Snapshot{}, err
	}
	defer func() { _ = scope.Close() }()
	release, err := lockRecord(scope, "capture.lock")
	if err != nil {
		return Snapshot{}, err
	}
	defer release()
	target := string(kind)
	if err := markIncomplete(scope, kind); err != nil {
		return Snapshot{}, err
	}
	source = contextReader{ctx: ctx, source: source}
	if recorded, err := describeSnapshot(scope, kind); err == nil {
		if verifyFrame && recorded.Frame == nil {
			return Snapshot{}, ErrSnapshotConflict
		}
		return s.verifyRepeatedCapture(ctx, scope, recorded, source, limit)
	}
	if _, err := scope.Lstat(target); err == nil {
		// The payload may already have been linked when a previous process
		// stopped. Its staging name must never be opened for writing again.
		digest := sha256.New()
		n, err := io.Copy(digest, io.LimitReader(source, limit+1))
		if err != nil || n <= 0 || n > limit {
			return Snapshot{}, errors.Join(ErrSnapshotConflict, err)
		}
		recovered := Snapshot{Kind: kind, SizeBytes: n, SHA256: hex.EncodeToString(digest.Sum(nil)), Complete: true, CapturedAt: time.Now().UTC()}
		if err := copyVerified(ctx, scope, recovered, io.Discard); err != nil {
			return Snapshot{}, errors.Join(ErrSnapshotConflict, err)
		}
		if verifyFrame {
			if err := s.bindEmergencyFrame(scope, target, &recovered); err != nil {
				return Snapshot{}, err
			}
		}
		if err := syncDirectory(scope); err != nil {
			return Snapshot{}, err
		}
		if err := writeRecord(scope, target+".json", recovered); err != nil {
			return Snapshot{}, err
		}
		return recovered, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return Snapshot{}, err
	}
	staging, out, err := s.captureFile(scope, target, limit)
	if err != nil {
		return Snapshot{}, err
	}
	linked := false
	defer func() {
		_ = out.Close()
		if _, allocated := s.verifier.(diskAllocator); linked || !allocated {
			_ = scope.Remove(staging)
		}
	}()
	digest := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, digest), io.LimitReader(source, limit+1))
	snapshot := Snapshot{Kind: kind, SizeBytes: n, CapturedAt: time.Now().UTC()}
	if copyErr != nil || n <= 0 || n > limit {
		return snapshot, errors.Join(ErrIncompleteSnapshot, copyErr)
	}
	if err := out.Truncate(n); err != nil {
		return snapshot, err
	}
	if err := out.Sync(); err != nil {
		return snapshot, err
	}
	if err := out.Close(); err != nil {
		return snapshot, err
	}
	snapshot.Complete, snapshot.SHA256 = true, hex.EncodeToString(digest.Sum(nil))
	if verifyFrame {
		if err := s.bindEmergencyFrame(scope, staging, &snapshot); err != nil {
			return Snapshot{}, err
		}
	}
	if err := scope.Link(staging, target); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return snapshot, err
		}
		if err := copyVerified(ctx, scope, snapshot, io.Discard); err != nil {
			return snapshot, errors.Join(ErrSnapshotConflict, err)
		}
	}
	linked = true
	if err := syncDirectory(scope); err != nil {
		return snapshot, err
	}
	if err := writeRecord(scope, target+".json", snapshot); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return snapshot, err
		}
		existing, err := describeSnapshot(scope, kind)
		if err != nil || existing.SHA256 != snapshot.SHA256 || existing.SizeBytes != snapshot.SizeBytes {
			return snapshot, errors.Join(ErrSnapshotConflict, err)
		}
		return existing, nil
	}
	return snapshot, nil
}

func (s *Store) bindEmergencyFrame(scope *os.Root, filename string, snapshot *Snapshot) error {
	file, err := scope.Open(filename)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	frame, err := tofu.ParseEmergencyStateFrame(file, snapshot.SizeBytes, s.maximum)
	if err != nil || frame.FrameSHA256 != snapshot.SHA256 {
		return errors.Join(ErrIncompleteSnapshot, err)
	}
	snapshot.Frame = &frame
	return nil
}

func (s *Store) captureFile(scope *os.Root, target string, limit int64) (string, *os.File, error) {
	if allocator, ok := s.verifier.(diskAllocator); ok {
		name := target + ".allocated"
		file, err := reserveCaptureFile(scope, allocator, name, limit)
		return name, file, err
	}
	name := "capture-" + uuid.NewString()
	file, err := scope.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	return name, file, err
}

func (s *Store) verifyRepeatedCapture(ctx context.Context, scope *os.Root, record Snapshot, source io.Reader, limit int64) (Snapshot, error) {
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(source, limit+1))
	if err != nil || n > limit || n != record.SizeBytes || hex.EncodeToString(digest.Sum(nil)) != record.SHA256 {
		return Snapshot{}, errors.Join(ErrSnapshotConflict, err)
	}
	if err := copyVerified(ctx, scope, record, io.Discard); err != nil {
		return Snapshot{}, errors.Join(ErrSnapshotConflict, err)
	}
	return record, nil
}

func (s *Store) Describe(ctx context.Context, res Reservation, kind SnapshotKind) (Snapshot, error) {
	if !validSnapshot(kind) {
		return Snapshot{}, ErrIncompleteSnapshot
	}
	scope, err := s.openScope(ctx, res)
	if err != nil {
		return Snapshot{}, err
	}
	defer func() { _ = scope.Close() }()
	return describeSnapshot(scope, kind)
}

func describeSnapshot(scope *os.Root, kind SnapshotKind) (Snapshot, error) {
	var snapshot Snapshot
	raw, err := scope.ReadFile(string(kind) + ".json")
	if err != nil || json.Unmarshal(raw, &snapshot) != nil || !snapshot.Complete || snapshot.Kind != kind {
		return snapshot, errors.Join(ErrIncompleteSnapshot, err)
	}
	return snapshot, nil
}

func (s *Store) CopyVerified(ctx context.Context, res Reservation, snapshot Snapshot, destination io.Writer) error {
	limit := s.snapshotLimit(snapshot.Kind)
	if snapshot.Kind == EmergencyOutput && snapshot.Frame != nil {
		limit += tofu.EmergencyJSONFramingBytes
	}
	if !validSnapshot(snapshot.Kind) || !snapshot.Complete ||
		snapshot.SizeBytes <= 0 || snapshot.SizeBytes > limit || len(snapshot.SHA256) != 64 {
		return ErrIncompleteSnapshot
	}
	scope, err := s.openScope(ctx, res)
	if err != nil {
		return err
	}
	defer func() { _ = scope.Close() }()
	return copyVerified(ctx, scope, snapshot, destination)
}

// CopyEmbeddedEmergencyState verifies the original renderer frame and restores
// the exact state bytes without normalizing or re-encoding them.
func (s *Store) CopyEmbeddedEmergencyState(ctx context.Context, res Reservation, destination io.Writer) error {
	scope, err := s.openScope(ctx, res)
	if err != nil {
		return err
	}
	defer func() { _ = scope.Close() }()
	snapshot, err := describeSnapshot(scope, EmergencyOutput)
	if err != nil || snapshot.Frame == nil {
		return errors.Join(ErrIncompleteSnapshot, err)
	}
	file, err := scope.Open(string(EmergencyOutput))
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || info.Size() != snapshot.SizeBytes {
		return errors.Join(ErrIncompleteSnapshot, err)
	}
	frame, err := tofu.ParseEmergencyStateFrame(file, snapshot.SizeBytes, s.maximum)
	if err != nil || frame != *snapshot.Frame || frame.FrameSHA256 != snapshot.SHA256 {
		return errors.Join(ErrIncompleteSnapshot, err)
	}
	state := io.NewSectionReader(file, frame.StateOffset, frame.StateSizeBytes)
	digest := sha256.New()
	n, err := io.Copy(io.MultiWriter(digest, destination), contextReader{ctx: ctx, source: state})
	if err != nil || n != frame.StateSizeBytes || hex.EncodeToString(digest.Sum(nil)) != frame.StateSHA256 {
		return errors.Join(ErrIncompleteSnapshot, err)
	}
	return nil
}

func copyVerified(ctx context.Context, scope *os.Root, snapshot Snapshot, destination io.Writer) error {
	in, err := scope.Open(string(snapshot.Kind))
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	digest := sha256.New()
	size, err := io.Copy(io.MultiWriter(digest, destination), io.LimitReader(contextReader{ctx: ctx, source: in}, snapshot.SizeBytes+1))
	if err != nil || size != snapshot.SizeBytes || hex.EncodeToString(digest.Sum(nil)) != snapshot.SHA256 {
		return errors.Join(ErrIncompleteSnapshot, err)
	}
	return nil
}

func (s *Store) snapshotLimit(kind SnapshotKind) int64 {
	if kind == DiagnosticStdout || kind == DiagnosticStderr {
		return MaxDiagnosticStreamBytes
	}
	return s.maximum
}

func validSnapshot(kind SnapshotKind) bool {
	switch kind {
	case Normal, Backup, EmergencyFile, EmergencyOutput, DiagnosticStdout, DiagnosticStderr:
		return true
	case EmergencyState:
		return false
	}
	return false
}

type contextReader struct {
	ctx    context.Context
	source io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.source.Read(p)
}

func writeRecord(root *os.Root, name string, value any) error {
	staging := "record-" + uuid.NewString()
	file, err := root.OpenFile(staging, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		_ = file.Close()
		_ = root.Remove(staging)
	}()
	if err := json.NewEncoder(file).Encode(value); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := root.Link(staging, name); err != nil {
		return err
	}
	return syncDirectory(root)
}

func syncDirectory(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}
