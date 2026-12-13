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
	"fmt"
	"os"
	"time"
)

const DisposalDomain = "stackweaver/recovery-catalog/disposition/v1\x00"

// DisposalAuthorization binds the independent operator's settlement decision
// to the exact reserved scope and original backing identity.
type DisposalAuthorization struct {
	Reservation Reservation `json:"reservation"`
	Disposition string      `json:"disposition"`
	DecisionID  string      `json:"decision_id"`
	DecidedAt   time.Time   `json:"decided_at"`
}

type SignedDisposalAuthorization struct {
	Evidence  []byte `json:"evidence"`
	Signature []byte `json:"signature"`
}

type DisposalReceipt struct {
	AuthorizationSHA256 string    `json:"authorization_sha256"`
	DisposedAt          time.Time `json:"disposed_at"`
}

// Dispose verifies independent authorization and physical isolation before
// releasing the allocation. A staging directory retains the charge until
// an interrupted disposal finishes.
func (s *Store) Dispose(ctx context.Context, signed SignedDisposalAuthorization, authority ed25519.PublicKey, isolated, removeWork func(Reservation) error) (DisposalReceipt, error) {
	var request DisposalAuthorization
	if len(authority) != ed25519.PublicKeySize || !ed25519.Verify(authority, append([]byte(DisposalDomain), signed.Evidence...), signed.Signature) ||
		json.Unmarshal(signed.Evidence, &request) != nil || len(request.DecisionID) == 0 || len(request.DecisionID) > 128 ||
		(request.Disposition != "state-settled" && request.Disposition != "authorized-recovery-disposition") ||
		request.Reservation.ID != request.Reservation.Placement.HoldID ||
		request.DecidedAt.Before(request.Reservation.ReservedAt) || request.DecidedAt.After(time.Now()) || isolated == nil {
		return DisposalReceipt{}, ErrScopeUnavailable
	}
	res := request.Reservation
	id := res.ID.String()
	resultPath := "disposed-" + id + ".json"
	digest := sha256.Sum256(signed.Evidence)
	exact := hex.EncodeToString(digest[:])
	unlock, err := lockRecord(s.root, "budget.lock")
	if err != nil {
		return DisposalReceipt{}, err
	}
	defer unlock()
	if raw, err := s.root.ReadFile(resultPath); err == nil {
		var saved DisposalReceipt
		if json.Unmarshal(raw, &saved) != nil || saved.AuthorizationSHA256 != exact {
			return DisposalReceipt{}, ErrScopeUnavailable
		}
		return saved, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return DisposalReceipt{}, err
	}
	if err := s.VerifyBacking(ctx, res, s.path); err != nil {
		return DisposalReceipt{}, err
	}
	if err := isolated(res); err != nil {
		return DisposalReceipt{}, err
	}
	preparedPath := "disposal-" + id + ".json"
	stagedPath := "disposing-" + id
	evidence, err := s.root.ReadFile(preparedPath)
	switch {
	case err == nil:
		var saved []byte
		if json.Unmarshal(evidence, &saved) != nil || !bytes.Equal(saved, signed.Evidence) {
			return DisposalReceipt{}, ErrScopeUnavailable
		}
	case errors.Is(err, os.ErrNotExist):
		scope, err := s.openScope(ctx, res)
		if err != nil {
			return DisposalReceipt{}, err
		}
		_ = scope.Close()
		if err := writeRecord(s.root, preparedPath, signed.Evidence); err != nil {
			return DisposalReceipt{}, err
		}
	default:
		return DisposalReceipt{}, err
	}
	if err := s.stageDisposal(ctx, res, stagedPath); err != nil {
		return DisposalReceipt{}, err
	}
	if removeWork != nil {
		if err := removeWork(res); err != nil {
			return DisposalReceipt{}, err
		}
	}
	if err := s.root.RemoveAll(stagedPath); err != nil {
		return DisposalReceipt{}, err
	}
	if err := syncDirectory(s.root); err != nil {
		return DisposalReceipt{}, err
	}
	out := DisposalReceipt{AuthorizationSHA256: exact, DisposedAt: time.Now().UTC()}
	if err := writeRecord(s.root, resultPath, out); err != nil {
		return DisposalReceipt{}, err
	}
	return out, nil
}

func (s *Store) stageDisposal(ctx context.Context, res Reservation, destination string) error {
	scope, err := s.openScope(ctx, res)
	if errors.Is(err, os.ErrNotExist) {
		// The independently authorized operation can resume after the original
		// path has already been moved or removed.
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = scope.Close() }()
	unlock, err := lockRecord(scope, "capture.lock")
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := s.root.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("disposal staging path cannot be reused: %w", ErrScopeUnavailable)
	}
	if err := s.root.Rename(res.ID.String(), destination); err != nil {
		return err
	}
	return syncDirectory(s.root)
}
