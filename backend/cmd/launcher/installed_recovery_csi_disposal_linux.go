// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

const csiDisposalDomain = "stackweaver/csi-retention/disposed/v1\x00"

type csiDisposalConfig struct {
	LedgerNamespace string            `json:"ledger_namespace"`
	LedgerName      string            `json:"ledger_name"`
	LedgerUID       string            `json:"ledger_uid"`
	SettlementKey   ed25519.PublicKey `json:"settlement_key"`
	StorageKey      ed25519.PublicKey `json:"storage_key"`
}

type csiDisposalProof struct {
	Allocation       driver.RetainedAllocation `json:"allocation"`
	HoldID           uuid.UUID                 `json:"hold_id"`
	SettlementSHA256 string                    `json:"settlement_sha256"`
	BackendReceiptID string                    `json:"backend_receipt_id"`
	IsolatedAt       time.Time                 `json:"isolated_at"`
	DisposedAt       time.Time                 `json:"disposed_at"`
}

type csiDisposalRequest struct {
	Settlement   retention.SignedDisposalAuthorization `json:"settlement"`
	StorageProof []byte                                `json:"storage_proof"`
	Signature    []byte                                `json:"signature"`
}

func releaseInstalledCSIPlacement(ctx context.Context, path string, args []string) error {
	if os.Geteuid() != 0 || len(args) != 1 {
		return retention.ErrScopeUnavailable
	}
	cfg, err := loadCSIController(path)
	if err != nil {
		return err
	}
	keys := cfg.Disposal
	if keys == nil || keys.LedgerNamespace == "" || keys.LedgerName == "" {
		return retention.ErrScopeUnavailable
	}
	if id, err := uuid.Parse(keys.LedgerUID); err != nil || id == uuid.Nil {
		return retention.ErrScopeUnavailable
	}
	raw, err := nodeKubernetesFile(args[0], 128<<10)
	if err != nil {
		return err
	}
	var input csiDisposalRequest
	if err := decodeProtectedOCIDocument(raw, &input); err != nil {
		return err
	}
	proof, err := keys.verify(input, time.Now())
	if err != nil {
		return err
	}
	transport, token, err := installedKubernetesAccess(cfg.APIServer, cfg.APITrustFile, cfg.APITokenFile, nodeKubernetesFile)
	if err != nil {
		return err
	}
	pool := driver.NewRetainedVolumePool(cfg.APIServer, transport, token, keys.LedgerNamespace, keys.LedgerName, keys.LedgerUID)
	return pool.Release(ctx, proof.Allocation, func(_ context.Context, current driver.RetainedAllocation) error {
		if current != proof.Allocation {
			return retention.ErrScopeUnavailable
		}
		return nil
	})
}

func (c csiDisposalConfig) verify(input csiDisposalRequest, now time.Time) (csiDisposalProof, error) {
	var proof csiDisposalProof
	var decision retention.DisposalAuthorization
	if len(c.SettlementKey) != ed25519.PublicKeySize || len(c.StorageKey) != ed25519.PublicKeySize || bytes.Equal(c.SettlementKey, c.StorageKey) ||
		!ed25519.Verify(c.SettlementKey, append([]byte(retention.DisposalDomain), input.Settlement.Evidence...), input.Settlement.Signature) ||
		!ed25519.Verify(c.StorageKey, append([]byte(csiDisposalDomain), input.StorageProof...), input.Signature) ||
		decodeProtectedOCIDocument(input.Settlement.Evidence, &decision) != nil || decodeProtectedOCIDocument(input.StorageProof, &proof) != nil {
		return csiDisposalProof{}, retention.ErrScopeUnavailable
	}
	reservation := decision.Reservation
	placement := reservation.Placement
	volume := proof.Allocation.Volume
	identity, exact := runnercontract.ParseMutationRuntimeIdentity(placement.Original.Driver, placement.Original.RuntimeIdentity)
	digest := sha256.Sum256(input.Settlement.Evidence)
	if !exact || identity.PodUID == "" || identity.ContainerID == "" || proof.HoldID == uuid.Nil ||
		proof.HoldID != reservation.ID || proof.HoldID != placement.HoldID || placement.RunID != proof.Allocation.RunID ||
		placement.Original.Attempt != proof.Allocation.Attempt || reservation.Backing.Handle != "csi:"+volume.Provisioner+":"+volume.Handle ||
		reservation.Backing.KeyID != volume.KeyID || volume.Handle == "" || volume.KeyID == "" ||
		proof.SettlementSHA256 != hex.EncodeToString(digest[:]) || len(proof.BackendReceiptID) == 0 || len(proof.BackendReceiptID) > 256 ||
		len(decision.DecisionID) == 0 || len(decision.DecisionID) > 128 ||
		(decision.Disposition != "state-settled" && decision.Disposition != "authorized-recovery-disposition") ||
		reservation.ReservedAt.IsZero() || proof.IsolatedAt.Before(reservation.ReservedAt) || decision.DecidedAt.Before(reservation.ReservedAt) ||
		proof.DisposedAt.Before(proof.IsolatedAt) || proof.DisposedAt.Before(decision.DecidedAt) || proof.DisposedAt.After(now) {
		return csiDisposalProof{}, retention.ErrScopeUnavailable
	}
	return proof, nil
}
