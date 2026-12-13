// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"golang.org/x/sys/unix"
)

type csiIsolationConfig struct {
	Authority string                       `json:"authority_id"`
	Signer    string                       `json:"isolation_seed_file"`
	Catalog   map[string]ed25519.PublicKey `json:"catalog_authorities"`
}

func reportInstalledCSIIsolation(ctx context.Context, path string, args []string, output io.Writer) error {
	if os.Geteuid() != 0 || len(args) != 1 {
		return retention.ErrIsolationUnconfirmed
	}
	cfg, err := loadCSIController(path)
	if err != nil || cfg.Isolation == nil || cfg.Isolation.Authority == "" {
		return errors.Join(retention.ErrIsolationUnconfirmed, err)
	}
	var input retention.CatalogReservation
	raw, err := nodeKubernetesFile(args[0], 128<<10)
	if err != nil || decodeProtectedOCIDocument(raw, &input) != nil {
		return errors.Join(retention.ErrIsolationUnconfirmed, err)
	}
	key := cfg.Isolation.Catalog[input.SignerID]
	var record retention.Reservation
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(retention.CatalogReservationDomain), input.Record...), input.Signature) ||
		decodeProtectedOCIDocument(input.Record, &record) != nil || record.ID == uuid.Nil || record.ID != record.Placement.HoldID {
		return retention.ErrIsolationUnconfirmed
	}
	p, err := cfg.originalPlacement(record)
	if err != nil {
		return err
	}
	transport, token, err := installedKubernetesAccess(cfg.APIServer, cfg.APITrustFile, cfg.APITokenFile, nodeKubernetesFile)
	if err != nil {
		return err
	}
	observer := driver.NewRetainedPodObserver(cfg.APIServer, transport, token)
	pod := driver.RetainedPodIdentity{
		Namespace: p.CSIVolume.Namespace, PodName: p.PodName, PodUID: p.PodUID, NodeName: cfg.NodeName, NodeUID: p.NodeUID,
		VolumeHandle: p.CSIVolume.Handle, ClaimUID: p.CSIVolume.ClaimUID, VolumeUID: p.CSIVolume.VolumeUID,
		AppArmorPolicy: p.ProcessPolicy.AppArmorProfile, ContainerID: p.ContainerID,
	}
	if err := driver.VerifyRetainedPodIsolation(ctx, observer, pod, func(_ context.Context, _ driver.RetainedPodIdentity) error {
		return cfg.verifyStoppedPod(p)
	}); err != nil {
		return err
	}
	return cfg.writeIsolation(record, output)
}

func (c csiControllerConfig) originalPlacement(record retention.Reservation) (ociRecoveryConfig, error) {
	raw, err := readProtectedOCIFile(filepath.Join(c.ControlSource, "placement.json"), 64<<10)
	if err != nil {
		return ociRecoveryConfig{}, err
	}
	if c.Pool == nil {
		var p ociRecoveryConfig
		if err := decodeProtectedOCIDocument(raw, &p); err == nil && c.matchesOriginalPlacement(record, p) {
			return p, nil
		}
		return ociRecoveryConfig{}, retention.ErrIsolationUnconfirmed
	}
	var doc struct {
		Pool csiPoolConfig `json:"pool"`
	}
	if err := decodeProtectedOCIDocument(raw, &doc); err != nil {
		return ociRecoveryConfig{}, err
	}
	for _, p := range doc.Pool.Slots {
		if c.matchesOriginalPlacement(record, p) {
			return p, nil
		}
	}
	return ociRecoveryConfig{}, retention.ErrIsolationUnconfirmed
}

func (c csiControllerConfig) matchesOriginalPlacement(record retention.Reservation, p ociRecoveryConfig) bool {
	original := record.Placement.Original
	identity, ok := runnercontract.ParseMutationRuntimeIdentity(original.Driver, original.RuntimeIdentity)
	return ok && p.CSIVolume != nil && p.Driver == original.Driver && p.NodeUID == c.NodeUID && p.PodName != "" &&
		(p.Driver == driver.NameInProcess || p.PodName == original.PlacementID) &&
		identity.ContainerID == p.ContainerID && identity.PodUID == p.PodUID && identity.NodeID == p.NodeUID &&
		identity.BootID == p.OriginalBoot && identity.ScopeID == filepath.Base(p.DelegatedGroup) &&
		record.Backing.Handle == "csi:"+p.CSIVolume.Provisioner+":"+p.CSIVolume.Handle && record.Backing.KeyID == p.CSIVolume.KeyID
}

func (c csiControllerConfig) verifyStoppedPod(p ociRecoveryConfig) error {
	boot, err := retention.LinuxBootID()
	if err != nil || boot != p.OriginalBoot {
		return errors.Join(retention.ErrIsolationUnconfirmed, err)
	}
	const containerScopeMount = "/run/stackweaver-recovery/scopes"
	relative, err := filepath.Rel(containerScopeMount, filepath.Dir(p.DelegatedGroup))
	if err != nil || !filepath.IsLocal(relative) || relative == "." || filepath.Base(relative) != "cri-containerd-"+p.ContainerID+".scope" ||
		!strings.Contains(filepath.Dir(relative), "pod"+strings.ReplaceAll(p.PodUID, "-", "_")) {
		return errors.Join(retention.ErrIsolationUnconfirmed, err)
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(c.CgroupSource, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return errors.Join(retention.ErrIsolationUnconfirmed, err)
	}
	root, err := os.OpenRoot(c.CgroupSource)
	if err != nil {
		return errors.Join(retention.ErrIsolationUnconfirmed, err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(filepath.Join(relative, "cgroup.events"))
	if errors.Is(err, os.ErrNotExist) {
		if _, present := root.Lstat(relative); errors.Is(present, os.ErrNotExist) {
			return nil
		}
	}
	if err == nil && bytes.Contains(raw, []byte("populated 0\n")) {
		return nil
	}
	return errors.Join(retention.ErrIsolationUnconfirmed, err)
}

func (c csiControllerConfig) writeIsolation(record retention.Reservation, output io.Writer) error {
	signer, err := recoverySigner(c.Isolation.Signer)
	if err != nil {
		return err
	}
	defer clear(signer)
	p := record.Placement
	evidence, err := json.Marshal(runnercontract.MutationIsolationEvidence{
		MutationPlacement: p.Original, EvidenceID: uuid.NewString(), HoldID: p.HoldID.String(),
		WorkspaceID: p.WorkspaceID, OrganizationID: p.OrganizationID.String(), PoolID: p.PoolID.String(),
		LauncherID: p.LauncherID.String(), RunID: p.RunID, Observation: runnercontract.IsolationPodStopped, ObservedAt: time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(runnercontract.MutationIsolationRequest{
		AuthorityID: c.Isolation.Authority, Evidence: evidence,
		Signature: ed25519.Sign(signer, append([]byte(runnercontract.MutationIsolationDomain), evidence...)),
	})
}
