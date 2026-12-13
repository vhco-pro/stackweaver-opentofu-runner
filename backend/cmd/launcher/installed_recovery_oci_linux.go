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
	"syscall"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/backend/internal/executor/tofuexec"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

type ociRecoveryConfig struct {
	linuxRecoveryConfig
	Driver         string                             `json:"driver"`
	ContainerID    string                             `json:"container_id"`
	PodName        string                             `json:"pod_name,omitempty"`
	PodUID         string                             `json:"pod_uid,omitempty"`
	NodeUID        string                             `json:"node_uid,omitempty"`
	CSIVolume      *runnercontract.CSIVolumeIdentity  `json:"csi_volume,omitempty"`
	CSITrust       *runnercontract.CSIEncryptionTrust `json:"csi_trust,omitempty"`
	OriginalBoot   string                             `json:"original_boot"`
	DelegatedGroup string                             `json:"delegated_group"`
	Membership     string                             `json:"membership"`
	EntryPath      string                             `json:"entry_path"`
	EntrySHA256    string                             `json:"entry_sha256"`
	AuxiliaryPath  string                             `json:"auxiliary_path,omitempty"`
	AuxiliarySHA   string                             `json:"auxiliary_sha256,omitempty"`
	ProcessPolicy  retention.OCIProcessPolicy         `json:"process_policy"`
}

type ociRecoveryRuntime struct{ *tofuexec.LinuxSupervisor }

func (r ociRecoveryRuntime) Placement(ctx context.Context, jobID string, attempt int, placement driver.Placement) (runnercontract.MutationPlacement, error) {
	return r.LinuxSupervisor.Placement(ctx, jobID, attempt, placement.ID)
}

func (r ociRecoveryRuntime) Isolation(ctx context.Context, placement driver.Placement, holdID string) (runnercontract.MutationIsolationRequest, error) {
	return r.LinuxSupervisor.Isolation(ctx, placement.ID, holdID)
}

func loadOCIRecovery(ctx context.Context, path string) (ociSupervisor, func(), error) {
	input, err := readProtectedOCIFile(path, 64<<10)
	if err != nil {
		return nil, nil, err
	}
	var header struct {
		Pool json.RawMessage `json:"pool"`
	}
	if err := json.Unmarshal(input, &header); err != nil {
		return nil, nil, err
	}
	if header.Pool != nil {
		return openConfiguredCSIPool(ctx, input)
	}
	var cfg ociRecoveryConfig
	if err := decodeProtectedOCIDocument(input, &cfg); err != nil {
		return nil, nil, err
	}
	supervisor, closeStore, err := openConfiguredOCIRecovery(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	return ociRecoveryRuntime{supervisor}, closeStore, nil
}

func decodeProtectedOCIDocument(input []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("OCI recovery configuration must contain one JSON document")
	}
	return nil
}

func openConfiguredOCIRecovery(ctx context.Context, cfg ociRecoveryConfig) (*tofuexec.LinuxSupervisor, func(), error) {
	if err := cfg.ProcessPolicy.Verify(); err != nil {
		return nil, nil, err
	}
	if cfg.Scopes != 1 || cfg.WorkRoot == cfg.RetainedRoot || cfg.StopSeconds < 1 || cfg.StopSeconds > 600 ||
		int64(cfg.FirstEngineUID) != int64(os.Geteuid()) || int64(cfg.FirstEngineGID) != int64(os.Getegid()) {
		return nil, nil, retention.ErrScopeUnavailable
	}
	supervisorKey, err := readOCISigner(cfg.AuthoritySeed)
	if err != nil {
		return nil, nil, err
	}
	catalogueKey, err := readOCISigner(cfg.CatalogSeed)
	if err != nil {
		return nil, nil, err
	}
	if bytes.Equal(supervisorKey, catalogueKey) || bytes.Equal(cfg.DisposalKey, supervisorKey.Public().(ed25519.PublicKey)) ||
		bytes.Equal(cfg.DisposalKey, catalogueKey.Public().(ed25519.PublicKey)) {
		return nil, nil, errors.New("OCI recovery authorities require independent keys")
	}
	catalogue, err := retention.NewHTTPSCatalog(cfg.CatalogURL, cfg.CatalogSignerID, catalogueKey, nil)
	if err != nil {
		return nil, nil, err
	}
	var volume retention.Verifier = retention.EncryptedMount{LUKSUUID: cfg.LUKSUUID, KeyID: cfg.RecoveryKeyID}
	if cfg.Driver == driver.NameKubernetes || (cfg.Driver == driver.NameInProcess && cfg.PodUID != "") {
		if cfg.CSIVolume == nil || cfg.CSITrust == nil {
			return nil, nil, retention.ErrScopeUnavailable
		}
		volume = retention.CSIMountedVolume{Identity: *cfg.CSIVolume, Trust: *cfg.CSITrust, LUKSUUID: cfg.LUKSUUID}
	} else if cfg.CSIVolume != nil || cfg.CSITrust != nil {
		return nil, nil, retention.ErrScopeUnavailable
	}
	for _, root := range []string{cfg.WorkRoot, cfg.RetainedRoot} {
		if !filepath.IsAbs(root) {
			return nil, nil, retention.ErrScopeUnavailable
		}
		if _, err := volume.Verify(ctx, root); err != nil {
			return nil, nil, err
		}
	}
	scope := retention.OCIScopeConfig{
		DelegatedGroup: cfg.DelegatedGroup, Membership: cfg.Membership, OriginalBoot: cfg.OriginalBoot,
		EntryPath: cfg.EntryPath, EntrySHA256: cfg.EntrySHA256, EnginePath: cfg.Engine, EngineSHA256: cfg.EngineSHA256,
		Policy: cfg.ProcessPolicy,
	}
	probe, err := retention.OpenOCIScope(scope)
	if err != nil {
		return nil, nil, err
	}
	probe.Close()
	store, err := retention.Open(cfg.RetainedRoot, volume, catalogue, retention.Budget{Scopes: cfg.Scopes, Bytes: cfg.Bytes})
	if err != nil {
		return nil, nil, err
	}
	closeStore := func() { _ = store.Close() }
	supervisor, err := tofuexec.NewLinuxSupervisor(tofuexec.LinuxSupervisorConfig{
		WorkRoot: cfg.WorkRoot, DelegatedCgroup: filepath.Dir(cfg.DelegatedGroup),
		Engine: cfg.Engine, EngineVersion: cfg.EngineVersion, EngineSHA256: cfg.EngineSHA256,
		FirstEngineUID: cfg.FirstEngineUID, FirstEngineGID: cfg.FirstEngineGID,
		AuthorityID: cfg.AuthorityID, Signer: supervisorKey, DisposalKey: cfg.DisposalKey, RunbookVersion: cfg.RunbookVersion,
		StopBudget: time.Duration(cfg.StopSeconds) * time.Second,
		OCI: &tofuexec.OCIRecoveryPlacement{
			Driver: cfg.Driver, ContainerID: cfg.ContainerID, Scope: scope, PodName: cfg.PodName, PodUID: cfg.PodUID, NodeUID: cfg.NodeUID,
		},
	}, store)
	if err != nil {
		closeStore()
		return nil, nil, err
	}
	if cfg.Driver == driver.NameInProcess {
		if err := retention.VerifyOCIAuxiliary(cfg.AuxiliaryPath, cfg.AuxiliarySHA, cfg.ProcessPolicy); err != nil {
			closeStore()
			return nil, nil, err
		}
		executor.SetAuxiliaryCommandEntry(cfg.AuxiliaryPath)
	}
	return supervisor, closeStore, nil
}

func readOCISigner(path string) (ed25519.PrivateKey, error) {
	seed, err := readProtectedOCIFile(path, ed25519.SeedSize)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.Join(err, errors.New("invalid OCI recovery signing seed"))
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func readProtectedOCIFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, retention.ErrScopeUnavailable
	}
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current) //nolint:gosec // this validates every component of the cleaned, absolute installation path
		if err != nil {
			return nil, err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 ||
			(current == path && (!info.Mode().IsRegular() || info.Size() > limit || info.Mode().Perm()&0o007 != 0)) ||
			(current != path && !info.IsDir()) {
			return nil, retention.ErrScopeUnavailable
		}
		if current == "/" {
			break
		}
	}
	input, err := os.Open(path) //nolint:gosec // the entire path is rooted in the protected installation
	if err != nil {
		return nil, err
	}
	defer func() { _ = input.Close() }()
	data, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.Join(retention.ErrScopeUnavailable, err)
	}
	return data, nil
}
