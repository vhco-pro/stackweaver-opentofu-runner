// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/backend/internal/executor/tofuexec"
)

type linuxRecoveryConfig struct {
	SocketPath      string                `json:"socket_path"`
	LauncherUID     uint32                `json:"launcher_uid"`
	LauncherGID     uint32                `json:"launcher_gid"`
	ServerURL       string                `json:"server_url"`
	WorkRoot        string                `json:"work_root"`
	RetainedRoot    string                `json:"retained_root"`
	DelegatedCgroup string                `json:"delegated_cgroup"`
	Engine          string                `json:"engine"`
	EngineVersion   string                `json:"engine_version"`
	EngineSHA256    string                `json:"engine_sha256"`
	FirstEngineUID  uint32                `json:"first_engine_uid"`
	FirstEngineGID  uint32                `json:"first_engine_gid"`
	Policy          retention.LinuxPolicy `json:"policy"`
	AuthorityID     string                `json:"authority_id"`
	AuthoritySeed   string                `json:"authority_seed_file"`
	DisposalKey     ed25519.PublicKey     `json:"disposal_public_key"`
	CatalogURL      string                `json:"catalog_url"`
	CatalogSignerID string                `json:"catalog_signer_id"`
	CatalogSeed     string                `json:"catalog_seed_file"`
	LUKSUUID        string                `json:"luks_uuid"`
	RecoveryKeyID   string                `json:"recovery_key_id"`
	RunbookVersion  string                `json:"runbook_version"`
	Scopes          int                   `json:"scopes"`
	Bytes           int64                 `json:"bytes"`
	StopSeconds     int                   `json:"stop_seconds"`
}

const recoveryPolicyRevision = "/run/stackweaver-recovery/policy.revision"

func measureInstalledRecovery(path string) error {
	if path == "" || os.Geteuid() != 0 {
		return errors.New("measuring installed recovery policy requires its root-owned service")
	}
	var cfg linuxRecoveryConfig
	if err := decodeProtectedRecoveryConfig(path, &cfg); err != nil {
		return err
	}
	revision, err := retention.MeasureLinuxPolicy(cfg.Policy)
	if err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(recoveryPolicyRevision), ".measured-policy-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(out.Name()) }()
	if _, err := io.WriteString(out, revision); err != nil {
		_ = out.Close()
		return err
	}
	if err := errors.Join(out.Sync(), out.Close()); err != nil {
		return err
	}
	return os.Rename(out.Name(), recoveryPolicyRevision)
}

func serveInstalledRecovery(ctx context.Context, path string) error {
	if path == "" || os.Geteuid() != 0 {
		return errors.New("native state retention requires the installed privileged supervisor service")
	}
	var cfg linuxRecoveryConfig
	if err := decodeProtectedRecoveryConfig(path, &cfg); err != nil {
		return err
	}
	cfg.Policy.RevisionFile = recoveryPolicyRevision
	u, err := url.Parse(cfg.ServerURL)
	if err != nil || u.Host == "" || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		cfg.LauncherUID == 0 || cfg.LauncherGID == 0 || !filepath.IsAbs(cfg.SocketPath) {
		return errors.New("invalid installed recovery API origin or socket identity")
	}
	if _, err := uuid.Parse(cfg.LUKSUUID); err != nil || cfg.RecoveryKeyID == "" || cfg.Scopes < 1 ||
		cfg.Scopes > 1024 || cfg.StopSeconds < 1 || cfg.StopSeconds > 600 || !filepath.IsAbs(cfg.RetainedRoot) || !filepath.IsAbs(cfg.WorkRoot) {
		return errors.New("invalid Linux recovery volume, capacity or stop budget")
	}
	supervisorKey, err := recoverySigner(cfg.AuthoritySeed)
	if err != nil {
		return err
	}
	catalogKey, err := recoverySigner(cfg.CatalogSeed)
	if err != nil {
		return err
	}
	if bytes.Equal(supervisorKey, catalogKey) {
		return errors.New("the recovery catalogue requires its own signing key")
	}
	if len(cfg.DisposalKey) != ed25519.PublicKeySize || bytes.Equal(cfg.DisposalKey, supervisorKey.Public().(ed25519.PublicKey)) ||
		bytes.Equal(cfg.DisposalKey, catalogKey.Public().(ed25519.PublicKey)) {
		return errors.New("retained-scope disposal requires an independent operator public key")
	}
	catalog, err := retention.NewHTTPSCatalog(cfg.CatalogURL, cfg.CatalogSignerID, catalogKey, nil)
	if err != nil {
		return err
	}
	volume := retention.EncryptedMount{LUKSUUID: cfg.LUKSUUID, KeyID: cfg.RecoveryKeyID}
	for _, root := range []string{cfg.WorkRoot, cfg.RetainedRoot} {
		if _, err := volume.Verify(ctx, root); err != nil {
			return fmt.Errorf("verify configured encrypted recovery filesystem: %w", err)
		}
	}
	if cfg.WorkRoot == cfg.RetainedRoot {
		return errors.New("the recovery work and retained records require separate directories")
	}
	store, err := retention.Open(cfg.RetainedRoot, volume, catalog, retention.Budget{Scopes: cfg.Scopes, Bytes: cfg.Bytes})
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	supervisor, err := tofuexec.NewLinuxSupervisor(tofuexec.LinuxSupervisorConfig{
		WorkRoot: cfg.WorkRoot, DelegatedCgroup: cfg.DelegatedCgroup,
		Engine: cfg.Engine, EngineVersion: cfg.EngineVersion, EngineSHA256: cfg.EngineSHA256,
		FirstEngineUID: cfg.FirstEngineUID, FirstEngineGID: cfg.FirstEngineGID, Policy: cfg.Policy,
		AuthorityID: cfg.AuthorityID, Signer: supervisorKey, DisposalKey: cfg.DisposalKey, RunbookVersion: cfg.RunbookVersion,
		StopBudget: time.Duration(cfg.StopSeconds) * time.Second,
	}, store)
	if err != nil {
		return err
	}
	return serveRecoverySocket(ctx, cfg, supervisor)
}

func decodeProtectedRecoveryConfig(path string, cfg *linuxRecoveryConfig) error {
	file, err := openProtectedRecoveryFile(path, 64<<10)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return fmt.Errorf("read installed recovery configuration: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("installed recovery configuration must contain one JSON document")
	}
	return nil
}

func recoverySigner(path string) (ed25519.PrivateKey, error) {
	file, err := openProtectedRecoveryFile(path, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	seed, err := io.ReadAll(io.LimitReader(file, ed25519.SeedSize+1))
	if err != nil || len(seed) != ed25519.SeedSize {
		clear(seed)
		return nil, errors.New("invalid installed recovery signing seed")
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}

func openProtectedRecoveryFile(path string, maximum int64) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("recovery configuration requires a protected absolute path")
	}
	for part := path; ; part = filepath.Dir(part) {
		info, err := os.Lstat(part) //nolint:gosec // examine each ancestor of a cleaned, operator-supplied absolute path
		if err != nil {
			return nil, err
		}
		status, ok := info.Sys().(*syscall.Stat_t)
		if !ok || status.Uid != 0 || (part == path && (!info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > maximum)) ||
			(part != path && (!info.IsDir() || info.Mode().Perm()&0o022 != 0)) {
			return nil, errors.New("installed recovery configuration path is not private and root-owned")
		}
		if part == "/" {
			break
		}
	}
	return os.Open(path) //nolint:gosec // the entire configured path is confirmed root-owned and protected
}
