// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

type catalogMountConfig struct {
	Path     string                             `json:"path"`
	LUKSUUID string                             `json:"luks_uuid"`
	KeyID    string                             `json:"key_id"`
	Volume   *runnercontract.CSIVolumeIdentity  `json:"csi_volume,omitempty"`
	CSITrust *runnercontract.CSIEncryptionTrust `json:"csi_trust,omitempty"`
}

func (v catalogMountConfig) verifier() retention.Verifier {
	if v.Volume != nil && v.CSITrust != nil {
		return retention.CSIMountedVolume{Identity: *v.Volume, Trust: *v.CSITrust, LUKSUUID: v.LUKSUUID}
	}
	return retention.EncryptedMount{LUKSUUID: v.LUKSUUID, KeyID: v.KeyID}
}

type recoveryCatalogConfig struct {
	Listen      string                       `json:"listen,omitempty"`
	TLSCert     string                       `json:"tls_cert,omitempty"`
	TLSKey      string                       `json:"tls_key,omitempty"`
	Catalogue   catalogMountConfig           `json:"catalogue"`
	Vault       catalogMountConfig           `json:"vault,omitempty"`
	Authorities map[string]ed25519.PublicKey `json:"authorities"`
}

func runRecoveryCatalog(ctx context.Context, args []string, path string) error {
	cfgFile, err := openProtectedRecoveryFile(path, 64<<10)
	if err != nil {
		return err
	}
	defer func() { _ = cfgFile.Close() }()
	var config recoveryCatalogConfig
	decoder := json.NewDecoder(cfgFile)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return retention.ErrScopeUnavailable
	}
	if !filepath.IsAbs(config.Catalogue.Path) || config.Catalogue.Volume != nil || config.Catalogue.CSITrust != nil ||
		(config.Vault.Volume == nil) != (config.Vault.CSITrust == nil) {
		return retention.ErrScopeUnavailable
	}
	store, err := retention.OpenCatalogStore(ctx, config.Catalogue.Path, config.Catalogue.verifier(), config.Authorities)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	if args[0] == "recovery-catalog" && len(args) == 1 {
		return serveRecoveryCatalog(ctx, config, store)
	}
	if args[0] != "recovery-copy" || len(args) != 4 || !filepath.IsAbs(config.Vault.Path) {
		return errors.New("usage: recovery-copy RESERVATION_ID SNAPSHOT_KIND OUTPUT_PATH")
	}
	id, err := uuid.Parse(args[1])
	if err != nil {
		return err
	}
	return restoreRecoveryOutput(ctx, args[3], config.Vault, id, retention.SnapshotKind(args[2]), store)
}

func serveRecoveryCatalog(ctx context.Context, cfg recoveryCatalogConfig, store *retention.CatalogStore) error {
	if host, port, err := net.SplitHostPort(cfg.Listen); err != nil || host == "" || port == "" {
		return retention.ErrScopeUnavailable
	}
	pair, err := protectedRecoveryTLSPair(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return err
	}
	service := &http.Server{
		Addr: cfg.Listen, Handler: store,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second,
		IdleTimeout: 20 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	cancel := context.AfterFunc(ctx, func() {
		window, finish := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer finish()
		if err := service.Shutdown(window); err != nil {
			_ = service.Close()
		}
	})
	defer cancel()
	if err := service.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func protectedRecoveryTLSPair(certPath, keyPath string) (tls.Certificate, error) {
	var data [2][]byte
	for index, path := range []string{certPath, keyPath} {
		file, err := openProtectedRecoveryFile(path, 64<<10)
		if err != nil {
			return tls.Certificate{}, err
		}
		data[index], err = io.ReadAll(io.LimitReader(file, 64<<10))
		if err := errors.Join(err, file.Close()); err != nil {
			return tls.Certificate{}, err
		}
	}
	defer clear(data[1])
	return tls.X509KeyPair(data[0], data[1])
}

func restoreRecoveryOutput(ctx context.Context, path string, vault catalogMountConfig, id uuid.UUID, kind retention.SnapshotKind, store *retention.CatalogStore) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return retention.ErrScopeUnavailable
	}
	dir := filepath.Dir(path)
	parent, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	staging := ".restore-" + uuid.NewString()
	out, err := parent.OpenFile(staging, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		_ = out.Close()
		_ = parent.Remove(staging)
	}()
	snapshot, err := store.RestoreOffline(ctx, id, kind, vault.Path, vault.verifier(), out)
	if err != nil {
		return err
	}
	if err := errors.Join(out.Sync(), out.Close()); err != nil {
		return err
	}
	if err := parent.Link(staging, filepath.Base(path)); err != nil {
		return err
	}
	metadata, err := parent.Open(".")
	if err != nil {
		return err
	}
	if err := errors.Join(metadata.Sync(), metadata.Close()); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(snapshot)
}
