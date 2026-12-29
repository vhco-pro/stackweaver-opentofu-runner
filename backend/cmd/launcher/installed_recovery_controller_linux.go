// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
)

type containerRecoveryControllerConfig struct {
	SocketPath    string                       `json:"socket_path"`
	LauncherUID   uint32                       `json:"launcher_uid"`
	LauncherGID   uint32                       `json:"launcher_gid"`
	EngineSocket  string                       `json:"engine_socket"`
	Records       string                       `json:"record_directory"`
	Vault         string                       `json:"retained_records"`
	HostUID       int                          `json:"host_executor_uid"`
	HostGID       int                          `json:"host_executor_gid"`
	ContainerRoot int                          `json:"container_root_host_uid"`
	Slot          driver.ContainerRecoverySlot `json:"slot"`
	Template      map[string]any               `json:"placement_template"`
	LUKSUUID      string                       `json:"luks_uuid"`
	RecoveryKeyID string                       `json:"recovery_key_id"`
	AuthorityID   string                       `json:"authority_id"`
	AuthoritySeed string                       `json:"authority_seed_file"`
	CatalogURL    string                       `json:"catalog_url"`
	CatalogSigner string                       `json:"catalog_signer_id"`
	CatalogSeed   string                       `json:"catalog_seed_file"`
	DisposalKey   ed25519.PublicKey            `json:"disposal_public_key"`
}

func runContainerRecoveryController(ctx context.Context, path string) error {
	if os.Geteuid() != 0 {
		return driver.ErrContainerRecoveryUnavailable
	}
	input, err := openProtectedRecoveryFile(path, 64<<10)
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	var cfg containerRecoveryControllerConfig
	decoder := json.NewDecoder(input)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return driver.ErrContainerRecoveryUnavailable
	}
	if !filepath.IsAbs(cfg.SocketPath) || filepath.Clean(cfg.SocketPath) != cfg.SocketPath ||
		cfg.LauncherUID == 0 || cfg.LauncherGID == 0 || !filepath.IsAbs(cfg.Vault) || !filepath.IsAbs(cfg.Records) {
		return driver.ErrContainerRecoveryUnavailable
	}
	authority, err := recoverySigner(cfg.AuthoritySeed)
	if err != nil {
		return err
	}
	catalogueKey, err := recoverySigner(cfg.CatalogSeed)
	if err != nil {
		return err
	}
	catalogue, err := retention.NewHTTPSCatalog(cfg.CatalogURL, cfg.CatalogSigner, catalogueKey, nil)
	if err != nil {
		return err
	}
	volume := retention.EncryptedMount{LUKSUUID: cfg.LUKSUUID, KeyID: cfg.RecoveryKeyID}
	for _, path := range []string{cfg.Records, cfg.Vault, cfg.Slot.RetainedSource} {
		if _, err := volume.Verify(ctx, path); err != nil {
			return err
		}
	}
	vault, err := retention.Open(cfg.Vault, volume, catalogue, retention.Budget{Scopes: 1, Bytes: 5 * retention.MaxSnapshotBytes})
	if err != nil {
		return err
	}
	defer func() { _ = vault.Close() }()
	controller, closeController, err := openContainerRecoveryHost(containerRecoveryHostConfig{
		EngineSocket: cfg.EngineSocket, RecordDirectory: cfg.Records, AuthorityID: cfg.AuthorityID, Signer: authority, DisposalKey: cfg.DisposalKey,
		Slot: cfg.Slot, PlacementTemplate: cfg.Template, HostUID: cfg.HostUID, HostGID: cfg.HostGID, ContainerRootUID: cfg.ContainerRoot,
	}, vault)
	if err != nil {
		return err
	}
	defer closeController()
	return serveContainerRecoveryController(ctx, cfg, controller)
}

type controllerPlacementRequest struct {
	AllocationID string `json:"allocation_id,omitempty"`
	ContainerID  string `json:"container_id,omitempty"`
	RunID        string `json:"run_id,omitempty"`
	Attempt      int    `json:"attempt,omitempty"`
	HoldID       string `json:"hold_id,omitempty"`
}

func serveContainerRecoveryController(ctx context.Context, cfg containerRecoveryControllerConfig, controller containerRecoveryController) error {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: cfg.SocketPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close() }()
	if err := os.Chown(cfg.SocketPath, 0, int(cfg.LauncherGID)); err != nil {
		return err
	}
	if err := os.Chmod(cfg.SocketPath, 0o660); err != nil { //nolint:gosec // the listener independently verifies the configured peer UID
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("POST /reserve", controllerHandler(controller.Reserve))
	mux.Handle("POST /attach", controllerHandler(func(ctx context.Context, req controllerPlacementRequest) (struct{}, error) {
		return struct{}{}, controller.Attach(ctx, req.AllocationID, req.ContainerID, req.Attempt)
	}))
	mux.Handle("POST /remove", controllerHandler(func(ctx context.Context, req controllerPlacementRequest) (struct{}, error) {
		return struct{}{}, controller.CanRemove(ctx, req.placement())
	}))
	mux.Handle("POST /placement", controllerHandler(func(ctx context.Context, req controllerPlacementRequest) (any, error) {
		return controller.Placement(ctx, req.RunID, req.Attempt, req.placement())
	}))
	mux.Handle("POST /isolation", controllerHandler(func(ctx context.Context, req controllerPlacementRequest) (any, error) {
		return controller.Isolation(ctx, req.placement(), req.HoldID)
	}))
	mux.Handle("POST /dispose", controllerHandler(controller.Dispose))
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 16 << 10}
	stopped := make(chan struct{})
	cancelStop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
	})
	defer cancelStop()
	if err := server.Serve(protectedRecoveryListener{listener, cfg.LauncherUID}); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped
	return nil
}

func (r controllerPlacementRequest) placement() driver.Placement {
	return driver.Placement{ID: r.ContainerID, Labels: map[string]string{driver.LabelRecoveryPlacement: r.AllocationID}}
}

func controllerHandler[Request any, Reply any](handle func(context.Context, Request) (Reply, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req Request
		parser := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		parser.DisallowUnknownFields()
		if err := parser.Decode(&req); err != nil || !errors.Is(parser.Decode(new(any)), io.EOF) {
			http.Error(w, "invalid container recovery request", http.StatusBadRequest)
			return
		}
		reply, err := handle(r.Context(), req)
		if err != nil {
			http.Error(w, "container recovery operation unavailable", http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply) //nolint:errchkjson // the status is already sent; the caller fails to decode a short reply
	}
}
