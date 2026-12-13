// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/michielvha/stackweaver/core/services/state/sourcegate"
)

type sourceGateInstallation struct {
	Scope      sourcegate.Config `json:"scope"`
	Listen     string            `json:"listen"`
	TLSCert    string            `json:"tls_cert"`
	TLSKey     string            `json:"tls_key"`
	UpstreamCA string            `json:"upstream_ca,omitempty"`
}

func runRecoverySourceGate(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: recovery-source-gate CONFIG_PATH")
	}
	file, err := openProtectedRecoveryFile(args[0], 64<<10)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	var cfg sourceGateInstallation
	decoder := json.NewDecoder(io.LimitReader(file, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return errors.New("invalid source recovery gate configuration")
	}
	if host, port, err := net.SplitHostPort(cfg.Listen); err != nil || host == "" || port == "" {
		return errors.New("an explicit private source recovery listen address is required")
	}
	pair, err := protectedRecoveryTLSPair(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return err
	}
	var roots *x509.CertPool
	if cfg.UpstreamCA != "" {
		ca, err := openProtectedRecoveryFile(cfg.UpstreamCA, 64<<10)
		if err != nil {
			return err
		}
		certificate, err := io.ReadAll(io.LimitReader(ca, 64<<10))
		if err := errors.Join(err, ca.Close()); err != nil {
			return err
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(certificate) {
			return errors.New("invalid source recovery upstream trust anchor")
		}
	}
	client := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: time.Until(cfg.Scope.ExpiresAt),
		TLSHandshakeTimeout:   10 * time.Second,
	}
	handler, err := sourcegate.New(cfg.Scope, client)
	if err != nil {
		return err
	}
	lifetime, stop := context.WithDeadline(ctx, cfg.Scope.ExpiresAt)
	defer stop()
	srv := &http.Server{
		Addr: cfg.Listen, Handler: handler, MaxHeaderBytes: 16 << 10,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       time.Until(cfg.Scope.ExpiresAt),
		WriteTimeout:      time.Until(cfg.Scope.ExpiresAt),
		IdleTimeout:       30 * time.Second,
	}
	cancel := context.AfterFunc(lifetime, func() {
		drain, finish := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer finish()
		if err := srv.Shutdown(drain); err != nil {
			_ = srv.Close()
		}
	})
	defer cancel()
	if err := srv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
