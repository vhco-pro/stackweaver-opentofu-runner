// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/backend/internal/executor/tofuexec"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

const csiPoolMount = "/var/lib/stackweaver-recovery/pool"

type csiPoolConfig struct {
	APIServer       string                            `json:"api_server"`
	APITrustFile    string                            `json:"api_trust_file"`
	APITokenFile    string                            `json:"api_token_file"`
	LedgerNamespace string                            `json:"ledger_namespace"`
	LedgerName      string                            `json:"ledger_name"`
	LedgerUID       string                            `json:"ledger_uid"`
	Trust           runnercontract.CSIEncryptionTrust `json:"trust"`
	Slots           map[string]ociRecoveryConfig      `json:"slots"`
}

type csiRecoveryPool struct {
	allocator driver.RetainedVolumePool
	volumes   []runnercontract.CSIVolumeIdentity
	trust     runnercontract.CSIEncryptionTrust
	slots     map[runnercontract.CSIVolumeIdentity]*tofuexec.LinuxSupervisor
}

func openConfiguredCSIPool(ctx context.Context, input []byte) (ociSupervisor, func(), error) {
	var document struct {
		Pool csiPoolConfig `json:"pool"`
	}
	if err := decodeProtectedOCIDocument(input, &document); err != nil {
		return nil, nil, err
	}
	cfg := document.Pool
	if len(cfg.Slots) == 0 || len(cfg.Slots) > 24 || cfg.LedgerNamespace == "" || cfg.LedgerName == "" {
		return nil, nil, retention.ErrScopeUnavailable
	}
	if id, err := uuid.Parse(cfg.LedgerUID); err != nil || id == uuid.Nil {
		return nil, nil, retention.ErrScopeUnavailable
	}
	transport, token, err := installedKubernetesAccess(cfg.APIServer, cfg.APITrustFile, cfg.APITokenFile, readProtectedOCIFile)
	if err != nil {
		return nil, nil, err
	}
	out := &csiRecoveryPool{
		allocator: driver.NewRetainedVolumePool(cfg.APIServer, transport, token, cfg.LedgerNamespace, cfg.LedgerName, cfg.LedgerUID),
		trust:     cfg.Trust, slots: make(map[runnercontract.CSIVolumeIdentity]*tofuexec.LinuxSupervisor),
	}
	var opened []func()
	closeStores := func() {
		for _, closeStore := range opened {
			closeStore()
		}
	}
	if err := out.openSlots(ctx, cfg, &opened); err != nil {
		closeStores()
		return nil, nil, err
	}
	return out, closeStores, nil
}

func (p *csiRecoveryPool) openSlots(ctx context.Context, cfg csiPoolConfig, opened *[]func()) error {
	var original [5]string
	groups := make(map[string]bool)
	handles := make(map[[2]string]bool)
	for name, slot := range cfg.Slots {
		mount := filepath.Join(csiPoolMount, name)
		if !validCSISlot(name) || slot.CSIVolume == nil || slot.CSIVolume.Namespace == cfg.LedgerNamespace ||
			slot.Driver != driver.NameInProcess || slot.PodUID == "" || slot.ProcessPolicy.AppArmorProfile == "" ||
			slot.WorkRoot != filepath.Join(mount, "work") || slot.RetainedRoot != filepath.Join(mount, "vault") ||
			slot.Engine != filepath.Join("/usr/local/libexec/stackweaver-recovery/pool", name, "tofu") ||
			groups[slot.DelegatedGroup] {
			return retention.ErrScopeUnavailable
		}
		identity := *slot.CSIVolume
		handle := [2]string{identity.Provisioner, identity.Handle}
		runtime := [5]string{slot.PodUID, slot.NodeUID, slot.ContainerID, slot.OriginalBoot, slot.ProcessPolicy.AppArmorProfile}
		if (len(p.volumes) > 0 && runtime != original) || handles[handle] {
			return retention.ErrScopeUnavailable
		}
		original = runtime
		groups[slot.DelegatedGroup] = true
		handles[handle] = true
		slot.CSITrust = &p.trust
		supervisor, closeStore, err := openConfiguredOCIRecovery(ctx, slot)
		if err != nil {
			return err
		}
		*opened = append(*opened, closeStore)
		p.volumes = append(p.volumes, identity)
		p.slots[identity] = supervisor
	}
	return nil
}

func validCSISlot(name string) bool {
	number, prefix := strings.CutPrefix(name, "slot-")
	if !prefix || len(number) != 2 || number[0] < '0' || number[0] > '9' || number[1] < '0' || number[1] > '9' {
		return false
	}
	slot, _ := strconv.Atoi(number)
	return slot < 24
}

func (p *csiRecoveryPool) Prepare(ctx context.Context, job tofuexec.Job, artifacts *runnercontract.TofuArtifacts, fetch tofuexec.FetchMutationArtifact) (tofuexec.PreparedMutation, error) {
	if artifacts == nil || artifacts.MutationClaim == nil || artifacts.MutationClaim.RunID != job.ID ||
		artifacts.MutationClaim.Driver != driver.NameInProcess || artifacts.StateInput == nil || artifacts.Plan == nil || fetch == nil {
		return nil, retention.ErrScopeUnavailable
	}
	allocation, err := p.allocator.Reserve(ctx, job.ID, artifacts.MutationClaim.Attempt, p.volumes, p.trust)
	if err != nil {
		return nil, err
	}
	supervisor := p.slots[allocation.Volume]
	if supervisor == nil {
		return nil, retention.ErrScopeUnavailable
	}
	return supervisor.Prepare(ctx, job, artifacts, fetch)
}

func (p *csiRecoveryPool) Placement(ctx context.Context, jobID string, attempt int, placement driver.Placement) (runnercontract.MutationPlacement, error) {
	allocation, err := p.allocator.Allocation(ctx, jobID, attempt)
	if err != nil {
		return runnercontract.MutationPlacement{}, err
	}
	supervisor := p.slots[allocation.Volume]
	if supervisor == nil {
		return runnercontract.MutationPlacement{}, retention.ErrScopeUnavailable
	}
	return supervisor.Placement(ctx, jobID, attempt, placement.ID)
}

func (p *csiRecoveryPool) Isolation(ctx context.Context, placement driver.Placement, holdID string) (runnercontract.MutationIsolationRequest, error) {
	id, err := uuid.Parse(holdID)
	if err != nil || id == uuid.Nil {
		return runnercontract.MutationIsolationRequest{}, retention.ErrIsolationUnconfirmed
	}
	for _, supervisor := range p.slots {
		if proof, err := supervisor.Isolation(ctx, placement.ID, holdID); err == nil {
			return proof, nil
		}
	}
	return runnercontract.MutationIsolationRequest{}, retention.ErrIsolationUnconfirmed
}

type readKubernetesFile func(string, int64) ([]byte, error)

func installedKubernetesAccess(server, trustPath, tokenPath string, read readKubernetesFile) (*http.Client, func() (string, error), error) {
	endpoint, err := url.Parse(server)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.Path != "" ||
		endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, nil, retention.ErrScopeUnavailable
	}
	ca, err := read(trustPath, 64<<10)
	if err != nil {
		return nil, nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, nil, retention.ErrScopeUnavailable
	}
	transport := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return transport, func() (string, error) {
		data, err := read(tokenPath, 64<<10)
		defer clear(data)
		return strings.TrimSpace(string(data)), err
	}, nil
}
