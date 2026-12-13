// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"crypto/ed25519"
	"encoding/json"
	"sort"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

type mutationProgress map[string]runnercontract.MutationResourceProgress

func (p mutationProgress) observe(line []byte) {
	var event struct {
		Module string `json:"@module"`
		Type   string `json:"type"`
		Hook   struct {
			Action   string `json:"action"`
			Resource struct {
				Address string `json:"addr"`
			} `json:"resource"`
		} `json:"hook"`
	}
	if json.Unmarshal(line, &event) != nil || event.Module != "tofu.ui" {
		return
	}
	address, action := event.Hook.Resource.Address, event.Hook.Action
	if len(address) == 0 || len(address) > 512 {
		return
	}
	previous, known := p[address]
	if !known && len(p) >= 400 {
		return
	}
	if action == "" {
		action = previous.Action
	}
	switch action {
	case "create", "update", "delete", "replace":
	default:
		return
	}
	var status string
	switch event.Type {
	case "apply_start", "apply_progress":
		status = "applying"
	case "apply_complete":
		status = "completed"
	case "apply_errored":
		status = "failed"
	default:
		return
	}
	p[address] = runnercontract.MutationResourceProgress{Address: address, Action: action, Status: status}
}

func (p mutationProgress) signed(receipt runnercontract.MutationAdmissionReceipt, proof runnercontract.MutationPreparation, signer ed25519.PrivateKey) *runnercontract.SignedMutationProgress {
	if len(p) == 0 {
		return nil
	}
	addresses := make([]string, 0, len(p))
	for address := range p {
		addresses = append(addresses, address)
	}
	sort.Strings(addresses)
	rows := make([]runnercontract.MutationResourceProgress, 0, len(addresses))
	for _, address := range addresses {
		rows = append(rows, p[address])
	}
	progress := runnercontract.MutationProgress{
		HoldID: receipt.HoldID, RunID: proof.RunID, Attempt: proof.Attempt,
		PreparationSHA256: receipt.PreparationSHA256, Resources: rows,
	}
	wire, err := json.Marshal(progress)
	if err != nil || len(wire) > runnercontract.MaxMutationProgressBytes {
		return nil
	}
	return &runnercontract.SignedMutationProgress{Evidence: wire, Signature: ed25519.Sign(signer, append([]byte(runnercontract.MutationProgressDomain), wire...))}
}
