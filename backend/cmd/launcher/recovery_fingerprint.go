// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
)

func writeRecoveryFingerprint(args []string, output io.Writer) error {
	firstState := len(args) == 2 && args[0] == "--first-state"
	if firstState {
		args = args[1:]
	}
	if len(args) != 1 {
		return errors.New("usage: recovery-fingerprint [--first-state] STATE_PATH")
	}
	file, err := os.Open(args[0]) //nolint:gosec // the operator supplies the local recovery file
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	limit := (runnercontract.PublicationProfile{Name: runnercontract.PublicationLarge}).DecodedLimit()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return errors.New("recovery fingerprint requires a regular state file within the large publication limit")
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return errors.New("could not read the bounded recovery state file")
	}
	defer clear(raw)
	candidate, err := state.ParseReconciledCandidate(raw, firstState)
	if err != nil {
		return errors.New("invalid recovery state document")
	}
	retained := sha256.Sum256(raw)
	return json.NewEncoder(output).Encode(struct {
		CandidateSHA256 string `json:"candidate_sha256"`
		CandidateSerial int64  `json:"candidate_serial"`
		RetainedSHA256  string `json:"retained_sha256"`
	}{
		CandidateSHA256: hex.EncodeToString(candidate.Digest[:]),
		CandidateSerial: candidate.Serial,
		RetainedSHA256:  hex.EncodeToString(retained[:]),
	})
}
