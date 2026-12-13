// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryFingerprintSeparatesFileDigestFromCandidate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "retained.tfstate")
	state := []byte(`{"version":4,"terraform_version":"1.13.1","serial":3,"lineage":"test-lineage","outputs":{},"resources":[]}`)
	if err := os.WriteFile(path, state, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := writeRecoveryFingerprint([]string{path}, &out); err != nil {
		t.Fatal(err)
	}
	var result struct {
		CandidateSHA256 string `json:"candidate_sha256"`
		CandidateSerial int64  `json:"candidate_serial"`
		RetainedSHA256  string `json:"retained_sha256"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	exact := sha256.Sum256(state)
	if result.RetainedSHA256 != hex.EncodeToString(exact[:]) || result.CandidateSerial != 3 || len(result.CandidateSHA256) != 64 || result.CandidateSHA256 == result.RetainedSHA256 {
		t.Fatalf("unexpected fingerprint result: %#v", result)
	}
}
