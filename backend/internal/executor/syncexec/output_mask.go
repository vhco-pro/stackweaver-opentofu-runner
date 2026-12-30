// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"encoding/base64"

	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// newSyncMask masks the secrets a work item was given: the credential of its clone, and those in the
// files and the environment of its ansible-inventory run.
func newSyncMask(arts *runnercontract.WorkItemArtifacts) *outputmask.Mask {
	m := &outputmask.Mask{}
	if c := arts.Clone; c != nil {
		m.AddSecrets(c.Token, c.SSHPrivateKey)
		if c.Token != "" {
			// Git servers can repeat the HTTP Basic credential in diagnostics or commit metadata.
			m.AddSecrets(base64.StdEncoding.EncodeToString([]byte(c.Username + ":" + c.Token)))
		}
	}
	if c := arts.CostEstimate; c != nil {
		m.AddSecrets(c.PricesToken)
		m.AddURLs(c.PricesURL)
	}
	if cmd := arts.Inventory; cmd != nil {
		m.AddEnv(cmd.Env)
		for _, content := range cmd.Files {
			m.AddFile(content)
		}
		if cmd.CredentialType != "" {
			m.AddSecrets(cmd.CredentialSecrets()...)
		}
	}
	return m
}
