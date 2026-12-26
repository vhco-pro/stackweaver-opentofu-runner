// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// newSyncMask masks the secrets a work item was given: the credential of its clone, and those in the
// files and the environment of its ansible-inventory run.
func newSyncMask(arts *runnercontract.WorkItemArtifacts) *outputmask.Mask {
	m := &outputmask.Mask{}
	if c := arts.Clone; c != nil {
		m.Add(c.Token, c.SSHPrivateKey)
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
