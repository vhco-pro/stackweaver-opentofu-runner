// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// errRefNotABranch refuses a tag of the approved branch's name.
//
//nolint:staticcheck // ST1005: a sentence the user reads as the sync's outcome
var errRefNotABranch = errors.New("The inventory's ref is not a branch; a credential is used only with a branch")

// credentialEnv returns the variables of the inventory's credential for the plugin the file of the
// clone repo configures, its files written to the secret directory (#1320, D3). It fails, before
// anything runs with the credential, when the credential may not be used with that file (D4).
func credentialEnv(ctx context.Context, cl *cloner, arts *runnercontract.WorkItemArtifacts, repo, file string, secrets *executor.SecretDir, mask *outputmask.Mask) ([]string, error) {
	if err := cl.requireApproved(ctx, repo, branchOf(arts.Clone), arts.Clone.Commit); err != nil {
		return nil, err
	}
	content, err := os.ReadFile(file) //nolint:gosec // G304: a file of this work item's own clone
	if err != nil {
		return nil, fmt.Errorf("reading the inventory file: %w", err)
	}
	mask.AddInventory(string(content))
	if err := runnercontract.CheckInventoryCredentialPlugin(arts.Inventory.CredentialType, content); err != nil {
		return nil, err
	}
	_, env, err := materialize(arts.Inventory, secrets)
	return env, err
}
