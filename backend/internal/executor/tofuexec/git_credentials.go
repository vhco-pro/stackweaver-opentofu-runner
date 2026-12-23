// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"context"
	"fmt"
	"slices"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/gitbroker"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// gitCredentialWindow is what the broker needs from the API: one credential per repository fetch,
// and the call that closes the job attempt's window once init has returned.
type gitCredentialWindow interface {
	gitbroker.Asker
	CloseGitCredentialWindow(ctx context.Context) error
}

// jobGitCredentials adapts the executor client to one job.
type jobGitCredentials struct {
	c     *executor.Client
	jobID string
}

func (j jobGitCredentials) GitCredential(ctx context.Context, req runnercontract.GitCredentialRequest) (runnercontract.GitCredentialAnswer, bool, error) {
	return j.c.GitCredential(ctx, j.jobID, req)
}

func (j jobGitCredentials) CloseGitCredentialWindow(ctx context.Context) error {
	return j.c.CloseGitCredentialWindow(ctx, j.jobID)
}

// initWithGitCredentials runs init with the git credential broker serving (#1384). The broker's
// settings follow env, so they win over anything the workspace set; env itself is not changed, so
// plan and apply never see the broker. When init returns, the socket closes and the API window
// closes; a window that cannot be closed fails the run. Every served secret is scrubbed from init's
// output, which becomes the run's error message on failure.
func initWithGitCredentials(ctx context.Context, window gitCredentialWindow, secretDir, binary string, env []string,
	logf func(string), runInit func(env []string, started func(pid int)) ([]byte, error),
) ([]byte, error) {
	broker, err := gitbroker.Start(ctx, secretDir, window, logf)
	if err != nil {
		return nil, fmt.Errorf("starting the git credential broker: %w", err)
	}
	out, initErr := runInit(slices.Concat(env, broker.Env(binary)), broker.SetRoot)
	broker.Close()
	out = broker.Scrub(out)
	if closeErr := window.CloseGitCredentialWindow(context.WithoutCancel(ctx)); closeErr != nil {
		return out, fmt.Errorf("closing the git credential window before the next phase: %w", closeErr)
	}
	return out, initErr
}
