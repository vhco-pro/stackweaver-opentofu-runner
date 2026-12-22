// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"context"
	"os/exec"

	"github.com/michielvha/stackweaver/backend/internal/launcher/jobproc"
)

var auxiliaryCommandEntry string

// SetAuxiliaryCommandEntry configures the installed OCI transition before the
// in-process launcher starts accepting jobs.
func SetAuxiliaryCommandEntry(path string) {
	auxiliaryCommandEntry = path
}

// AuxiliaryCommand starts an ordinary job's subprocess outside the recovery
// supervisor's policy while preserving its existing args, context and streams.
// The command runs in a session and process group of its own, and its context's
// end kills the whole group (#1426); a caller may still set another cmd.Cancel.
func AuxiliaryCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // the executor supplies the tool and arguments without a shell
	if auxiliaryCommandEntry != "" && cmd.Err == nil {
		cmd = exec.CommandContext(ctx, auxiliaryCommandEntry, //nolint:gosec // the installation pins the auxiliary entry point
			append([]string{"recovery-aux-exec", cmd.Path}, args...)...)
	}
	jobproc.Isolate(cmd)
	return cmd
}
