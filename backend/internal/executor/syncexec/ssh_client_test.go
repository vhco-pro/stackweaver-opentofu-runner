// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
)

func TestSSHCloneRequiresInstalledClient(t *testing.T) {
	server := gitfixture.NewSSH(t)
	cloner, calls := newTestCloner(t, t.TempDir())
	cloner.ssh = filepath.Join(t.TempDir(), "missing-ssh")
	if _, err := exec.LookPath(cloner.ssh); err == nil {
		t.Fatal("the test requires the SSH client to be absent")
	}
	key, err := gitremote.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	source := &runnercontract.CloneSource{
		URL: server.Address + "/r.git", KnownHosts: server.KnownHosts(), SSHPrivateKey: key.Private,
	}
	_, err = cloner.clone(t.Context(), source, filepath.Join(t.TempDir(), "repo"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "the SSH client is required for an SSH capture") || len(*calls) != 0 {
		t.Fatalf("SSH capture returned %v after %d Git commands", err, len(*calls))
	}
}

func TestShellQuoteApostrophe(t *testing.T) {
	if got := shellQuote("operator's ssh"); got != `'operator'\''s ssh'` {
		t.Fatalf("quoted path = %q", got)
	}
}
