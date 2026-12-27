// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor/sshkey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/knownhosts"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
)

// hostAlias is the one name under which a clone's host keys are written and looked up, so that neither
// the port nor the address that is dialed decides which key is trusted.
const hostAlias = "stackweaver-git-server"

// sshRemote is the remote of an SSH clone (#1658, D4, D5). ssh reads no configuration file, trusts the
// connection's host keys only, dials address when it is valid, and uses the key through an agent that
// answers what Git itself started. The returned function removes the key and every file.
func (c *cloner) sshRemote(src *runnercontract.CloneSource, address netip.Addr) (gitRemote, func(), error) {
	none := gitRemote{}
	client, err := exec.LookPath(c.ssh)
	if err != nil {
		return none, nil, errors.New("the SSH client is required for an SSH capture")
	}
	if strings.TrimSpace(src.KnownHosts) == "" {
		return none, nil, errors.New("an SSH clone needs the connection's pinned host key")
	}
	if src.SSHPrivateKey == "" {
		return none, nil, errors.New("an SSH clone needs the connection's deploy key")
	}
	at, err := gitremote.ParseAddress(src.URL)
	if err != nil {
		return none, nil, fmt.Errorf("refusing the repository's address: %w", err)
	}
	trusted, err := knownhosts.Parse(src.KnownHosts, at.Host, at.Port)
	if err != nil {
		return none, nil, &gitremote.Error{Class: models.VCSErrorHostKey}
	}
	dir, err := sshkey.TempDir(c.secretDir, "ssh-")
	if err != nil {
		return none, nil, fmt.Errorf("creating the directory of the SSH clone: %w", err)
	}
	remove := func() { _ = os.RemoveAll(dir) }
	hosts := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(hosts, []byte(trusted.Lines(hostAlias)), 0o600); err != nil {
		remove()
		return none, nil, fmt.Errorf("writing the pinned host keys: %w", err)
	}
	key, err := sshkey.Serve(dir, src.SSHPrivateKey, 0)
	if err != nil {
		remove()
		return none, nil, err
	}
	options := append([]string{
		"-F", "/dev/null", "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey", "-o", "BatchMode=yes",
		"-o", "HostKeyAlias=" + hostAlias, "-o", "CheckHostIP=no", "-o", "UserKnownHostsFile=" + hosts, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
		"-o", "ProxyCommand=none", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
	}, key.Options()...)
	if address.IsValid() {
		options = append(options, "-o", "HostName="+address.String())
	}
	command := shellQuote(client)
	for _, option := range options {
		command += " " + shellQuote(option)
	}
	return gitRemote{ssh: command, key: key}, func() { key.Close(); remove() }, nil
}

func shellQuote(arg string) string {
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}
