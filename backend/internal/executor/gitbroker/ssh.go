// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package gitbroker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// uploadPackRe is the one remote command a module fetch runs: git-upload-pack with a quoted path.
var uploadPackRe = regexp.MustCompile(`^git-upload-pack '(/?[A-Za-z0-9._~/-]+)'$`)

type sshTarget struct {
	user, host, port, path, remote string
	family                         string
}

// parseSSHArgs reads the arguments Git passes an OpenSSH-variant command: optional -o SendEnv,
// -p port, -4 or -6, then [user@]host and the remote command. Anything else is refused, so the
// caller cannot slip an option such as ProxyCommand to ssh.
func parseSSHArgs(args []string) (sshTarget, error) {
	var t sshTarget
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		switch args[i] {
		case "-o":
			if i+1 >= len(args) || args[i+1] != "SendEnv=GIT_PROTOCOL" {
				return t, errors.New("refusing an ssh option")
			}
			i += 2
		case "-p":
			if i+1 >= len(args) {
				return t, errors.New("-p without a port")
			}
			if n, err := strconv.Atoi(args[i+1]); err != nil || n < 1 || n > 65535 {
				return t, errors.New("refusing the port")
			}
			t.port = args[i+1]
			i += 2
		case "-4", "-6":
			t.family = args[i]
			i++
		default:
			return t, fmt.Errorf("refusing ssh option %q", args[i])
		}
	}
	if len(args)-i != 2 {
		return t, errors.New("expected a host and a remote command")
	}
	dest, remote := args[i], args[i+1]
	if user, host, ok := strings.Cut(dest, "@"); ok {
		t.user, t.host = user, host
	} else {
		t.host = dest
	}
	if t.host == "" || strings.HasPrefix(t.host, "-") || strings.ContainsAny(t.host+t.user, " /\\'\"") {
		return t, errors.New("refusing the host")
	}
	m := uploadPackRe.FindStringSubmatch(remote)
	if m == nil {
		return t, errors.New("the Git SSH wrapper only fetches: refusing the remote command")
	}
	t.path, t.remote = strings.TrimPrefix(m[1], "/"), remote
	if strings.Contains(t.path, "..") {
		return t, errors.New("refusing the repository path")
	}
	return t, nil
}

// SSHMain is the launcher's git-ssh mode: Git's SSH command during tofu init. It first makes itself
// non-dumpable, so no other process of the same user can read its memory or descriptors.
func SSHMain(args []string) int {
	if err := protectProcess(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "stackweaver git-ssh: "+err.Error())
		return 128
	}
	return sshMain(args, os.Stderr, "ssh")
}

func sshMain(args []string, stderr io.Writer, sshBinary string) int {
	t, err := parseSSHArgs(args)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "stackweaver git-ssh: "+err.Error()+" (the Git SSH wrapper only fetches modules)")
		return 128
	}
	host := t.host
	if t.port != "" && t.port != "22" {
		host += ":" + t.port
	}
	answer, ok := request(runnercontract.GitCredentialRequest{Protocol: "ssh", Host: host, Path: t.path})
	bin, err := exec.LookPath(sshBinary)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "stackweaver git-ssh: the launcher's toolchain has no SSH client (ssh); install openssh-client to fetch git::ssh modules")
		return 128
	}
	// A private directory for what ssh reads by path: the known hosts and the key's public half,
	// both public, and the agent socket that hands the private key to this process's ssh alone.
	dir, err := os.MkdirTemp("", "git-ssh-")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "stackweaver git-ssh: "+err.Error())
		return 128
	}
	defer func() { _ = os.RemoveAll(dir) }()
	knownHosts := PinnedKnownHosts()
	if ok && answer.KnownHosts != "" {
		knownHosts += "\n" + answer.KnownHosts + "\n"
	}
	hostsFile := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(hostsFile, []byte(knownHosts), 0o600); err != nil {
		_, _ = fmt.Fprintln(stderr, "stackweaver git-ssh: "+err.Error())
		return 128
	}
	sshArgs := []string{
		"-F", "/dev/null", "-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile=" + hostsFile, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "SendEnv=GIT_PROTOCOL",
	}
	if ok && answer.PrivateKey != "" {
		agentArgs, stop, err := serveKey(dir, []byte(answer.PrivateKey))
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "stackweaver git-ssh: "+err.Error())
			return 128
		}
		defer stop()
		sshArgs = append(sshArgs, agentArgs...)
	} else {
		sshArgs = append(sshArgs, "-o", "IdentityAgent=none", "-o", "IdentityFile=none")
	}
	if t.port != "" {
		sshArgs = append(sshArgs, "-p", t.port)
	}
	if t.family != "" {
		sshArgs = append(sshArgs, t.family)
	}
	dest := t.host
	if t.user != "" {
		dest = t.user + "@" + t.host
	}
	sshArgs = append(sshArgs, "--", dest, t.remote)
	cmd := exec.CommandContext(context.Background(), bin, sshArgs...) //nolint:gosec // the arguments were parsed and rebuilt above
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		_, _ = fmt.Fprintln(stderr, "stackweaver git-ssh: "+err.Error())
		return 128
	}
	return 0
}

// serveKey holds the private key in this process and serves it through an ssh-agent socket in dir,
// answering only peers that descend from this process (its ssh). It returns the ssh options that use
// it and a stop function.
func serveKey(dir string, pemKey []byte) ([]string, func(), error) {
	raw, err := ssh.ParseRawPrivateKey(pemKey)
	if err != nil {
		return nil, nil, errors.New("the served SSH key does not parse")
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, nil, errors.New("the served SSH key does not parse")
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: raw}); err != nil {
		return nil, nil, fmt.Errorf("holding the SSH key: %w", err)
	}
	pubFile := filepath.Join(dir, "key.pub")
	if err := os.WriteFile(pubFile, ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o600); err != nil {
		return nil, nil, err
	}
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return nil, nil, fmt.Errorf("serving the SSH key: %w", err)
	}
	self := os.Getpid()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				if descendsFrom(conn, self) != nil {
					return // only this process's own ssh may use the key
				}
				_ = agent.ServeAgent(keyring, conn)
			}()
		}
	}()
	stop := func() {
		_ = ln.Close()
		wg.Wait()
		_ = keyring.RemoveAll()
	}
	return []string{"-o", "IdentityAgent=" + sock, "-o", "IdentityFile=" + pubFile}, stop, nil
}
