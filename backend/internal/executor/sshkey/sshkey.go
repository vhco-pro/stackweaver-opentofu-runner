// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package sshkey lets one ssh program use a private key that it never sees: the key stays in this
// process's memory and answers through an agent socket, to that program alone (#1384, #1419). OpenSSH
// closes the descriptors it inherits, so a key cannot be handed over as one, and a file or a descriptor
// path would show it to every process of the same user.
package sshkey

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// ErrNotDescendant is that of a peer that does not descend from the process that may connect.
var ErrNotDescendant = errors.New("the peer does not descend from the process that may connect")

const socketName = "agent.sock"

// TempDir creates a private directory for Serve. The caller removes it after closing the agent.
func TempDir(parent, prefix string) (string, error) {
	dir, err := os.MkdirTemp(parent, prefix)
	if err != nil {
		return "", fmt.Errorf("creating the SSH agent directory: %w", err)
	}
	// Leave room within the Unix socket path limit even with a long work root or TMPDIR.
	if len(filepath.Join(dir, socketName)) <= 100 {
		return dir, nil
	}
	if err := os.Remove(dir); err != nil {
		return "", fmt.Errorf("removing the unused SSH agent directory: %w", err)
	}
	dir, err = os.MkdirTemp("/tmp", "sw-"+prefix)
	if err != nil {
		return "", fmt.Errorf("creating the short SSH agent directory: %w", err)
	}
	return dir, nil
}

// Agent holds one key and serves it on a socket.
type Agent struct {
	socket, public string
	keyring        agent.Agent
	ln             *net.UnixListener
	root           atomic.Int64 // 0 refuses every peer
	wg             sync.WaitGroup
	mu             sync.Mutex
	conns          map[*net.UnixConn]bool // nil once closed
}

// Serve holds the PEM key and answers on a socket in dir, a directory that only this user can enter, to
// the descendants of the process root. The caller must have made this process non-dumpable. With root 0
// nobody is answered until SetRoot.
func Serve(dir, pem string, root int) (*Agent, error) {
	raw, err := ssh.ParseRawPrivateKey([]byte(pem))
	if err != nil {
		return nil, errors.New("the served SSH key does not parse")
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, errors.New("the served SSH key does not parse")
	}
	a := &Agent{
		socket: filepath.Join(dir, socketName), public: filepath.Join(dir, "key.pub"),
		keyring: agent.NewKeyring(), conns: map[*net.UnixConn]bool{},
	}
	if err := a.keyring.Add(agent.AddedKey{PrivateKey: raw}); err != nil {
		return nil, fmt.Errorf("holding the SSH key: %w", err)
	}
	// ssh asks the agent for the one key whose public half it reads here.
	if err := os.WriteFile(a.public, ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o600); err != nil {
		return nil, fmt.Errorf("writing the public key: %w", err)
	}
	if a.ln, err = net.ListenUnix("unix", &net.UnixAddr{Name: a.socket, Net: "unix"}); err != nil {
		_ = os.Remove(a.public)
		return nil, fmt.Errorf("serving the SSH key: %w", err)
	}
	a.SetRoot(root)
	a.wg.Go(a.accept)
	return a, nil
}

// SetRoot names the process whose descendants are answered from now on; 0 is none.
func (a *Agent) SetRoot(pid int) { a.root.Store(int64(pid)) }

func (a *Agent) accept() {
	for {
		conn, err := a.ln.AcceptUnix()
		if err != nil {
			return
		}
		a.mu.Lock()
		if a.conns == nil {
			_ = conn.Close()
		} else {
			a.conns[conn] = true
			a.wg.Go(func() { a.answer(conn) })
		}
		a.mu.Unlock()
	}
}

func (a *Agent) answer(conn *net.UnixConn) {
	defer func() {
		_ = conn.Close()
		a.mu.Lock()
		delete(a.conns, conn)
		a.mu.Unlock()
	}()
	if root := int(a.root.Load()); root == 0 || DescendsFrom(conn, root) != nil {
		return
	}
	_ = agent.ServeAgent(a.keyring, conn)
}

// Options are the ssh options that use the key and no other.
func (a *Agent) Options() []string {
	return []string{"-o", "IdentityAgent=" + a.socket, "-o", "IdentityFile=" + a.public}
}

// Close ends every connection, forgets the key and removes the files.
func (a *Agent) Close() {
	_ = a.ln.Close()
	a.mu.Lock()
	for conn := range a.conns {
		_ = conn.Close()
	}
	a.conns = nil
	a.mu.Unlock()
	a.wg.Wait()
	_ = a.keyring.RemoveAll()
	_ = os.Remove(a.public)
}
