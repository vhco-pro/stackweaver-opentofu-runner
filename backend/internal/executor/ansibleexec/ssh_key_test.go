// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

// sshKey is private as an OpenSSH key file, protected by passphrase unless that is empty.
func sshKey(t *testing.T, private crypto.PrivateKey, passphrase string) string {
	t.Helper()
	var block *pem.Block
	var err error
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(private, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func newEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return private
}

func TestWriteSSHKey_UnlocksWithThePassphrase(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, private := range map[string]crypto.Signer{"ed25519": newEd25519(t), "RSA": rsaKey} {
		t.Run(name, func(t *testing.T) {
			want, err := ssh.NewSignerFromSigner(private)
			if err != nil {
				t.Fatal(err)
			}
			const passphrase = "correct horse battery"
			for stored, key := range map[string]struct{ key, passphrase string }{
				"protected":   {sshKey(t, private, passphrase), passphrase},
				"unprotected": {sshKey(t, private, ""), ""},
				// Stored before a pair was checked: nothing is locked, so nothing keeps the job from running.
				"unprotected, with a passphrase": {sshKey(t, private, ""), passphrase},
			} {
				path := filepath.Join(t.TempDir(), "ssh_key")
				unlocked, err := writeSSHKey(path, key.key, key.passphrase)
				if err != nil {
					t.Fatalf("%s: %v", stored, err)
				}
				written, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file
				if err != nil {
					t.Fatal(err)
				}
				got, err := ssh.ParsePrivateKey(written)
				if err != nil {
					t.Fatalf("%s: the file written is no unprotected key: %v", stored, err)
				}
				if !bytes.Equal(got.PublicKey().Marshal(), want.PublicKey().Marshal()) {
					t.Errorf("%s: the file written holds another key", stored)
				}
				if unlocked != string(written) {
					t.Errorf("%s: the returned key is not the one written, so it would not be masked", stored)
				}
				if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
					t.Errorf("%s: the file's mode is %v (%v), want 0600", stored, info.Mode(), err)
				}
			}
		})
	}
}

func TestWriteSSHKey_WritesNothingItCannotOpen(t *testing.T) {
	protected := sshKey(t, newEd25519(t), "correct horse battery")
	for name, tc := range map[string]struct{ key, passphrase, want string }{
		"another passphrase": {protected, "wrong", "The credential's passphrase does not open its SSH key"},
		"no passphrase":      {protected, "", "The credential's SSH key is protected by a passphrase, and the credential has none"},
		"no key":             {"not a key", "", "The credential's SSH key is not a private key Stackweaver can read"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ssh_key")
			_, err := writeSSHKey(path, tc.key, tc.passphrase)
			if err == nil || err.Error() != tc.want {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(path); err == nil {
				t.Error("a file was written")
			}
		})
	}
}
