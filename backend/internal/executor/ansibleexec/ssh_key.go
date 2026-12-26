// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"
)

// writeSSHKey writes the credential's private key to path without a passphrase, for the play's ssh,
// which has nobody to ask for one, and returns what it wrote. The passphrase is used here, in the
// executor's own process, and nowhere else: no file, environment or command ever holds it. An error is
// the sentence the job fails with, and nothing is written then.
func writeSSHKey(path, key, passphrase string) (string, error) {
	_, err := ssh.ParseRawPrivateKey([]byte(key))
	var missing *ssh.PassphraseMissingError
	switch {
	case errors.As(err, &missing):
		if key, err = unlockSSHKey(key, passphrase); err != nil {
			return "", err
		}
	case err != nil:
		return "", errors.New("The credential's SSH key is not a private key Stackweaver can read") //nolint:staticcheck // ST1005: a sentence for the job's owner
	}
	if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
		return "", fmt.Errorf("Failed to write SSH key: %w", err) //nolint:staticcheck // ST1005: a sentence for the job's owner
	}
	return key, nil
}

// unlockSSHKey is a protected key without its passphrase.
func unlockSSHKey(key, passphrase string) (string, error) {
	if passphrase == "" {
		return "", errors.New("The credential's SSH key is protected by a passphrase, and the credential has none") //nolint:staticcheck // ST1005: a sentence for the job's owner
	}
	// The parser's own error is left out: what matters is that the pair does not fit.
	private, err := ssh.ParseRawPrivateKeyWithPassphrase([]byte(key), []byte(passphrase))
	if err != nil {
		return "", errors.New("The credential's passphrase does not open its SSH key") //nolint:staticcheck // ST1005: a sentence for the job's owner
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		return "", errors.New("The credential's SSH key is of a type Stackweaver cannot use") //nolint:staticcheck // ST1005: a sentence for the job's owner
	}
	return string(pem.EncodeToMemory(block)), nil
}
