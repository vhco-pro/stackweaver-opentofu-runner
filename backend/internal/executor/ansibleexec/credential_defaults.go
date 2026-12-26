// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The settings of a job's machine credential are defaults, as in AWX. They reach Ansible as
// command-line options and, for the port, as the environment form of its remote_port setting, which a
// play's keywords and the inventory's variables all outrank. They are never passed as variables, in an
// extra-vars file or in the inventory: ansible_become_user as a variable would beat the become_user a
// play or a task names. None of them switches become on.

// credentialDefaultsEvent is the job's line about the defaults its credential offers, and false when it
// offers none. It says what was offered, not what a host ended up with.
func credentialDefaultsEvent(cred *runnercontract.Credential) (Event, bool) {
	if cred == nil {
		return Event{}, false
	}
	var offered []string
	if cred.BecomeUser != "" {
		offered = append(offered, "become user "+cred.BecomeUser)
	}
	if cred.BecomeMethod != "" {
		offered = append(offered, "become method "+cred.BecomeMethod)
	}
	if cred.Port != 0 {
		offered = append(offered, "port "+strconv.Itoa(cred.Port))
	}
	if len(offered) == 0 {
		return Event{}, false
	}
	return Event{
		Event: "credential_defaults",
		Task:  "Machine credential",
		Stdout: "Defaults from the machine credential: " + strings.Join(offered, ", ") +
			". A play, a host or an inventory that sets its own keeps it.\n",
	}, true
}

// becomeDefaultArgs are the ansible-playbook options for the credential's become settings. The password
// goes into a file of the secret directory, whether or not the job switches become on: a play that does
// so itself needs it too.
func becomeDefaultArgs(cred *runnercontract.Credential, secrets *executor.SecretDir) ([]string, error) {
	if cred == nil {
		return nil, nil
	}
	var args []string
	if cred.BecomeUser != "" {
		args = append(args, "--become-user", cred.BecomeUser)
	}
	if cred.BecomeMethod != "" {
		args = append(args, "--become-method", cred.BecomeMethod)
	}
	if cred.BecomePassword != "" {
		path := secrets.Path("become_password")
		if err := os.WriteFile(path, []byte(cred.BecomePassword), 0o600); err != nil {
			return nil, fmt.Errorf("writing the become password file: %w", err)
		}
		args = append(args, "--become-password-file", path)
	}
	return args, nil
}

// portDefaultEnv is the credential's port as Ansible's remote_port setting. It outranks the
// repository's ansible.cfg, and a play's port and a host's ansible_port outrank it.
func portDefaultEnv(cred *runnercontract.Credential) []string {
	if cred == nil || cred.Port == 0 {
		return nil
	}
	return []string{"ANSIBLE_REMOTE_PORT=" + strconv.Itoa(cred.Port)}
}
