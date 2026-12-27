// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Which user and password a job logs in with when its credential and its inventory both name one, with
// the real Ansible of the job image. Run with:
//
//	make test-ansible-job-image

//go:build engine

package ansibleexec

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// credentialPassword has what a file, a command line or a template could change.
const credentialPassword = ` pa'ss "{{ 7 * 7 }}" $HOME\\ ` //nolint:gosec // G101: made up for the test

func passwordCredential() map[string]any {
	return map[string]any{"type": "machine-ssh", "username": "creduser", "password": credentialPassword}
}

// provedBy is how the login recorder names a password.
func provedBy(password string) string {
	sum := sha256.Sum256([]byte(password))
	return hex.EncodeToString(sum[:])[:12]
}

// loggedInWith checks the user and the password of each host's login task.
func loggedInWith(t *testing.T, returned map[string]string, hosts []loginHost, password string) {
	t.Helper()
	for _, host := range hosts {
		got := strings.Fields(returned[host.name+" login"])
		if len(got) != 3 || got[0] != host.want || got[2] != provedBy(password) {
			t.Errorf("%s logged in as %q, want %s with the password %q (%s)", host.name, got, host.want, password, provedBy(password))
		}
	}
}

func TestEngine_CredentialGivesWayToTheInventory(t *testing.T) {
	requireAnsiblePlaybook(t)
	unsetEnv(t, "ANSIBLE_REMOTE_USER")

	t.Run("the credential's", func(t *testing.T) {
		hosts := sshLogins("creduser")
		loggedInWith(t, loginJob(t, hosts, map[string]any{"credential": passwordCredential()}, nil), hosts, credentialPassword)
	})

	t.Run("a host's", func(t *testing.T) {
		hosts := sshLogins("hostuser")
		for i := range hosts {
			hosts[i].vars = map[string]any{"ansible_user": "hostuser", "ansible_password": "of-the-inventory"}
		}
		hosts = append(hosts,
			loginHost{"ssh_pass", "ssh", map[string]any{"ansible_ssh_user": "own", "ansible_ssh_pass": "of-the-inventory"}, "own"},
			loginHost{"cli_ssh_pass", networkCLI + " paramiko", map[string]any{"ansible_ssh_user": "own", "ansible_ssh_pass": "of-the-inventory"}, "own"},
		)
		loggedInWith(t, loginJob(t, hosts, map[string]any{"credential": passwordCredential()}, nil), hosts, "of-the-inventory")
	})

	t.Run("a group's", func(t *testing.T) {
		hosts := sshLogins("groupuser")
		loggedInWith(t, loginJob(t, hosts, map[string]any{
			"credential": passwordCredential(), "group_vars": map[string]any{"ansible_user": "groupuser", "ansible_password": "of-the-group"},
		}, nil), hosts, "of-the-group")
	})

	t.Run("a play's user", func(t *testing.T) {
		hosts := sshLogins("playuser")
		loggedInWith(t, loginJob(t, hosts, map[string]any{"credential": passwordCredential()}, map[string]string{
			"playbooks/x/site.yml": strings.Replace(askLogin, "  tasks:", "  remote_user: playuser\n  tasks:", 1),
		}), hosts, credentialPassword)
	})

	// A prompt that ansible.cfg asks for is answered like AWX answers it, and a password file it names is not read.
	for _, cfg := range []string{"ask_pass = true", "connection_password_file = /does/not/exist"} {
		t.Run(cfg, func(t *testing.T) {
			hosts := sshLogins("creduser")[:1]
			loggedInWith(t, loginJob(t, hosts, map[string]any{"credential": passwordCredential()}, map[string]string{
				"ansible.cfg": "[defaults]\n" + cfg + "\n",
			}), hosts, credentialPassword)
		})
	}

	// WinRM and PSRP send the user and password to an HTTP server, which refuses them once it has seen them.
	t.Run("Windows", func(t *testing.T) {
		var lock sync.Mutex
		seen := map[string]string{}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if user, password, ok := r.BasicAuth(); ok {
				lock.Lock()
				seen[r.URL.Path] = user + " " + password
				lock.Unlock()
			}
			w.Header().Set("WWW-Authenticate", "Basic")
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer server.Close()
		at, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		var hosts []loginHost
		for _, connection := range []string{"winrm", "psrp"} {
			for _, own := range []bool{false, true} {
				vars := map[string]any{"ansible_host": at.Hostname(), "ansible_port": at.Port()}
				name := connection
				if own {
					name += "_own"
					vars["ansible_user"], vars["ansible_password"] = "winuser", "of-the-inventory"
				}
				for option, value := range map[string]string{
					"winrm_scheme": "http", "winrm_transport": "basic", "winrm_path": "/" + name,
					"psrp_protocol": "http", "psrp_auth": "basic", "psrp_path": name, "psrp_message_encryption": "never",
				} {
					if strings.HasPrefix(option, connection) {
						vars["ansible_"+option] = value
					}
				}
				hosts = append(hosts, loginHost{name: name, connection: connection, vars: vars})
			}
		}
		loginJob(t, hosts, map[string]any{"credential": passwordCredential()}, map[string]string{
			"playbooks/x/site.yml": "- hosts: all\n  gather_facts: false\n  tasks:\n    - ansible.builtin.raw: whoami\n      ignore_unreachable: true\n      ignore_errors: true\n",
		})
		for _, host := range hosts {
			want := "creduser " + credentialPassword
			if strings.HasSuffix(host.name, "_own") {
				want = "winuser of-the-inventory"
			}
			if got := seen["/"+host.name]; got != want {
				t.Errorf("%s sent %q, want %q", host.name, got, want)
			}
		}
	})

	// Ansible has read its standard input to the end before the first task, so nothing is left there.
	t.Run("a task finds no password on standard input", func(t *testing.T) {
		returned := loginJob(t, []loginHost{{name: "local", connection: "local"}}, map[string]any{"credential": passwordCredential()}, map[string]string{
			"playbooks/x/site.yml": "- hosts: all\n  gather_facts: false\n  tasks:\n" +
				"    - ansible.builtin.shell: for f in /dev/stdin /proc/[0-9]*/fd/0; do timeout 1 cat $f 2>/dev/null; done | wc -c\n      register: left\n" +
				"    - {name: left, ansible.builtin.debug: {msg: \"{{ left.stdout }}\"}}\n",
		})
		if got := returned["local left"]; got != "0" {
			t.Errorf("a task read %q bytes from the standard inputs of the job, want 0", got)
		}
	})
}
