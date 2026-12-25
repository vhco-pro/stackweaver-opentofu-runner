// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// A job whose user cannot write its home gets one line in its output that names the directory and
// the setting, unless its ansible.cfg sets remote_tmp. A job whose user can write its home gets none.
func TestLocalTempNotice(t *testing.T) {
	writable := t.TempDir()
	// A home below a regular file cannot be created or written by anyone, root included.
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	readOnly := filepath.Join(blocker, "home")
	cfgDir := t.TempDir()
	withRemoteTmp := filepath.Join(cfgDir, "with.cfg")
	without := filepath.Join(cfgDir, "without.cfg")
	writeFile(t, cfgDir, "with.cfg", "[defaults]\nremote_tmp = /tmp/ansible-${USER}/tmp\n")
	writeFile(t, cfgDir, "without.cfg", "[defaults]\nforks = 3\n")
	missing := filepath.Join(cfgDir, "missing.cfg")

	for _, tc := range []struct {
		name     string
		home     string
		env      []string
		cfgFiles []string
		want     bool
	}{
		{name: "home that cannot be written, the play's environment sets the directory", home: readOnly, env: []string{"ANSIBLE_REMOTE_TMP=/var/tmp/ansible"}, cfgFiles: []string{missing}},
		{name: "home that cannot be written, the environment uses the other spelling", home: readOnly, env: []string{"ANSIBLE_REMOTE_TEMP=/var/tmp/ansible"}, cfgFiles: []string{missing}},
		{name: "writable home", home: writable, cfgFiles: []string{missing}},
		{name: "home that cannot be written", home: readOnly, cfgFiles: []string{missing}, want: true},
		{name: "home that cannot be written, ansible.cfg without the setting", home: readOnly, cfgFiles: []string{without}, want: true},
		{name: "home that cannot be written, ansible.cfg sets remote_tmp", home: readOnly, cfgFiles: []string{withRemoteTmp}},
		{name: "only the first ansible.cfg that exists counts", home: readOnly, cfgFiles: []string{missing, without, withRemoteTmp}, want: true},
		{name: "no home known", home: "", cfgFiles: []string{missing}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := localHome
			localHome = func([]string) string { return tc.home }
			t.Cleanup(func() { localHome = old })

			got := localTempNotice(tc.env, tc.cfgFiles)
			if (got != "") != tc.want {
				t.Fatalf("notice = %q, want one: %v", got, tc.want)
			}
			if tc.want {
				for _, part := range []string{"remote_tmp", "connection: local"} {
					if !strings.Contains(got, part) {
						t.Errorf("notice %q does not name %q", got, part)
					}
				}
				if strings.Contains(got, tc.home) {
					t.Errorf("notice %q prints a path of the machine", got)
				}
			}
			if _, err := os.Stat(filepath.Join(writable, ".ansible")); err == nil {
				t.Errorf("the check created a directory in the home")
			}
		})
	}
}

// The home Ansible uses for a task on the job itself is the password database's for the play's
// user, and the play's HOME only when that user has no entry there.
func TestLocalUserHome(t *testing.T) {
	if got := localUserHome([]string{"USER=no-such-user-for-this-test", "HOME=/tmp/elsewhere"}); got != "" {
		t.Errorf("a login without an entry gives %q, want none", got)
	}
	own, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		// No entry for the uid this suite runs as: the play's HOME is the answer.
		if got := localUserHome([]string{"HOME=/tmp/elsewhere"}); got != "/tmp/elsewhere" {
			t.Errorf("a uid without an entry gives %q, want the play's HOME", got)
		}
		return
	}
	if got := localUserHome([]string{"HOME=/tmp/elsewhere"}); got != own.HomeDir {
		t.Errorf("localUserHome = %q, want the entry's home %q", got, own.HomeDir)
	}
}

// Jobs run by this package's tests take the play's HOME for the local home, so no test writes into
// the home of whoever runs the suite. TestLocalUserHome covers the lookup itself.
func init() {
	localHome = func(env []string) string { return envLookup(env, "HOME") }
}
