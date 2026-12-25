// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

// localTempNotice is a line for the job's output when tasks that run on the job itself are not
// expected to be able to write their temporary files, or "" otherwise. env is the play's
// environment and cfgFiles the ansible.cfg candidates of the job.
//
// The platform sets no remote_tmp, so a task on a local connection uses Ansible's default,
// ~/.ansible/tmp, and Ansible takes that home from the password database for the user it runs as,
// falling back to HOME when the user has no entry. A job image whose user has a home on a
// read-only root filesystem, and an in-process launcher whose user cannot write its home, are the
// cases this names. A job whose ansible.cfg or environment sets remote_tmp made its own choice and
// gets no line.
//
// It is a best-effort hint and creates nothing. Without cgo the lookup reads /etc/passwd only, so a
// user from a name service is not found; cfgFiles is the list the executor consults and not
// Ansible's own search in every case (Ansible goes on to other locations when ANSIBLE_CONFIG names
// a missing file); and an inventory or play can still set ansible_remote_tmp.
func localTempNotice(env, cfgFiles []string) string {
	// A value in the play's environment, an operator's passthrough or the template's own variable,
	// decides instead of the default.
	for _, name := range []string{"ANSIBLE_REMOTE_TMP", "ANSIBLE_REMOTE_TEMP"} {
		if envLookup(env, name) != "" {
			return ""
		}
	}
	for _, candidate := range cfgFiles {
		f, err := os.Open(candidate) //nolint:gosec // G304: candidates are ansible.cfg locations of the job
		if err != nil {
			continue
		}
		configured := readIniValue(f, "defaults", []string{"remote_tmp"})
		_ = f.Close()
		if configured != "" {
			return ""
		}
		break
	}
	home := localHome(env)
	if home == "" || canCreateUnder(filepath.Join(home, ".ansible", "tmp")) {
		return ""
	}
	return "Note: tasks that run on the job itself (connection: local, delegate_to: localhost) keep their temporary files under the home directory of the job's user, " +
		"which this job cannot write. If such a task fails with \"Failed to create temporary directory\", set remote_tmp in the job's ansible.cfg, " +
		"or use a job image whose user has a writable home directory."
}

// canCreateUnder reports whether this process could create dir: its nearest existing ancestor is a
// directory the process may write and enter. Nothing is created.
func canCreateUnder(dir string) bool {
	for path := dir; ; path = filepath.Dir(path) {
		info, err := os.Stat(path)
		if err == nil {
			return info.IsDir() && mayWriteAndEnter(path)
		}
		if path == filepath.Dir(path) {
			return false
		}
	}
}

// localHome is localUserHome, a variable so a test can name the home.
var localHome = localUserHome

// localUserHome is the home Ansible expands "~" to for a task on a local connection: that of the
// user named by the play's LOGNAME or USER, else of the process's uid, from the password database;
// the play's HOME when the uid has no entry there.
func localUserHome(env []string) string {
	for _, name := range []string{"LOGNAME", "USER", "LNAME", "USERNAME"} {
		if login := envLookup(env, name); login != "" {
			if u, err := user.Lookup(login); err == nil {
				return u.HomeDir
			}
			return "" // Ansible would use "~login" as it is; nothing to say about it here.
		}
	}
	if u, err := user.LookupId(strconv.Itoa(os.Getuid())); err == nil {
		return u.HomeDir
	}
	return envLookup(env, "HOME")
}
