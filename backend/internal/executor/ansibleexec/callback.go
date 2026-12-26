// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"crypto/rand"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// callbackPrefix begins the name of the stdout callback every play reports through (#933, D6). Each job
// adds a part of its own, because Ansible looks for a callback beside the playbook and in its roles
// before it looks in the job's directory: a plugin there with the same name would take its place, and
// the job would report no events and lose the callback's host key check.
const callbackPrefix = "stackweaver_jsonl_"

// callbackSource is the callback plugin, which the executor writes into each job, so a job in any
// image, an execution environment without ansible.posix included, reports the same events.
//
//go:embed callback/stackweaver_jsonl.py
var callbackSource string

// ansibleCallbackDefaults is Ansible's own system-wide callback plugin path, kept after the job's.
// Its default under the home directory is left out: a play runs every plugin it finds there.
const ansibleCallbackDefaults = "/usr/share/ansible/plugins/callback"

// writeCallback writes the callback plugin into dir under a name of the job's own. It returns that name
// and the ANSIBLE_CALLBACK_PLUGINS value that finds it.
func writeCallback(dir string) (name, path string, err error) {
	name = callbackPrefix + strings.ToLower(rand.Text())
	plugins := filepath.Join(dir, "callback_plugins")
	if err := os.MkdirAll(plugins, 0o700); err != nil {
		return "", "", fmt.Errorf("creating the callback directory: %w", err)
	}
	if err := os.WriteFile(filepath.Join(plugins, name+".py"), []byte(callbackSource), 0o600); err != nil {
		return "", "", fmt.Errorf("writing the callback plugin: %w", err)
	}
	return name, plugins + ":" + ansibleCallbackDefaults, nil
}
