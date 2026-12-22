// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

// RepositoryPath is the clean, slash-separated form of a path a user gives relative to the root of
// a repository, or an error when the path names no file in it. The capture and the job both use it,
// so they agree on the file. A leading "/" is the repository root: Azure DevOps lists files that way.
func RepositoryPath(name string) (string, error) {
	rel := path.Clean(strings.TrimLeft(filepath.ToSlash(name), "/"))
	if rel == "." {
		return "", fmt.Errorf("the path %q names no file in the repository", name)
	}
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return "", fmt.Errorf("refusing the path %q, which leaves the repository", name)
	}
	return rel, nil
}

// INIValue is the value Ansible reads from the right-hand side of an ansible.cfg setting: without
// surrounding white space, and without a comment that starts with a semicolon after white space.
func INIValue(raw string) string {
	for i, r := range raw {
		if r == ';' && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
			raw = raw[:i]
			break
		}
	}
	return strings.TrimSpace(raw)
}
