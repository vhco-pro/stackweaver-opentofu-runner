// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Which symbolic links of a clone an inventory sync takes. An absolute one is refused also when it leads
// into the clone, whose own path no repository can know. One that leads to itself is no way out; reading
// it fails.
func TestRefuseOutsideLinks(t *testing.T) {
	outside := t.TempDir()
	for name, c := range map[string]struct {
		target string
		ok     bool
	}{
		"a file":                      {"hosts", true},
		"a file through a directory":  {"vars/../hosts", true},
		"a missing file":              {"vars/missing", true},
		"itself":                      {"link", true},
		"a file outside":              {"../outside", false},
		"a missing file outside":      {"../../missing", false},
		"an absolute path":            {outside, false},
		"an absolute path to a clone": {"CLONE/hosts", false},
		"the metadata of Git":         {".git/config", false},
		"a missing file of Git":       {".git/missing", false},
		"Git by another spelling":     {".GIT/missing", false},
		"the metadata directory":      {".git", false},
		"the parent":                  {"..", false},
	} {
		t.Run(name, func(t *testing.T) {
			repo := filepath.Join(t.TempDir(), "clone")
			for _, dir := range []string{"vars", ".git"} {
				if err := os.MkdirAll(filepath.Join(repo, dir), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for _, file := range []string{"hosts", ".git/config", "../outside"} {
				if err := os.WriteFile(filepath.Join(repo, file), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			target := c.target
			if rest, ok := strings.CutPrefix(target, "CLONE"); ok {
				target = repo + rest
			}
			if err := os.Symlink(target, filepath.Join(repo, "link")); err != nil {
				t.Fatal(err)
			}
			if err := refuseOutsideLinks(repo); (err == nil) != c.ok {
				t.Errorf("a link to %s = %v, want it taken = %t", c.target, err, c.ok)
			}
		})
	}
}
