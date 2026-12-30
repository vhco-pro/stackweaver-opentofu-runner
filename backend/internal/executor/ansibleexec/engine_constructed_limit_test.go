// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build engine

package ansibleexec

import (
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor/syncexec"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// What the real engine does with the limit of a constructed inventory (#1606). Stackweaver tells a
// pattern without a match from a selection that is really empty by the engine's warning alone.
// The engine must also accept the rebuild's --limit=value form when the value starts with a hyphen.
func TestEngine_ConstructedLimit(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	input := write("00_input.json", `{"all":{"children":{
		"web":{"hosts":{"web1":{"env":"prod"},"web2":{"env":"dev"}}},"db":{"hosts":{"db1":{"env":"prod"}}},"empty":{"hosts":{}}}}}`)
	none := write("01_none.json", `{"all":{"children":{"empty":{"hosts":{}}}}}`)
	hyphen := write("02_hyphen.json", `{"all":{"hosts":{"-canary":{"env":"prod"},"web1":{"env":"prod"}}}}`)
	rules := write("constructed.yml", "plugin: ansible.builtin.constructed\nstrict: false\ngroups:\n  prod: env == 'prod'\n")

	for _, tc := range []struct {
		name, input, limit string
		hosts, unmatched   []string
	}{
		{"missing group", input, "retired", nil, []string{"retired"}},
		{"wildcard without a match", input, "retired-*", nil, []string{"retired-*"}},
		{"regular expression without a match", input, "~retired.*", nil, []string{"~retired.*"}},
		{"intersection with a missing group", input, "web:&retired", nil, []string{"retired"}},
		{"existing group and a missing one", input, "web,retired", []string{"web1", "web2"}, []string{"retired"}},
		{"existing group and a wildcard without a match", input, "web,retired-*", []string{"web1", "web2"}, []string{"retired-*"}},
		{"exclusion of a missing group", input, "all:!retired", []string{"db1", "web1", "web2"}, []string{"retired"}},
		{"exclusion by a wildcard without a match", input, "all:!retired-*", []string{"db1", "web1", "web2"}, []string{"retired-*"}},
		{"two patterns without a match", input, "web1,db9,cache 1", []string{"web1"}, []string{"cache 1", "db9"}},
		{"existing groups without a common host", input, "web:&db", nil, nil},
		{"existing group without hosts", input, "empty", nil, nil},
		{"exclusion of everything", input, "all:!all", nil, nil},
		{"derived group", input, "prod", []string{"db1", "web1"}, nil},
		{"host starting with a hyphen", hyphen, "-canary", []string{"-canary"}, nil},
		{"inputs without hosts", none, "all", nil, nil},
		{"missing group on inputs without hosts", none, "web", nil, []string{"web"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The launcher's own setting must not silence the warning, nor may colours hide it.
			base := append(os.Environ(), "ANSIBLE_HOST_PATTERN_MISMATCH=ignore", "ANSIBLE_FORCE_COLOR=1")
			output, stderr, err := syncexec.RunAnsibleInventory(t.Context(),
				[]string{"-i", tc.input, "-i", rules, "--list", "--export", "--limit=" + tc.limit},
				syncexec.InventoryCommandEnv(base, ansible.ConstructedLimitEnv()), io.Discard)
			if err != nil {
				t.Fatalf("the engine failed: %v", err)
			}
			meta, _ := output["_meta"].(map[string]any)
			vars, _ := meta["hostvars"].(map[string]any)
			if hosts := slices.Sorted(maps.Keys(vars)); !slices.Equal(hosts, tc.hosts) {
				t.Errorf("hosts = %q, want %q", hosts, tc.hosts)
			}
			unmatched := ansible.UnmatchedLimitPatterns(stderr)
			slices.Sort(unmatched)
			if !slices.Equal(unmatched, tc.unmatched) {
				t.Errorf("patterns without a match = %q, want %q; the engine said:\n%s", unmatched, tc.unmatched, stderr)
			}
		})
	}
}
