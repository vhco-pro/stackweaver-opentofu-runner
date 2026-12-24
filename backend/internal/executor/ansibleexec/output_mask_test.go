// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestOutputMask_Line(t *testing.T) {
	arts := &runnercontract.AnsibleArtifacts{
		ExtraVars: map[string]any{
			"quoted": `it's "a\b`, "pin": float64(482913), "short": "yes", "word": "v2_playbook_on_stats",
			"accent": "pässword-é", "count": float64(1500), "phrase": "one two three four",
			"nested": map[string]any{"inner": []any{"deep-value"}}, "plain": "not-secret",
		},
		SecretExtraVars: []string{"quoted", "pin", "short", "word", "nested", "accent", "count", "phrase"},
		AnsibleCfg:      "[galaxy_server.hub]\nurl = https://hub.example\ntoken = hub-token-1\npassword: hub-password-1\nproxy_url = http://me:cfg-proxy-pw@proxy.example\n",
		EnvironmentVars: map[string]string{ //nolint:gosec // G101: made-up values
			"HTTPS_PROXY": "http://me:p%40ss-word@proxy.example:3128", "PIP_INDEX_URL": "https://index-token@pip.example/simple",
			"GIT_URL": "https://user-token-1:x-oauth-basic@git.example", "ROLE_URL": "https://user-token-2:@git.example",
			"NO_PROXY": "https://plain.example/a:b@c",
		},
		InventoryContent: `{"web":{"hosts":{"web-1":{"ansible_password":"machine-pw-1","ansible_become_password":73918264,"ansible_host":"web-1.example"}},"vars":{"ansible_become_pass":"{{ vaulted }}"}}}`,
	}
	mask := newOutputMask(arts)
	for name, tc := range map[string]struct{ in, want string }{
		"as it is":                     {`x it's "a\b y`, "x *** y"},
		"in a JSON string":             {`x it's \"a\\b y`, "x *** y"},
		"in a Python string":           {`'it\'s "a\\b'`, "'***'"},
		"in a shell argument":          {`'it'"'"'s "a\b'`, "'***'"},
		"inside a structured event":    {`{"msg":"it's \"a\\b","ok":true}` + "\n", `{"msg":"***","ok":true}` + "\n"},
		"a number":                     {`{"pin":482913,"n":4829}` + "\n", `{"n":4829,"pin":"***"}` + "\n"},
		"nested in the variable":       {"deep-value", "***"},
		"a token of the ansible.cfg":   {"hub-token-1 https://hub.example", "*** https://hub.example"},
		"too short to hide":            {"yes", "yes"},
		"not secret":                   {"not-secret", "not-secret"},
		"the event's type stays":       {`{"_event":"v2_playbook_on_stats","stats":{"h":{"ok":1}}}`, `{"_event":"v2_playbook_on_stats","stats":{"h":{"ok":1}}}`},
		"an event without a value":     {`{ "b":1, "a":"x" }` + "\n", `{ "b":1, "a":"x" }` + "\n"},
		"escaped by Python's json":     {`{"m": "p\u00e4ssword-\u00e9"}` + "x", `{"m": "***"}x`},
		"in a YAML string":             {`'it''s "a\b'`, "'***'"},
		"a recap count":                {`{"_event":"v2_playbook_on_stats","stats":{"h":{"ok":1500}}}`, `{"_event":"v2_playbook_on_stats","stats":{"h":{"ok":1500}}}`},
		"a colon in the ansible.cfg":   {"hub-password-1", "***"},
		"a URL in the ansible.cfg":     {"cfg-proxy-pw", "***"},
		"a URL in the environment":     {"p%40ss-word p@ss-word proxy.example", "*** *** proxy.example"},
		"a token as a URL's user":      {"index-token pip.example", "*** pip.example"},
		"a token before a fixed word":  {"user-token-1 git.example", "*** git.example"},
		"a token before no password":   {"user-token-2 git.example", "*** git.example"},
		"the user of a password":       {"http://me: visible", "http://me: visible"},
		"a number in the inventory":    {"73918264", "***"},
		"a URL without a password":     {"plain.example/a:b@c", "plain.example/a:b@c"},
		"a password in the inventory":  {"machine-pw-1 web-1.example", "*** web-1.example"},
		"a template in the inventory":  {"{{ vaulted }}", "{{ vaulted }}"},
		"cut by an excerpt":            {`{"k":"one two thr...`, `{"k":"***...`},
		"cut between words":            {"one two [...]", "*** [...]"},
		"an ellipsis elsewhere":        {"one moment...", "one moment..."},
		"text that only looks like it": {`{not json it's "a\b`, "{not json ***"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := mask.line(tc.in); got != tc.want {
				t.Errorf("line(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// An older Ansible wraps an error at the width of a terminal, at a space, at a hyphen or inside a
// long word.
func TestOutputMask_Wrapped(t *testing.T) {
	mask := &outputMask{}
	mask.add("one two three four", "abcdefghijklmnop")
	for name, tc := range map[string]struct{ in, want []string }{
		"at a space":             {[]string{"with one two\n", "three four, sorry\n"}, []string{"with ***\n", "***, sorry\n"}},
		"inside a word":          {[]string{"with abcdefgh\n", "ijklmnop.\n"}, []string{"with ***\n", "***.\n"}},
		"over three lines":       {[]string{"with abcdef\n", "ghijk\n", "lmnop end\n"}, []string{"with ***\n", "***\n", "*** end\n"}},
		"after a short piece":    {[]string{"with ab\n", "cdefghijklmnop end\n"}, []string{"with ab\n", "*** end\n"}},
		"whole on one line":      {[]string{"with abcdefghijklmnop\n", "next\n"}, []string{"with ***\n", "next\n"}},
		"without a last newline": {[]string{"with abcdefgh\n", "ijklmnop"}, []string{"with ***\n", "***"}},
		"other text":             {[]string{"the task\n", "\n", "failed\n"}, []string{"the task\n", "\n", "failed\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			var rests []string
			for i, line := range tc.in {
				var got string
				if got, rests = mask.wrapped(line, rests); got != tc.want[i] {
					t.Errorf("line %d = %q, want %q", i, got, tc.want[i])
				}
			}
		})
	}
}
