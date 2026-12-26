// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package outputmask

import (
	"encoding/json"
	"strings"
	"testing"
)

// An older Ansible wraps an error at the width of a terminal, at a space, at a hyphen or inside a
// long word.
func TestMask_StderrLine(t *testing.T) {
	mask := &Mask{}
	mask.Add("one two three four", "abcdefghijklmnop")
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
				if got, rests = mask.StderrLine(line, rests); got != tc.want[i] {
					t.Errorf("line %d = %q, want %q", i, got, tc.want[i])
				}
			}
		})
	}
}

func TestMask_AddFile(t *testing.T) {
	for name, tc := range map[string]struct{ file, in, want string }{
		"a plugin's settings":   {"plugin: example\nregion: eu-west\nclient_secret: s3cr3t-1\n", "s3cr3t-1 eu-west example", "*** eu-west example"},
		"an inventory":          {`{"all":{"hosts":{"h":{"ansible_password":12345678,"port":8443}}}}`, "12345678 8443", "*** 8443"},
		"numeric names":         {"8080: x\n1: {db_password: s3cr3t-2}\n", "s3cr3t-2", "***"},
		"a URL in a setting":    {"proxy: https://me:url-pw-1@proxy.example\n", "url-pw-1", "***"},
		"a token":               {"abc.def.ghi\n", "with abc.def.ghi", "with ***"},
		"text that is not YAML": {"{ab: [cd", "with {ab: [cd", "with ***"},
		"a flag":                {"ask_password: true\nother_password: 'true'\n", "true", "true"},
		"a template":            {"db_password: '{{ vaulted }}'\n", "{{ vaulted }}", "{{ vaulted }}"},
	} {
		t.Run(name, func(t *testing.T) {
			mask := &Mask{}
			mask.AddFile(tc.file)
			if got := mask.Text(tc.in); got != tc.want {
				t.Errorf("Text(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestMask_AddInventory(t *testing.T) {
	const ini = "[web]\nweb-1 ansible_host=10.0.0.1 ansible_password='two words' api_token=tok-12345\n[web:vars]\ndb_secret = plain-secret\nregion=eu-west\nansible_become_password={{ vaulted }}\n"
	for name, tc := range map[string]struct{ file, in, want string }{
		"INI":              {ini, "web-1 10.0.0.1 two words tok-12345 plain-secret eu-west {{ vaulted }}", "web-1 10.0.0.1 *** *** *** eu-west {{ vaulted }}"},
		"INI with commas":  {"[web]\nweb-1 ansible_password=abcd,efgh region=eu\nweb-2 ansible_password=ab},fgh\n", "abcd,efgh ab},fgh region=eu", "*** *** region=eu"},
		"JSON on one line": {`{"db_password": pw-12345, "port": 8443`, "pw-12345 8443", "*** 8443"},
		"one INI line":     {"web-1 ansible_password=pw-12345", "web-1 pw-12345", "web-1 ***"},
		"YAML":             {"all:\n  hosts:\n    web-1:\n      ansible_password: pw-12345\n", "web-1 pw-12345", "web-1 ***"},
		"broken YAML":      {"all:\n  hosts: [\n    ansible_password: \"pw-12345\"\n", "hosts: pw-12345", "hosts: ***"},
	} {
		t.Run(name, func(t *testing.T) {
			mask := &Mask{}
			mask.AddInventory(tc.file)
			if got := mask.Text(tc.in); got != tc.want {
				t.Errorf("Text(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// Holds finds what Line would hide, the values too short to be masked, and both in a name, which Line leaves.
func TestHolds(t *testing.T) {
	m := &Mask{}
	m.Add("hunter-2", "90210417", "line one of it\nline two of it", "q7", " 42 ", "TRUE", "")
	for text, want := range map[string][2]bool{
		`{"a":"x"}`:                          {},
		`{"a":[1,false,null,{"b":"plain"}]}`: {},
		`{"a":"hunter-2"}`:                   {true, false},
		`{"a":[{"b":"say hunter-2 now"}]}`:   {true, false},
		`{"hunter-2":1}`:                     {false, true},
		`{"a":{"x hunter-2":1}}`:             {false, true},
		`{"a":[{"hunter-2":"hunter-2"}]}`:    {true, true},
		`{"a":90210417}`:                     {true, false},
		`{"a":190210417}`:                    {},
		`{"a":"line two of it"}`:             {true, false},
		`{"a":"q7"}`:                         {true, false},
		`{"a":"is q7."}`:                     {true, false},
		`{"user-q7":1}`:                      {false, true},
		`{"q7_user":1}`:                      {false, true},
		`{"q7":1}`:                           {false, true},
		`{"xq7 q7x q7":1}`:                   {false, true},
		`{"userq7":1}`:                       {false, true},
		`{"q7é":1}`:                          {false, true},
		`{"sha42":1}`:                        {false, true},
		`{"a":[{"4200":2}]}`:                 {false, true},
		`{"port 42":1}`:                      {false, true},
		`{"CONSTRUED":1}`:                    {false, true},
		`{"is.TRUE":1}`:                      {false, true},
		`{"xhunter-2x":1}`:                   {false, true},
		`{"a":42}`:                           {true, false},
		`{"a":142}`:                          {},
		`{"a":true}`:                         {true, false},
	} {
		decoder := json.NewDecoder(strings.NewReader(text))
		decoder.UseNumber()
		var value any
		if err := decoder.Decode(&value); err != nil {
			t.Fatal(err)
		}
		if inValue, inName := m.Holds(value); inValue != want[0] || inName != want[1] {
			t.Errorf("Holds(%s) = %t, %t, want %t", text, inValue, inName, want)
		}
	}
	if line := "q7 is 42 or TRUE"; m.Text(line) != line {
		t.Errorf("the output hides a value too short for it: %s", m.Text(line))
	}
	if inValue, inName := (*Mask)(nil).Holds("hunter-2"); inValue || inName {
		t.Error("a nil mask holds a secret")
	}
}
