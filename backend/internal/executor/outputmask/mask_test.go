// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package outputmask

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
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

// Holds finds what Line would hide, the values too short to be masked, and both in a name.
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

// Names of members in what a play printed are masked, and those of the event around it are not, even when a
// secret reads like one of them.
func TestMask_LineNames(t *testing.T) {
	m := &Mask{}
	m.AddWords("hunter-2", "hunter-3", "failed", "stdout", "name")
	m.AddDerived("yes", "0", " no\n", "derived-1", "")
	for name, tc := range map[string]struct{ in, want string }{
		"a name": {
			`{"_event":"v2_runner_on_ok","hosts":{"web":{"msg":{"hunter-2":"a","x hunter-2 y":[{"hunter-3":1}]}}}}`,
			`{"_event":"v2_runner_on_ok","hosts":{"web":{"msg":{"***":"a","x *** y":[{"***":1}]}}}}`,
		},
		"two names of one object": {
			`{"_event":"v2_runner_on_ok","hosts":{"web":{"hunter-3":3,"hunter-2":2,"***":1,"a":0}}}`,
			`{"_event":"v2_runner_on_ok","hosts":{"web":{"***":1,"*** (2)":2,"*** (3)":3,"a":0}}}`,
		},
		"the event's own names": {
			`{"_event":"v2_runner_on_failed","_timestamp":"t","hosts":{"failed":{"failed":true,"stdout":"hunter-2","results":[{"failed":true}]}},"task":{"name":"hunter-2"},"play":{"name":"p"}}`,
			`{"_event":"v2_runner_on_failed","_timestamp":"t","hosts":{"failed":{"failed":true,"results":[{"failed":true}],"stdout":"***"}},"play":{"name":"p"},"task":{"name":"***"}}`,
		},
		"the same names in data": {
			`{"_event":"v2_runner_on_ok","hosts":{"web":{"msg":{"failed":true}}}}`,
			`{"_event":"v2_runner_on_ok","hosts":{"web":{"msg":{"***":true}}}}`,
		},
		"the recap":           {`{"_event":"v2_playbook_on_stats","stats":{"hunter-2":{"ok":1}}}`, `{"_event":"v2_playbook_on_stats","stats":{"hunter-2":{"ok":1}}}`},
		"a line of its own":   {`{"hunter-2":1}`, `{"***":1}`},
		"a short whole value": {`{"_event":"e","hosts":{"web":{"msg":"yes","list":["no","yes "],"yes":1,"rc":0}}}`, `{"_event":"e","hosts":{"web":{"***":1,"list":["***","*** "],"msg":"***","rc":0}}}`},
		"a short part":        {`{"_event":"e","hosts":{"web":{"msg":"yes, 10 nodes"}}}`, `{"_event":"e","hosts":{"web":{"msg":"yes, 10 nodes"}}}`},
		"a longer one":        {`{"_event":"e","hosts":{"web":{"msg":"is derived-1."}}}`, `{"_event":"e","hosts":{"web":{"msg":"is ***."}}}`},
		"a line of text":      {"yes\n", "***\n"},
		"other text":          {"yes it is\n", "yes it is\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := m.Line(tc.in); strings.TrimSpace(got) != strings.TrimSpace(tc.want) {
				t.Errorf("Line(%s) =\n%s, want\n%s", tc.in, got, tc.want)
			}
		})
	}
	if _, inName := m.Holds(map[string]any{"is-yes": 1}); !inName {
		t.Error("Holds does not find a short derived value")
	}
}

// What the run viewer and the host facts read from a result by name is still there when a secret reads like
// one of those names, and what it says is masked.
func TestMask_LineKeepsWhatTheViewerReads(t *testing.T) {
	m := &Mask{}
	m.AddWords("hunter-2", "before", "after", "after_header", "dest", "ping", "address", "ipv4", "mount", "real", "ansible_kernel", "ansible_eth0")
	for name, tc := range map[string]struct{ in, want string }{
		"a diff": {
			`{"diff":{"before":"hunter-2\n","after":"new","after_header":"/etc/hunter-2"}}`,
			`{"diff":{"after":"new","after_header":"/etc/***","before":"***\n"}}`,
		},
		"a list of diffs": {
			`{"results":[{"diff":[{"before":{"before":1},"after":"hunter-2"},{"hunter-2":1}]}]}`,
			`{"results":[{"diff":[{"after":"***","before":{"***":1}},{"***":1}]}]}`,
		},
		"a file and a ping": {`{"dest":"/srv/hunter-2","ping":"pong"}`, `{"dest":"/srv/***","ping":"pong"}`},
		"the facts": {
			`{"ansible_facts":{"ansible_default_ipv4":{"address":"hunter-2"},"ansible_kernel":"6.1","ansible_memory_mb":{"real":{"free":1}},"ansible_mounts":[{"mount":"/hunter-2"}]}}`,
			`{"ansible_facts":{"ansible_default_ipv4":{"address":"***"},"ansible_kernel":"6.1","ansible_memory_mb":{"real":{"free":1}},"ansible_mounts":[{"mount":"/***"}]}}`,
		},
		"an interface": {
			`{"ansible_facts":{"ansible_eth1":{"ipv4":[{"address":"10.0.0.1"}]},"ansible_eth0":{"ipv4":{"address":"10.0.0.2"}}}}`,
			`{"ansible_facts":{"***":{"ipv4":{"address":"10.0.0.2"}},"ansible_eth1":{"ipv4":[{"address":"10.0.0.1"}]}}}`,
		},
		"the same names elsewhere": {`{"before":1,"msg":{"dest":1}}`, `{"***":1,"msg":{"***":1}}`},
	} {
		t.Run(name, func(t *testing.T) {
			event := func(result string) string {
				return `{"_event":"v2_runner_on_ok","hosts":{"web":` + result + `}}`
			}
			if got, want := strings.TrimSpace(m.Line(event(tc.in))), event(tc.want); got != want {
				t.Errorf("Line(%s) =\n%s, want\n%s", tc.in, got, want)
			}
		})
	}
}

// A result can be some megabytes, and the play waits while its line is masked.
func TestMask_LineOfALargeResult(t *testing.T) {
	line := largeResult(t)
	t.Run("nothing to hide", func(t *testing.T) {
		m := &Mask{}
		m.Add("yes", "") // too short to be masked
		if allocs := testing.AllocsPerRun(1, func() { m.Line(line) }); allocs != 0 {
			t.Errorf("a mask without a value reads the line: %.0f allocations", allocs)
		}
	})
	t.Run("nothing to change", func(t *testing.T) {
		m := &Mask{}
		m.Add("hunter-2")
		decoding := testing.AllocsPerRun(1, func() {
			dec := json.NewDecoder(strings.NewReader(line))
			dec.UseNumber()
			var event map[string]any
			if err := dec.Decode(&event); err != nil {
				t.Error(err)
			}
		})
		if allocs := testing.AllocsPerRun(1, func() { m.Line(line) }); allocs > decoding+100 {
			t.Errorf("%.0f allocations, and %.0f to read the line: the result is copied", allocs, decoding)
		}
	})
	t.Run("names that read the same", func(t *testing.T) {
		m := &Mask{}
		m.Add("hunter-2", "hunter-3")
		start := time.Now()
		masked := m.Line(collidingResult(t, 14))
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("masking took %s", took)
		}
		var event struct {
			Hosts map[string]struct{ Msg map[string]int }
		}
		if err := json.Unmarshal([]byte(masked), &event); err != nil {
			t.Fatal(err)
		}
		if names := event.Hosts["web"].Msg; len(names) != 1<<14 || strings.Contains(masked, "hunter") {
			t.Errorf("%d names are left of %d", len(names), 1<<14)
		}
	})
}

// Ansible is Python: it prints an integer as it was written, and a decimal in Python's shortest form.
// Both spellings of a secret number are texts to hide (#1274). The wanted forms are Python's own, from
// print(json.loads(literal)).
func TestLeafTexts_NumbersAsPythonPrintsThem(t *testing.T) {
	for literal, want := range map[string][]string{
		"9007199254740993":       {"9007199254740993"},
		"482913.0":               {"482913.0"},
		"0.00001230":             {"0.00001230", "1.23e-05"},
		"0.00012":                {"0.00012"},
		"0.1234567890123456789":  {"0.1234567890123456789", "0.12345678901234568"},
		"12345678901234567890.5": {"12345678901234567890.5", "1.2345678901234567e+19"},
		"1e3":                    {"1e3", "1000.0"},
		"9999999999999998.0":     {"9999999999999998.0"},
		"1e16":                   {"1e16", "1e+16"},
		"-0.000012":              {"-0.000012", "-1.2e-05"},
		"1e400":                  {"1e400"}, // Python reads infinity, whose text is no secret
	} {
		if got := LeafTexts(map[string]any{"n": []any{json.Number(literal)}}); !slices.Equal(got, want) {
			t.Errorf("LeafTexts(%s) = %q, want %q", literal, got, want)
		}
	}
}

// OpenTofu wraps the text of an error at spaces, and drops the space it breaks at.
func TestMask_WrappedLine(t *testing.T) {
	mask := &Mask{}
	mask.Add("one two three four", "abcdefghijklmnop", "wide  gap and\ttab")
	for name, tc := range map[string]struct{ in, want []string }{
		"at a space":               {[]string{"with one two\n", "three four, sorry\n"}, []string{"with ***\n", "***, sorry\n"}},
		"over three lines":         {[]string{"with one two\n", "three\n", "four end\n"}, []string{"with ***\n", "***\n", "*** end\n"}},
		"after a short piece":      {[]string{"with one\n", "two three four end\n"}, []string{"with one\n", "*** end\n"}},
		"whole on one line":        {[]string{"with one two three four\n", "next\n"}, []string{"with ***\n", "next\n"}},
		"without a last newline":   {[]string{"with one two\n", "three four"}, []string{"with ***\n", "***"}},
		"at two spaces":            {[]string{"with wide  gap\n", "and\ttab end\n"}, []string{"with ***\n", "*** end\n"}},
		"at a run of spaces":       {[]string{"with wide\n", "gap and\ttab end\n"}, []string{"with ***\n", "*** end\n"}},
		"at a tab":                 {[]string{"with wide  gap and\n", "tab end\n"}, []string{"with ***\n", "*** end\n"}},
		"a middle before a tab":    {[]string{"with wide\n", "gap and\n", "tab end\n"}, []string{"with ***\n", "***\n", "*** end\n"}},
		"never inside a word":      {[]string{"with abcdefgh\n", "next\n"}, []string{"with abcdefgh\n", "next\n"}},
		"the end of another word":  {[]string{"with someone two\n", "next\n"}, []string{"with someone two\n", "next\n"}},
		"the start of other words": {[]string{"with one two\n", "three fourteen\n"}, []string{"with ***\n", "three fourteen\n"}},
		"other text":               {[]string{"the plan\n", "\n", "failed\n"}, []string{"the plan\n", "\n", "failed\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			var rests []string
			for i, line := range tc.in {
				var got string
				if got, rests = mask.WrappedLine(line, rests); got != tc.want[i] {
					t.Errorf("line %d = %q, want %q", i, got, tc.want[i])
				}
			}
			if got, want := mask.WrappedLines(strings.Join(tc.in, "")), strings.Join(tc.want, ""); got != want {
				t.Errorf("WrappedLines = %q, want %q", got, want)
			}
		})
	}
	if got, rests := (*Mask)(nil).WrappedLine("one two\n", nil); got != "one two\n" || rests != nil {
		t.Errorf("a nil mask changed the line: %q %q", got, rests)
	}
}

// OpenTofu prints a string in quotes with Go's escapes, and a template marker twice as an HCL literal.
func TestMask_TofuForms(t *testing.T) {
	for _, value := range []string{"tab\there-1", "bell\x07here-1", `quote"back\slash`, "a${b}c%{d}e", "snow\u00a0man-1", "line one-long\nline two-long"} {
		mask := &Mask{}
		mask.Add(value)
		quoted := strconv.Quote(value)
		for name, printed := range map[string]string{
			"plain": value, "quoted": quoted,
			"HCL literal": strings.NewReplacer("${", "$${", "%{", "%%{").Replace(quoted),
		} {
			want := `"***"`
			if name == "plain" {
				want = "***"
			}
			if got := mask.Text(printed); got != want {
				t.Errorf("%s form of %q = %q, want %s", name, value, got, want)
			}
		}
	}
}

// A text that holds no value takes a shorter route, which must find everything the full one finds.
func TestMask_TextFindsValuesAnywhere(t *testing.T) {
	values := []string{"abcd", "zz-secret-9", "ünïcode-1"}
	for _, short := range []string{"", "xy"} { // AddSecrets takes values shorter than the shorter route looks for
		mask := &Mask{}
		mask.AddSecrets(append(values, short)...)
		for _, value := range append(values, short) {
			if value == "" {
				continue
			}
			for pad := range 9 {
				in := strings.Repeat(".", pad) + value + strings.Repeat("-", 8-pad)
				if got, want := mask.Text(in), strings.Repeat(".", pad)+"***"+strings.Repeat("-", 8-pad); got != want {
					t.Errorf("Text(%q) = %q, want %q", in, got, want)
				}
			}
		}
		if got := mask.Text("zz-sec... ab"); got != "***... ab" {
			t.Errorf("a cut value = %q", got)
		}
	}
}
