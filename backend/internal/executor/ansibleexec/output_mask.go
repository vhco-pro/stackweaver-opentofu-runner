// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

const (
	// maskedValue stands in for a secret value in what a job reports.
	maskedValue = "***"
	// minMaskedLen is the shortest value masked. A shorter one, such as "yes" or a digit, occurs in
	// ordinary output, which masking it would make unreadable.
	minMaskedLen = 4
	// minMaskedLineLen is the shortest single line of a multi-line value, such as a private key,
	// that is masked on its own.
	minMaskedLineLen = 8
)

// outputMask hides the secret values a job was given in everything the job reports: its output
// lines, its events and its error. Ansible prints a value when it fails on it, and a task prints
// its arguments, so what a job reports is masked where it leaves the executor. It is a safety net: a
// value the play transforms first, for example by encoding it, is not recognised.
type outputMask struct {
	mu    sync.RWMutex
	forms []string // every form of every value, longest first
}

// newOutputMask masks the values of the variables the job's artifacts name as secret, its
// credentials and the secrets among its environment variables.
func newOutputMask(arts *runnercontract.AnsibleArtifacts) *outputMask {
	m := &outputMask{}
	for _, name := range arts.SecretExtraVars {
		m.add(leafTexts(arts.ExtraVars[name])...)
	}
	if c := arts.Credential; c != nil {
		m.add(c.Password, c.SSHKey, c.VaultToken, c.BecomePassword)
	}
	for _, vault := range arts.Vaults {
		m.add(vault.Password)
	}
	if arts.GCPServiceAccount != "" {
		var account struct {
			PrivateKey string `json:"private_key"`
		}
		_ = json.Unmarshal([]byte(arts.GCPServiceAccount), &account)
		m.add(arts.GCPServiceAccount, account.PrivateKey)
	}
	// The Galaxy servers an ansible.cfg names carry their credentials in it.
	for line := range strings.Lines(arts.AnsibleCfg) {
		i := strings.IndexAny(line, "=:")
		if i < 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(line[:i])) {
		case "token", "password", "client_secret":
			m.add(line[i+1:])
		}
	}
	m.addURLs(arts.AnsibleCfg)
	// The password of a machine credential can reach the job in the inventory only.
	var inventory any
	if json.Unmarshal([]byte(arts.InventoryContent), &inventory) == nil {
		m.addInventory(inventory)
	}
	for name, value := range arts.EnvironmentVars {
		m.addEnv([]string{name + "=" + value})
	}
	return m
}

// addInventory masks the connection passwords in an inventory's variables.
func (m *outputMask) addInventory(v any) {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			m.addInventory(item)
		}
	case map[string]any:
		for key, item := range v {
			if !strings.HasSuffix(key, "_password") && !strings.HasSuffix(key, "_pass") {
				m.addInventory(item)
				continue
			}
			for _, value := range leafTexts(item) {
				// A template names where the value comes from and is no secret itself.
				if !strings.Contains(value, "{{") {
					m.add(value)
				}
			}
		}
	}
}

// urlCredentials finds the user and the password of a URL.
var urlCredentials = regexp.MustCompile(`(?i)https?://([^/\s:@]*)(?::([^/\s:@]*))?@`)

// addURLs masks the password in each URL text holds, as written there and decoded. Without a
// password, or with GitHub's fixed word in its place, the user is a token and is masked.
func (m *outputMask) addURLs(text string) {
	for _, match := range urlCredentials.FindAllStringSubmatch(text, -1) {
		secret := match[2]
		if secret == "" || secret == "x-oauth-basic" { //nolint:gosec // G101: a fixed word, not a credential
			secret = match[1]
		}
		m.add(secret)
		if decoded, err := url.PathUnescape(secret); err == nil {
			m.add(decoded)
		}
	}
}

// lines masks text of several lines that comes from stderr, as wrapped does.
func (m *outputMask) lines(s string) string {
	var out strings.Builder
	var rests []string
	for line := range strings.Lines(s) {
		line, rests = m.wrapped(line, rests)
		out.WriteString(line)
	}
	return out.String()
}

// addEnv masks the values of the variables in env whose name says that they hold a secret, and the
// credentials in the URLs of the others, such as a proxy's.
func (m *outputMask) addEnv(env []string) {
	for _, entry := range env {
		name, value, _ := strings.Cut(entry, "=")
		m.addURLs(value)
		for _, suffix := range []string{"_TOKEN", "_SECRET", "_PASSWORD", "_ACCESS_KEY"} {
			if strings.HasSuffix(name, suffix) {
				m.add(value)
				break
			}
		}
	}
}

func (m *outputMask) add(values ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, value := range values {
		value = strings.TrimSpace(value)
		if len(value) < minMaskedLen {
			continue
		}
		m.forms = append(m.forms, printedForms(value)...)
		if !strings.Contains(value, "\n") {
			continue
		}
		// Output is reported line by line, so a value of several lines is matched by line too.
		for line := range strings.Lines(value) {
			line = strings.TrimSpace(line)
			if len(line) >= minMaskedLineLen && !strings.HasPrefix(line, "-----") {
				m.forms = append(m.forms, printedForms(line)...)
			}
		}
	}
	slices.SortFunc(m.forms, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(b), len(a)), cmp.Compare(a, b))
	})
	m.forms = slices.Compact(m.forms)
}

// text returns s with every masked value replaced, and the start of one that Ansible cut off. A nil
// mask hides nothing.
func (m *outputMask) text(s string) string {
	if m == nil {
		return s
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, form := range m.forms {
		s = strings.ReplaceAll(s, form, maskedValue)
	}
	// Ansible cuts the line of a file it shows in an error, such as the one line of the variables
	// file, and marks the cut with an ellipsis.
	if strings.Contains(s, "...") {
		for _, form := range m.forms {
			s = maskCut(s, form)
		}
	}
	return s
}

// maskCut replaces the starts of form in s that end in an ellipsis.
func maskCut(s, form string) string {
	for from := 0; ; {
		i := strings.Index(s[from:], form[:minMaskedLen])
		if i < 0 {
			return s
		}
		start := from + i
		end := start
		for end < len(s) && end-start < len(form) && s[end] == form[end-start] {
			end++
		}
		from = start + 1
		piece := strings.TrimRight(s[start:end], " ")
		rest := strings.TrimLeft(s[end:], " ")
		if len(piece) >= minMaskedLen && (strings.HasPrefix(rest, "...") || strings.HasPrefix(rest, "[...]")) {
			s = s[:start] + maskedValue + s[start+len(piece):]
			from = start + len(maskedValue)
		}
	}
}

// wrapped masks a line of stderr, where an older Ansible wraps an error at the width of a terminal
// and so spreads a value over lines. rests is what may follow of a value the previous line ended
// in; the second result is that for the next line.
func (m *outputMask) wrapped(s string, rests []string) (string, []string) {
	if m == nil {
		return s, nil
	}
	body := strings.TrimRight(s, "\r\n")
	newline := s[len(body):]
	if body == "" {
		return s, nil
	}
	masked := m.text(body)
	var next []string
	if strings.HasPrefix(body, maskedValue) || !strings.HasPrefix(masked, maskedValue) {
		for _, rest := range rests {
			rest = strings.TrimLeft(rest, " ")
			if after, ok := strings.CutPrefix(masked, rest); ok && rest != "" {
				masked = maskedValue + after
				break
			}
			// The whole line is a piece from the middle of the value.
			if after, ok := strings.CutPrefix(rest, masked); ok {
				next = append(next, after)
			}
		}
	}
	if len(next) > 0 {
		return maskedValue + newline, next
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	longest := 0
	for _, form := range m.forms {
		if strings.Contains(form, "\n") {
			continue // its lines are forms of their own
		}
		for n := min(len(form)-1, len(masked)); n > 0; n-- {
			if strings.HasSuffix(masked, form[:n]) {
				next = append(next, form[n:])
				longest = max(longest, n)
				break
			}
		}
	}
	// A shorter piece is as likely the end of an ordinary word. It stays, and the rest is masked.
	if longest >= minMaskedLen {
		masked = masked[:len(masked)-longest] + maskedValue
	}
	return masked + newline, next
}

// line masks one line of output. In a structured event of the callback only the text values are
// masked, so that the event still parses; a line without a masked value is returned as it is.
func (m *outputMask) line(s string) string {
	if !strings.HasPrefix(strings.TrimSpace(s), "{") {
		return m.text(s)
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var event map[string]any
	if dec.Decode(&event) != nil || dec.More() {
		return m.text(s)
	}
	changed := false
	for key, value := range event {
		// stats holds the recap's counts, which the API reads as numbers.
		if key != "_event" && key != "_timestamp" && key != "stats" {
			event[key] = m.value(value, &changed)
		}
	}
	if !changed {
		return s
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(event); err != nil {
		return maskedValue + "\n"
	}
	return out.String()
}

func (m *outputMask) value(v any, changed *bool) any {
	switch v := v.(type) {
	case string:
		masked := m.text(v)
		*changed = *changed || masked != v
		return masked
	case json.Number:
		if m.text(v.String()) == maskedValue {
			*changed = true
			return maskedValue
		}
	case []any:
		for i := range v {
			v[i] = m.value(v[i], changed)
		}
	case map[string]any:
		for key := range v {
			v[key] = m.value(v[key], changed)
		}
	}
	return v
}

// leafTexts lists the strings and numbers a variable's value holds, as Ansible prints them.
func leafTexts(v any) []string {
	switch v := v.(type) {
	case nil, bool:
		return nil
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
			out = append(out, leafTexts(item)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, item := range v {
			out = append(out, leafTexts(item)...)
		}
		return out
	}
	number, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return []string{string(number)}
}

// printedForms is value as it is, and as it appears inside a JSON string, a Python string, a YAML
// string and a shell-quoted argument, which is how Ansible prints the arguments of a task and of a
// command.
func printedForms(value string) []string {
	forms := []string{value}
	for _, escapeHTML := range []bool{false, true} {
		var out bytes.Buffer
		enc := json.NewEncoder(&out)
		enc.SetEscapeHTML(escapeHTML)
		if err := enc.Encode(value); err == nil {
			quoted := strings.TrimSpace(out.String())
			quoted = quoted[1 : len(quoted)-1]
			forms = append(forms, quoted, asciiEscaped(quoted))
		}
	}
	python := strings.NewReplacer(`\`, `\\`, `'`, `\'`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return append(forms,
		python.Replace(value),
		strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\r", `\r`, "\t", `\t`).Replace(value),
		strings.ReplaceAll(value, `'`, `''`),
		strings.ReplaceAll(value, `'`, `'"'"'`))
}

// asciiEscaped writes the characters of a JSON string outside ASCII as Python's json module does.
func asciiEscaped(s string) string {
	var out strings.Builder
	for _, r := range s {
		switch {
		case r < 0x7f:
			out.WriteRune(r)
		case r > 0xffff:
			high, low := utf16.EncodeRune(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, high, low)
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	return out.String()
}
