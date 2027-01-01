// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package outputmask hides secret values in what an executor reports.
package outputmask

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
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

// Mask hides the secret values a job or a sync was given in everything it reports, such as its output
// lines and its error. The zero value hides nothing until values are added. Ansible prints a value when it fails on it, and a task prints
// its arguments, so what a job reports is masked where it leaves the executor. It is a safety net: a
// value the play transforms first, for example by encoding it, is not recognised.
type Mask struct {
	mu    sync.RWMutex
	forms []string // every form of every value, longest first
	// starts holds the first bytes of every form, for a quick look at a text that holds none of them.
	starts startSet
	// wraps are the ways to break a form of one line at a space, by the last byte before the break.
	wraps [256][]wrap
	// short is the values Add leaves visible in the output. Only Holds knows them.
	short []string
	// derived is the short values that are masked where they are the whole of a text (AddDerived).
	derived []string
}

// secretKeys are the ends of the names of variables and settings that hold a secret.
var secretKeys = []string{"password", "_pass", "secret", "token", "private_key", "secret_key", "access_key", "api_key"}

// secretSetting finds a named secret in text that is not YAML, such as an INI inventory: a value in
// quotes or up to the next space, where a comma or a brace can end it or be part of it, and one that
// takes the rest of its line.
var secretSetting, secretWord, secretLine = func() (setting, word, line *regexp.Regexp) {
	name := `[\w.-]*(?:` + strings.Join(secretKeys, "|") + `)["']?[ \t]*[=:][ \t]*`
	return regexp.MustCompile(`(?i)` + name + `("[^"\n]*"|'[^'\n]*'|[^\s,}]+)`), regexp.MustCompile(`(?i)` + name + `([^\s"']\S*)`), regexp.MustCompile(`(?im)^[ \t]*["']?` + name + `(.+)$`)
}()

// AddFile masks the secrets in a file Ansible reads: the settings of a YAML or JSON file whose name
// says that they hold one, or the whole of a file that holds a single value, such as a token.
func (m *Mask) AddFile(content string) {
	if !m.addSettings(content) {
		m.Add(content)
	}
}

// AddInventory masks the secrets in an inventory file, by the names of their variables.
func (m *Mask) AddInventory(content string) {
	if m.addSettings(content) {
		return
	}
	var secrets []string
	for _, pattern := range []*regexp.Regexp{secretSetting, secretWord, secretLine} {
		for _, match := range pattern.FindAllStringSubmatch(content, -1) {
			if value := strings.TrimSpace(match[1]); !strings.Contains(value, "{{") {
				secrets = append(secrets, strings.Trim(value, `"'`))
			}
		}
	}
	m.Add(secrets...)
}

// addSettings masks the secrets in a YAML or JSON list or map, and in the URLs of any file. It
// reports whether content is a list or a map.
func (m *Mask) addSettings(content string) bool {
	m.AddURLs(content)
	// The decoder is read to the end: it accepts the "[group]" an INI file starts with as a list and
	// fails only on what follows.
	var documents []any
	for dec := yaml.NewDecoder(strings.NewReader(content)); ; {
		var document any
		err := dec.Decode(&document)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false
		}
		switch document.(type) {
		case map[string]any, map[any]any, []any:
			documents = append(documents, document)
		case nil:
		default:
			return false
		}
	}
	m.AddVariables(documents)
	return len(documents) > 0
}

// AddVariables masks the secrets among an inventory's variables, by their names.
func (m *Mask) AddVariables(v any) { m.Add(secretVariables(v)...) }

func secretVariables(v any) (secrets []string) {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			secrets = append(secrets, secretVariables(item)...)
		}
	case map[any]any: // YAML with a name that is no text, such as a port
		for key, item := range v {
			secrets = append(secrets, secretVariables(map[string]any{fmt.Sprint(key): item})...)
		}
	case map[string]any:
		for key, item := range v {
			if !slices.ContainsFunc(secretKeys, func(end string) bool { return strings.HasSuffix(strings.ToLower(key), end) }) {
				secrets = append(secrets, secretVariables(item)...)
				continue
			}
			for _, value := range LeafTexts(item) {
				// A template names where the value comes from and is no secret itself.
				if !strings.Contains(value, "{{") {
					secrets = append(secrets, value)
				}
			}
		}
	}
	return secrets
}

// urlCredentials finds the user and the password of a URL.
var urlCredentials = regexp.MustCompile(`(?i)https?://([^/\s:@]*)(?::([^/\s:@]*))?@`)

// AddURLs masks the password in each URL text holds, as written there and decoded. Without a
// password, or with GitHub's fixed word in its place, the user is a token and is masked.
func (m *Mask) AddURLs(text string) {
	for _, match := range urlCredentials.FindAllStringSubmatch(text, -1) {
		secret := match[2]
		if secret == "" || secret == "x-oauth-basic" { //nolint:gosec // G101: a fixed word, not a credential
			secret = match[1]
		}
		m.Add(secret)
		if decoded, err := url.PathUnescape(secret); err == nil {
			m.Add(decoded)
		}
	}
}

// Lines masks text of several lines that comes from stderr, as StderrLine does.
func (m *Mask) Lines(s string) string {
	var out strings.Builder
	var rests []string
	for line := range strings.Lines(s) {
		line, rests = m.StderrLine(line, rests)
		out.WriteString(line)
	}
	return out.String()
}

// AddEnv masks the values of the variables in env whose name says that they hold a secret, and the
// credentials in the URLs of the others, such as a proxy's.
func (m *Mask) AddEnv(env []string) {
	for _, entry := range env {
		name, value, _ := strings.Cut(entry, "=")
		m.AddURLs(value)
		for _, suffix := range []string{"_TOKEN", "_SECRET", "_PASSWORD", "_ACCESS_KEY"} {
			if strings.HasSuffix(name, suffix) {
				m.Add(value)
				break
			}
		}
	}
}

// Add masks values. One that is a boolean, null or shorter than minMaskedLen stays visible, and Holds
// finds it all the same.
func (m *Mask) Add(values ...string) { m.add(values, []string{"true", "false", "null", "none"}) }

// AddWords is Add for values that are masked from minMaskedLen on whatever they say, a boolean or null too.
func (m *Mask) AddWords(values ...string) { m.add(values, nil) }

// AddDerived masks values that were made from a secret. A short one says as much about the secret as a long
// one, so it is masked too, but only where it is the whole of a text: "no" occurs inside every output.
func (m *Mask) AddDerived(values ...string) {
	m.AddWords(values...)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" && len(value) < minMaskedLen {
			m.derived = append(m.derived, value)
		}
	}
}

func (m *Mask) add(values, visible []string) {
	var masked, short []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		switch {
		case value == "":
		case len(value) < minMaskedLen || slices.Contains(visible, strings.ToLower(value)):
			short = append(short, value)
		default:
			masked = append(masked, value)
		}
	}
	m.AddSecrets(masked...)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.short = append(m.short, short...)
}

// AddSecrets masks values that are known to be secrets, whatever their length or text.
func (m *Mask) AddSecrets(values ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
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
	m.starts, m.wraps = startSet{}, [256][]wrap{}
	for _, form := range m.forms {
		m.starts.add(form)
		if strings.Contains(form, "\n") {
			continue // its lines are forms of their own
		}
		for i := range len(form) {
			// The engine drops all the white space at which it breaks a line.
			if head, rest := form[:i], form[i:]; i > 0 && strings.TrimRightFunc(head, unicode.IsSpace) == head {
				if rest = strings.TrimLeftFunc(rest, unicode.IsSpace); len(rest) < len(form)-i {
					m.wraps[form[i-1]] = append(m.wraps[form[i-1]], wrap{head, rest})
				}
			}
		}
	}
}

// wrap is a form broken at white space.
type wrap struct{ head, rest string }

// startSet is the set of the first four bytes of texts.
type startSet struct {
	starts map[uint32]struct{}
	bits   [1 << 10]uint64 // a hash of each start, which rules out nearly every other quickly
	all    bool            // a text is shorter than four bytes, so that the set cannot tell
}

func startBit(start uint32) (word, bit uint32) {
	hash := start * 2654435761 >> 16
	return hash >> 6, hash & 63
}

func (s *startSet) add(text string) {
	if len(text) < 4 {
		s.all = true
		return
	}
	start := uint32(text[0])<<24 | uint32(text[1])<<16 | uint32(text[2])<<8 | uint32(text[3])
	if s.starts == nil {
		s.starts = map[uint32]struct{}{}
	}
	s.starts[start] = struct{}{}
	word, bit := startBit(start)
	s.bits[word] |= 1 << bit
}

// mayOccur reports whether one of the texts can be in s.
func (s *startSet) mayOccur(in string) bool {
	if s.all {
		return true
	}
	var start uint32
	for i := range len(in) {
		start = start<<8 | uint32(in[i])
		if i < 3 {
			continue
		}
		if word, bit := startBit(start); s.bits[word]&(1<<bit) != 0 {
			if _, ok := s.starts[start]; ok {
				return true
			}
		}
	}
	return false
}

// Text returns s with every masked value replaced, and the start of one that Ansible cut off. A nil
// mask hides nothing.
func (m *Mask) Text(s string) string {
	if m == nil {
		return s
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.starts.mayOccur(s) {
		return s
	}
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
	if len(form) < minMaskedLen {
		return s
	}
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

// StderrLine masks a line of stderr, where an older Ansible wraps an error at the width of a terminal
// and so spreads a value over lines. rests is what may follow of a value the previous line ended
// in; the second result is that for the next line.
func (m *Mask) StderrLine(s string, rests []string) (string, []string) {
	if m == nil {
		return s, nil
	}
	body := strings.TrimRight(s, "\r\n")
	newline := s[len(body):]
	if body == "" {
		return s, nil
	}
	masked := m.whole(body)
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

// WrappedLine masks a line of text that OpenTofu can have wrapped, which it does at white space only. rests is what
// may follow of a value the previous line ended in; the second result is that for the next line.
func (m *Mask) WrappedLine(s string, rests []string) (string, []string) {
	if m.hidesNothing() {
		return s, nil
	}
	body := strings.TrimRight(s, "\r\n")
	newline := s[len(body):]
	masked := m.whole(body)
	// The line starts with the rest of the value, or is a piece from its middle.
	if text := strings.TrimLeft(body, " "); text != "" {
		var next []string
		for _, rest := range rests {
			if after, ok := strings.CutPrefix(text, rest); ok && !startsWord(after) {
				masked = body[:len(body)-len(text)] + maskedValue + m.whole(after)
				next = nil
				break
			}
			if after, ok := strings.CutPrefix(rest, strings.TrimRightFunc(text, unicode.IsSpace)); ok {
				if shown := strings.TrimLeftFunc(after, unicode.IsSpace); shown != "" && shown != after {
					next = append(next, shown)
				}
			}
		}
		if len(next) > 0 {
			return maskedValue + newline, next
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if masked == "" {
		return s, nil
	}
	var next []string
	longest := 0
	for _, w := range m.wraps[masked[len(masked)-1]] {
		before, ok := strings.CutSuffix(masked, w.head)
		if !ok || endsWord(before) {
			continue
		}
		next = append(next, w.rest)
		longest = max(longest, len(w.head))
	}
	// A shorter piece is as likely an ordinary word. It stays, and the rest is masked.
	if longest >= minMaskedLen {
		masked = masked[:len(masked)-longest] + maskedValue
	}
	if masked == body {
		return s, next
	}
	return masked + newline, next
}

// WrappedLines masks text of several lines as WrappedLine does.
func (m *Mask) WrappedLines(s string) string {
	if m.hidesNothing() {
		return s
	}
	var out strings.Builder
	var rests []string
	for line := range strings.Lines(s) {
		line, rests = m.WrappedLine(line, rests)
		out.WriteString(line)
	}
	return out.String()
}

func isWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

func startsWord(s string) bool { r, _ := utf8.DecodeRuneInString(s); return isWord(r) }

func endsWord(s string) bool { r, _ := utf8.DecodeLastRuneInString(s); return isWord(r) }

// Line masks one line of output. In a structured event of the callback the text values are masked, and in
// what a task returned the names too, so that the event still parses and keeps its own names. A line without
// a masked value is returned as it is.
func (m *Mask) Line(s string) string {
	if m.hidesNothing() {
		return s
	}
	if !strings.HasPrefix(strings.TrimSpace(s), "{") {
		return m.whole(s)
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var event map[string]any
	if dec.Decode(&event) != nil || dec.More() {
		return m.whole(s)
	}
	changed := false
	if _, ok := event["_event"]; !ok {
		changed = m.object(event, nil) // no event of the callback
	} else {
		for key, value := range event {
			var names *memberNames
			switch key {
			case "_event", "_timestamp", "stats": // stats holds the recap's counts, which the API reads as numbers
				continue
			case "play", "task", "tasks":
				names = namesOfEvent
			case "hosts":
				names = namesOfHosts
			}
			if masked, differs := m.value(value, names); differs {
				event[key], changed = masked, true
			}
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

// memberNames says which names of an object's members are Ansible's own. The API and the interface read an
// event by them, and they say nothing of a secret that reads the same. Every other name is the play's, and is
// masked; nil keeps none, at any depth.
type memberNames struct {
	kept map[string]*memberNames // the names that stay, each with those of its value
	all  bool                    // every name stays
	rest *memberNames            // for the value of a member that kept does not list
}

// of returns the names for the value of the member called name, and whether name itself stays.
func (n *memberNames) of(name string) (value *memberNames, stays bool) {
	if n == nil {
		return nil, false
	}
	if value, stays = n.kept[name]; stays {
		return value, true
	}
	return n.rest, n.all
}

// keeping keeps names whose values are the play's.
func keeping(names ...string) *memberNames {
	kept := make(map[string]*memberNames, len(names))
	for _, name := range names {
		kept[name] = nil
	}
	return &memberNames{kept: kept}
}

var (
	namesOfEvent  = func() *memberNames { n := &memberNames{all: true}; n.rest = n; return n }()
	namesOfHosts  = &memberNames{all: true, rest: namesOfResult} // the hosts of the inventory
	namesOfResult = func() *memberNames {
		n := keeping(
			"action", "ansible_facts", "ansible_job_id", "ansible_loop", "ansible_loop_var", "attempts", "censored", "changed", "cmd",
			"delta", "deprecations", "dest", "diff", "end", "exception", "failed", "failed_when_result", "false_condition", "finished", "invocation",
			"item", "msg", "ping", "rc", "results", "skip_reason", "skipped", "skipped_reason", "start", "started", "stderr", "stderr_lines",
			"stdout", "stdout_lines", "unreachable", "warnings",
		)
		n.kept["results"] = n // a loop has results in its own
		n.kept["diff"] = keeping("before", "after", "before_header", "after_header")
		n.kept["ansible_facts"] = namesOfFacts
		return n
	}()
	// namesOfFacts are the facts that the job's page shows.
	namesOfFacts = func() *memberNames {
		n := keeping(
			"ansible_all_ipv4_addresses", "ansible_architecture", "ansible_default_ipv4", "ansible_distribution", "ansible_distribution_version",
			"ansible_interfaces", "ansible_kernel", "ansible_machine", "ansible_memfree_mb", "ansible_memory_mb", "ansible_memtotal_mb", "ansible_mounts",
			"ansible_os_family", "ansible_processor", "ansible_processor_cores", "ansible_processor_vcpus", "ansible_system", "ansible_uptime_seconds",
			"ansible_virtualization_type",
		)
		n.kept["ansible_default_ipv4"] = keeping("address")
		n.kept["ansible_memory_mb"] = &memberNames{kept: map[string]*memberNames{"real": keeping("free")}}
		n.kept["ansible_mounts"] = keeping("device", "mount", "fstype", "size_total")
		// A network interface has a fact of its own, which is named after it.
		n.rest = &memberNames{kept: map[string]*memberNames{"ipv4": keeping("address"), "ipv4_addresses": nil}}
		return n
	}()
)

// value masks v, a list or an object in place. It returns what stands for v, and whether anything changed.
func (m *Mask) value(v any, names *memberNames) (masked any, changed bool) {
	switch item := v.(type) {
	case string:
		if text := m.whole(item); text != item {
			return text, true
		}
	case json.Number:
		if m.Text(item.String()) == maskedValue {
			return maskedValue, true
		}
	case []any:
		for i := range item {
			if masked, differs := m.value(item[i], names); differs {
				item[i], changed = masked, true
			}
		}
	case map[string]any:
		changed = m.object(item, names)
	}
	return v, changed
}

// object masks the members of v in place, and reports whether anything changed.
func (m *Mask) object(v map[string]any, names *memberNames) (changed bool) {
	type member struct {
		name, masked string
		value        any
	}
	var hidden []member // those whose name holds a secret
	for name, item := range v {
		of, stays := names.of(name)
		if masked, differs := m.value(item, of); differs {
			item, changed = masked, true
			v[name] = item
		}
		if stays {
			continue
		}
		if masked := m.whole(name); masked != name {
			hidden = append(hidden, member{name, masked, item})
		}
	}
	if len(hidden) == 0 {
		return changed
	}
	for _, member := range hidden {
		delete(v, member.name)
	}
	slices.SortFunc(hidden, func(a, b member) int { return cmp.Compare(a.name, b.name) })
	// Names that read the same once they are masked are numbered.
	last := map[string]int{}
	for _, member := range hidden {
		unique := member.masked
		for {
			last[member.masked]++
			if n := last[member.masked]; n > 1 {
				unique = fmt.Sprintf("%s (%d)", member.masked, n)
			}
			if _, taken := v[unique]; !taken {
				break
			}
		}
		v[unique] = member.value
	}
	return true
}

// hidesNothing reports whether the mask has no value to look for in the output.
func (m *Mask) hidesNothing() bool {
	if m == nil {
		return true
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.forms) == 0 && len(m.derived) == 0
}

// whole is Text for all of a text, which can also be a short value made from a secret.
func (m *Mask) whole(s string) string {
	if value := strings.TrimSpace(s); value != "" {
		m.mu.RLock()
		derived := slices.Contains(m.derived, value)
		m.mu.RUnlock()
		if derived {
			return strings.Replace(s, value, maskedValue, 1)
		}
	}
	return m.Text(s)
}

// Holds reports whether v, a decoded JSON value with its numbers as they are written, holds one of the
// values given to the mask, however short, and whether that is in a value, in the name of a member, or both.
// In a text and in a name it is found anywhere; a number or a boolean has to be the value.
func (m *Mask) Holds(v any) (inValue, inName bool) {
	if m == nil {
		return false, false
	}
	add := func(item any) {
		value, name := m.Holds(item)
		inValue, inName = inValue || value, inName || name
	}
	switch v := v.(type) {
	case string:
		return m.holdsText(v), false
	case json.Number:
		return m.Text(v.String()) == maskedValue || m.isShort(v.String()), false
	case bool:
		return m.isShort(strconv.FormatBool(v)), false
	case []any:
		for _, item := range v {
			add(item)
		}
	case map[string]any:
		for name, item := range v {
			inName = inName || m.holdsText(name)
			add(item)
		}
	}
	return inValue, inName
}

func (m *Mask) holdsText(s string) bool {
	if m.Text(s) != s {
		return true
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.ContainsFunc(m.short, func(value string) bool { return strings.Contains(s, value) })
}

// isShort reports whether s, a number or a boolean, is one of the short values.
func (m *Mask) isShort(s string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.ContainsFunc(m.short, func(value string) bool { return strings.EqualFold(s, value) })
}

// LeafTexts lists the strings and numbers a variable's value holds, as Ansible prints them.
func LeafTexts(v any) []string {
	switch v := v.(type) {
	case nil, bool:
		return nil
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
			out = append(out, LeafTexts(item)...)
		}
		return out
	case map[any]any:
		var out []string
		for _, item := range v {
			out = append(out, LeafTexts(item)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, item := range v {
			out = append(out, LeafTexts(item)...)
		}
		return out
	}
	number, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return numberTexts(string(number))
}

// numberTexts lists the spellings of a JSON number in Ansible's output: as it is written, which is how
// Python prints an integer, and for any other number also in the form Python gives a float.
func numberTexts(literal string) []string {
	texts := []string{literal}
	if !strings.ContainsAny(literal, ".eE") {
		return texts
	}
	f, err := strconv.ParseFloat(literal, 64)
	if err != nil {
		return texts // Python reads infinity, whose text is no secret
	}
	format := byte('f')
	if abs := math.Abs(f); abs != 0 && (abs < 1e-4 || abs >= 1e16) {
		format = 'e'
	}
	printed := strconv.FormatFloat(f, format, -1, 64)
	if format == 'f' && !strings.Contains(printed, ".") {
		printed += ".0"
	}
	if printed != literal {
		texts = append(texts, printed)
	}
	return texts
}

// printedForms is value as it is, and as it appears inside a JSON string, a Python string, a YAML
// string and a shell-quoted argument, which is how Ansible prints the arguments of a task and of a
// command, and inside a Go string and an HCL string, which is how OpenTofu prints a value.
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
	quoted := strconv.Quote(value)
	quoted = quoted[1 : len(quoted)-1]
	return append(forms,
		quoted, strings.NewReplacer("${", "$${", "%{", "%%{").Replace(quoted),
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
