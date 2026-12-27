// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"fmt"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A play that prints what its custom credentials gave it, as text, inside a result and in an error, shows no
// value of a secret field and no value whose template mentions one. The others stay readable (#991, AC-09).
func TestCustomCredentialMask_PrintedValues(t *testing.T) {
	const (
		token  = `tök"en-4f1c` //nolint:gosec // G101: a made-up value
		keyOne = "first-line-of-the-key"
		keyTwo = "second-line-of-the-key"
	)
	credentials := []runnercontract.CustomCredential{{
		Name: "own", Type: "Own type",
		SecretFields: []string{"token", "key", "word", "unused", "user"},
		Values: map[string]any{
			"token": token, "key": keyOne + "\n" + keyTwo + "\n", "word": "none", "unused": "not-injected-9", "user": "", "username": "deploy-user", "region": "eu-west-7",
		},
		Injectors: runnercontract.CredentialInjectors{
			Env: map[string]string{ //nolint:gosec // G101: templates
				"OWN_API":    "{{ token }}",
				"OWN_BRANCH": "{% if token %}signed-in{% else %}anonymous{% endif %}",
				"OWN_REGION": "{{ region }}",
				// Named like a secret, and its template mentions none. user is a secret field, username is not.
				"OWN_USER_TOKEN": "{{ username }}",
				"OWN_KEY_FILE":   "{{ tower.filename }}",
			},
			ExtraVars: map[string]any{
				"own_upper": "{{ token | upper }}",
				"own_word":  "{{ word }}",
				"own_flag":  "{% if token %}yes{% else %}no{% endif %}",
				"own":       map[string]any{"list": []any{"joined:{{ token }}:{{ region }}", "zone-{{ region }}"}, "key": "{{ key }}"},
			},
			File: map[string]string{"template": "{{ key }}"},
		},
	}}
	const tasks = `    - ansible.builtin.command: {argv: ["printenv"]}
      register: printed
    - ansible.builtin.debug: {var: printed}
    - ansible.builtin.debug: {msg: "text {{ own_upper }} and {{ own.list[0] }} and {{ own.key }} and {{ own_word }} and {{ own.list[1] }}"}
    - ansible.builtin.debug: {msg: {own: "{{ own }}", upper: "{{ own_upper }}", word: ["{{ own_word }}"], branch: "{{ lookup('env', 'OWN_BRANCH') }}"}}
    - ansible.builtin.debug: {msg: "{{ {own_upper: 'named', 'and ' ~ lookup('env', 'OWN_API'): {'flag': own_flag}} }}"}
    - ansible.builtin.debug: {var: own_flag}
    - ansible.builtin.debug: {msg: "yes, eu-west-7"}
    - ansible.builtin.debug: {msg: "{{ lookup('file', lookup('env', 'OWN_KEY_FILE')) }} not-injected-9"}
    - ansible.builtin.command: {argv: ["sh", "-c", "echo \"$OWN_API $OWN_REGION\" >&2; exit 3"]}
      ignore_errors: true
    - ansible.builtin.fail: {msg: "stopped with {{ own_upper }} {{ own.list }} {{ lookup('env', 'OWN_API') }} for {{ lookup('env', 'OWN_USER_TOKEN') }}"}
`
	cp, _ := customCredentialJob(t, credentials, nil, nil, nil, tasks)
	run := runJob(t, cp, Options{})
	if run.result.Status != "failed" {
		t.Fatalf("result = %+v, want failed; output:\n%s", run.result, strings.Join(cp.outputs, "\n"))
	}
	output := strings.Join(cp.outputs, "\n")
	for where, text := range map[string]string{"output": output, "events": fmt.Sprint(cp.recorded()), "completion": string(cp.completionBody)} {
		for _, secret := range []string{"en-4f1c", "EN-4F1C", keyOne, keyTwo, "signed-in", "joined:", "not-injected-9", `"none"`, `"yes"`} {
			if strings.Contains(text, secret) {
				t.Errorf("the %s holds %q:\n%s", where, secret, text)
			}
		}
	}
	for _, public := range []string{"OWN_REGION=eu-west-7", "zone-eu-west-7", "OWN_USER_TOKEN=deploy-user", "for deploy-user", "stopped with ***", `"***":"named"`, `"and ***":{"flag":"***"}`, "yes, eu-west-7"} {
		if !strings.Contains(output, public) {
			t.Errorf("the output does not show %q:\n%s", public, output)
		}
	}
}

// What a failure before the play says is masked as well.
func TestCustomCredentialMask_ErrorsBeforeThePlay(t *testing.T) {
	renderStubs(t)
	cp := renderJob(environment("{{ '" + renderToken + "' ~ nope }}"))
	cp.artifacts["custom_credentials"].([]runnercontract.CustomCredential)[0].Name = "named " + renderToken
	if message := runJob(t, cp, Options{}).result.ErrorMessage; !strings.Contains(message, "named ***") {
		t.Errorf("the error %q shows a value", message)
	}
}
