// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
)

// What a job reports, its output lines, its events and its error, holds none of the values the job
// was given in confidence, however Ansible printed them. Other values stay readable.
func TestExecute_ReportsNoSecretValues(t *testing.T) {
	stubs := newJobStubs(t)
	// The body's first line, as a task that prints the key file shows it.
	key := sshKey(t, newEd25519(t), "")
	keyLine := strings.Split(key, "\n")[1]
	script := `#!/bin/sh
cat <<'OUT'
{"_event":"v2_runner_on_failed","hosts":{"web-1":{"cmd":["/bin/login","p\"w/42-\u00e9"],"msg":"region eu-west, p\"w/42-\u00e9","rc":1}}}
plain ssh-pass-1 and become-pass-1
OUT
cat >&2 <<'ERR'
[ERROR]: invalid literal for int(): 'p"w/42-é'
vault-pass-1 cloud-secret-1 ` + keyLine + ` region eu-west
ERR
exit 2
`
	if err := os.WriteFile(filepath.Join(stubs.dir, "ansible-playbook"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stubs.dir, "sshpass"), []byte("#!/bin/sh\n"), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
	cp := &fakeControlPlane{artifacts: map[string]any{
		"playbook_path":     "site.yml",
		"playbook_content":  "- hosts: all\n",
		"extra_vars":        map[string]any{"db_password": `p"w/42-é`, "region": "eu-west"}, //nolint:gosec // G101: a made-up value
		"secret_extra_vars": []string{"db_password"},
		"environment_vars":  map[string]string{"AWS_SECRET_ACCESS_KEY": "cloud-secret-1", "AWS_REGION": "eu-west"},
		"credential": map[string]any{
			"type": "ssh", "username": "deploy", "password": "ssh-pass-1", "become_password": "become-pass-1",
			"ssh_key": key,
		},
		"vaults": []map[string]any{{"password": "vault-pass-1"}},
	}}
	run := runJob(t, cp, Options{})
	if run.result.Status != "failed" {
		t.Fatalf("result = %+v, want failed", run.result)
	}

	reported := map[string]string{
		"output":     strings.Join(cp.outputs, ""),
		"events":     fmt.Sprintf("%+v", cp.recorded()),
		"completion": fmt.Sprint(cp.completion["error_message"]),
	}
	for where, text := range reported {
		for _, secret := range []string{`p"w/42`, `p\"w/42`, "ssh-pass-1", "become-pass-1", "vault-pass-1", "cloud-secret-1", keyLine} {
			if strings.Contains(text, secret) {
				t.Errorf("the %s holds %q:\n%s", where, secret, text)
			}
		}
	}
	for _, where := range []string{"output", "completion"} {
		if !strings.Contains(reported[where], "eu-west") || !strings.Contains(reported[where], "***") {
			t.Errorf("the %s lost its other text or the mark of a hidden value:\n%s", where, reported[where])
		}
	}
	var event map[string]any
	// stdout and stderr are streamed side by side, so the event is not always the first line.
	i := slices.IndexFunc(cp.outputs, func(o string) bool { return strings.HasPrefix(o, "{") })
	if i < 0 {
		t.Fatalf("no structured event in %q", cp.outputs)
	}
	if err := json.Unmarshal([]byte(cp.outputs[i]), &event); err != nil || event["_event"] != "v2_runner_on_failed" {
		t.Errorf("the structured event no longer parses (%v): %s", err, cp.outputs[i])
	}
}

// The error keeps the end of a long stderr. Where that is cut must not leave a piece of a value.
func TestExecute_ACutErrorHoldsNoPartOfASecret(t *testing.T) {
	stubs := newJobStubs(t)
	const secret = "0123456789abcdefghijklmnopqrstuvwxyz"
	// Unmasked, the kept end of this output starts in the middle of the value.
	script := fmt.Sprintf(`#!/bin/sh
{
	head -c 200 /dev/zero | tr '\0' x; echo
	echo '%s'
	head -c %d /dev/zero | tr '\0' x; echo
} >&2
exit 2
`, secret, executor.MaxReportedOutput-len(secret)/2)
	if err := os.WriteFile(filepath.Join(stubs.dir, "ansible-playbook"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
	cp := &fakeControlPlane{artifacts: map[string]any{
		"playbook_path": "site.yml", "playbook_content": "- hosts: all\n",
		"extra_vars": map[string]any{"token": secret}, "secret_extra_vars": []string{"token"},
	}}
	message := runJob(t, cp, Options{}).result.ErrorMessage
	if !strings.Contains(message, executor.TailOmitted) {
		t.Fatalf("the error was not cut, so this proves nothing: %d bytes", len(message))
	}
	if strings.Contains(message, "wxyz") {
		t.Errorf("the cut error starts with a piece of the value: %.200q", message)
	}
}

// An Ansible that wraps its errors spreads a value over lines, and one that prints an excerpt of the
// variables file cuts it. Neither leaves a piece of the value in the output or the error.
func TestExecute_ReportsNoPieceOfAWrappedOrCutSecret(t *testing.T) {
	stubs := newJobStubs(t)
	const script = `#!/bin/sh
cat >&2 <<'ERR'
[ERROR]: cannot sign in with correct horse
battery staple to the server
1 {"passphrase":"correct horse batt...
ERR
exit 2
`
	if err := os.WriteFile(filepath.Join(stubs.dir, "ansible-playbook"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
	cp := &fakeControlPlane{artifacts: map[string]any{
		"playbook_path": "site.yml", "playbook_content": "- hosts: all\n",
		"extra_vars": map[string]any{"passphrase": "correct horse battery staple"}, "secret_extra_vars": []string{"passphrase"},
	}}
	message := runJob(t, cp, Options{}).result.ErrorMessage
	for where, text := range map[string]string{"error": message, "output": strings.Join(cp.outputs, "")} {
		for _, piece := range []string{"correct", "horse", "batt", "staple"} {
			if strings.Contains(text, piece) {
				t.Errorf("the %s holds %q:\n%s", where, piece, text)
			}
		}
		if !strings.Contains(text, "to the server") {
			t.Errorf("the %s lost its other text:\n%s", where, text)
		}
	}
}

// What the executor records as an event is masked too.
func TestAPISink_MasksEvents(t *testing.T) {
	cp := &fakeControlPlane{}
	client, _ := newTestClient(t, cp)
	mask := &outputmask.Mask{}
	mask.Add("hub-token-1")
	sink := apiSink{client: client, jobID: testJobID, mask: mask}
	if err := sink.Emit(t.Context(), Event{Event: "workload_identity", Task: "with hub-token-1", Stdout: "out hub-token-1", Stderr: "err hub-tok\nen-1 end"}); err != nil {
		t.Fatal(err)
	}
	events := fmt.Sprintf("%+v", cp.recorded())
	if strings.Contains(events, "hub-tok") || !strings.Contains(events, "err ***\n*** end") {
		t.Errorf("events = %s", events)
	}
}
