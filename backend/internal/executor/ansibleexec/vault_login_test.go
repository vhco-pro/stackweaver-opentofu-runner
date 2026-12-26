// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// A Vault registration covers the whole organization, so a job its role does not admit still runs,
// with the reason in its output.
func TestRunAnsiblePlaybook_ARejectedVaultLoginIsAWarning(t *testing.T) {
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) }))
	defer vault.Close()
	stubs := newJobStubs(t)
	cp := &fakeControlPlane{artifacts: map[string]any{
		"playbook_path":    "site.yml",
		"playbook_content": "- hosts: all\n",
		"environment_vars": map[string]any{ //nolint:gosec // G101: fixture values, not credentials
			"VAULT_OIDC_RAW_TOKEN": "eyJ.placeholder.token", "VAULT_OIDC_ADDRESS": vault.URL, "VAULT_OIDC_ROLE": "r",
		},
	}}

	run := runJob(t, cp, Options{})

	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	if !slices.ContainsFunc(cp.events, func(e Event) bool {
		return e.Event == "workload_identity" && strings.Contains(e.Stdout, "continuing without a Vault token")
	}) {
		t.Errorf("events = %+v, want the reason there is no Vault token", cp.events)
	}
	if env := stubs.read(t, "full_env"); strings.Contains(env, "VAULT_OIDC") || strings.Contains(env, "VAULT_TOKEN") {
		t.Error("the play was handed Vault variables although the login was rejected")
	}
}

// The job's Vault token is revoked once, after the play has finished with it.
func TestRunAnsiblePlaybook_RevokesTheVaultTokenAfterThePlay(t *testing.T) {
	newJobStubs(t)
	cp := &fakeControlPlane{}
	revocations := 0
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/revoke-self") {
			_, _ = w.Write([]byte(`{"auth":{"client_token":"placeholder","lease_duration":3600,"renewable":true}}`))
			return
		}
		cp.mu.Lock()
		defer cp.mu.Unlock()
		revocations++
		if !strings.Contains(strings.Join(cp.outputs, "\n"), "stub play ok") {
			t.Error("the token was revoked before the play had finished")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer vault.Close()
	cp.artifacts = map[string]any{
		"playbook_path":    "site.yml",
		"playbook_content": "- hosts: all\n",
		"environment_vars": map[string]any{ //nolint:gosec // G101: fixture values, not credentials
			"VAULT_OIDC_RAW_TOKEN": "eyJ.placeholder.token", "VAULT_OIDC_ADDRESS": vault.URL, "VAULT_OIDC_ROLE": "r",
		},
	}
	if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	if revocations != 1 {
		t.Errorf("revocations = %d, want 1", revocations)
	}
}
