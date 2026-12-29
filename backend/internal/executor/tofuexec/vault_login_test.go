// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A Vault registration covers the whole organization, so a run its role does not admit still runs,
// with the reason in its log; one whose workspace asks for Vault fails.
func TestExecute_ARejectedVaultLogin(t *testing.T) {
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) }))
	defer vault.Close()
	for _, tt := range []struct{ name, required, status string }{
		{"continues", "", "completed"},
		{"fails a workspace that needs Vault", "true", "failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newTofuHarness(t, "run-vault")
			h.api.artifacts.EnvironmentVars = map[string]string{ //nolint:gosec // G101: fixture values, not credentials
				"VAULT_OIDC_RAW_TOKEN": "eyJ.placeholder.token", "VAULT_OIDC_ADDRESS": vault.URL, "VAULT_OIDC_ROLE": "r", "TFC_VAULT_PROVIDER_AUTH": tt.required,
			}
			if res := h.execute(t, "plan"); res.Status != tt.status {
				t.Fatalf("status = %q (%v), want %q", res.Status, res.Err, tt.status)
			}
			if tt.status == "failed" {
				if !strings.Contains(h.api.completed.ErrorMessage, "Vault") {
					t.Errorf("error message = %q, want the Vault login", h.api.completed.ErrorMessage)
				}
				return
			}
			var log strings.Builder
			for _, o := range h.api.outputs {
				log.WriteString(o.Output)
			}
			if !strings.Contains(log.String(), "continuing without a Vault token") || !strings.Contains(log.String(), "TFC_VAULT_PROVIDER_AUTH=true") {
				t.Errorf("the run's log does not say why it has no Vault token: %q", log.String())
			}
			env := h.read(t, "plan.env")
			if env == "" || strings.Contains(env, "\nVAULT_") {
				t.Error("tofu was handed Vault variables although the login was rejected")
			}
		})
	}
}

func TestExecute_RequiresAVaultTokenBeforeStarting(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "machine-placeholder")
	for _, tt := range []struct {
		name, token, status string
		loginInputs         bool
	}{
		{name: "missing token", status: "failed"},
		{name: "workspace token", token: "workspace-placeholder", status: "completed"},
		{name: "workspace token with login inputs", token: "workspace-placeholder", status: "completed", loginInputs: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newTofuHarness(t, "run-vault-required")
			h.api.artifacts.EnvironmentVars = map[string]string{"TFC_VAULT_PROVIDER_AUTH": "true"}
			if tt.token != "" {
				h.api.artifacts.EnvironmentVars["VAULT_TOKEN"] = tt.token
			}
			if tt.loginInputs {
				h.api.artifacts.EnvironmentVars["VAULT_OIDC_RAW_TOKEN"] = "eyJ.placeholder.token"
			}
			if res := h.execute(t, "plan"); res.Status != tt.status {
				t.Fatalf("status = %q (%v), want %q", res.Status, res.Err, tt.status)
			}
			env := h.read(t, "plan.env")
			if tt.token == "" {
				if env != "" || !strings.Contains(h.api.completed.ErrorMessage, "Vault token is required") {
					t.Fatal("the run must report the missing Vault token before starting the engine")
				}
			} else if !strings.Contains(env, "VAULT_TOKEN="+tt.token+"\n") ||
				strings.Contains(env, "TERRAFORM_VAULT_SKIP_CHILD_TOKEN=") || strings.Contains(env, "VAULT_OIDC_RAW_TOKEN=") {
				t.Error("the workspace's token or its provider defaults changed")
			}
		})
	}
}

func TestExecute_VaultProviderUsesTheManagedTokenByDefault(t *testing.T) {
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/token/revoke-self" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = w.Write([]byte(`{"auth":{"client_token":"placeholder","lease_duration":3600,"renewable":true}}`))
	}))
	defer vault.Close()
	for _, tt := range []struct{ name, override, want string }{
		{"default", "", "true"},
		{"explicit override", "false", "false"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newTofuHarness(t, "run-vault-provider")
			h.api.artifacts.EnvironmentVars = map[string]string{ //nolint:gosec // G101: fixture values, not credentials
				"VAULT_OIDC_RAW_TOKEN": "eyJ.placeholder.token", "VAULT_OIDC_ADDRESS": vault.URL, "VAULT_OIDC_ROLE": "r",
				"TERRAFORM_VAULT_SKIP_CHILD_TOKEN": tt.override,
			}
			if res := h.execute(t, "plan"); res.Status != "completed" {
				t.Fatalf("plan = %+v", res)
			}
			if env := h.read(t, "plan.env"); !strings.Contains(env, "TERRAFORM_VAULT_SKIP_CHILD_TOKEN="+tt.want+"\n") {
				t.Errorf("the engine did not get TERRAFORM_VAULT_SKIP_CHILD_TOKEN=%s", tt.want)
			}
		})
	}
}

// The run's Vault token is revoked once, after the engine has finished with it.
func TestExecute_RevokesTheVaultTokenAfterTheRun(t *testing.T) {
	h := newTofuHarness(t, "run-revoke")
	revocations := 0
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/revoke-self") {
			_, _ = w.Write([]byte(`{"auth":{"client_token":"placeholder","lease_duration":3600,"renewable":true}}`))
			return
		}
		h.api.mu.Lock()
		defer h.api.mu.Unlock()
		revocations++
		if h.api.plan == nil {
			t.Error("the token was revoked before the plan was finished and stored")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer vault.Close()
	h.api.artifacts.EnvironmentVars = map[string]string{ //nolint:gosec // G101: fixture values, not credentials
		"VAULT_OIDC_RAW_TOKEN": "eyJ.placeholder.token", "VAULT_OIDC_ADDRESS": vault.URL, "VAULT_OIDC_ROLE": "r",
	}
	if res := h.execute(t, "plan"); res.Status != "completed" {
		t.Fatalf("plan = %+v", res)
	}
	if revocations != 1 {
		t.Errorf("revocations = %d, want 1", revocations)
	}
}

// A guarded apply has no client while it runs, so its warning is sent to the run's log afterwards.
func TestRunPreparedMutation_TheVaultWarningReachesTheLog(t *testing.T) {
	line := vaultWarningLine("Warning: continuing without a Vault token: placeholder.")
	got := guardedOutput(t, "Warning: continuing without a Vault token: placeholder.")
	if lines := strings.SplitN(got, "\n", 4); len(lines) != 4 || lines[3] != line {
		t.Errorf("apply log = %q, want the warning after three header lines", got)
	}
}
