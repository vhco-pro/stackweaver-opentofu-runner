// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/services/oidc"
)

// TestVaultLogin_RealVaultContainer is the real end-to-end runtime proof for
// tfe_vault_oidc_configuration: it stands up a throwaway `hashicorp/vault` dev container, configures
// its JWT auth method to trust a Stackweaver issuer (JWKS served from a live signing key), and proves
// the executor exchanges a minted JWT for a genuine Vault client token. The OpenTofu provider
// reads before and after the role and child token TTLs, and Vault refuses the token after revocation.
//
// Gated behind VAULT_E2E=1. It needs Docker with Linux host networking, OpenTofu and access
// to install the pinned Vault provider.
// Run locally with: VAULT_E2E=1 go test -tags integration ./internal/executor/identity/ -run TestVaultLogin_RealVaultContainer -v
func TestVaultLogin_RealVaultContainer(t *testing.T) {
	if testing.Short() || os.Getenv("VAULT_E2E") != "1" {
		t.Skip("set VAULT_E2E=1 (Docker + Linux host networking required) to run the real-Vault test")
	}
	for _, binary := range []string{"docker", "tofu"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("DEV_INSECURE_KEY", "1") // AUD-121: NewSigningKey fails closed without a key/dev flag
	signingKey, err := oidc.NewSigningKey()
	if err != nil {
		t.Fatalf("NewSigningKey: %v", err)
	}
	ts := oidc.NewTokenService(signingKey, "https://stackweaver.example.com")

	// Serve the JWKS the Vault container will fetch to verify our tokens. --network host lets the
	// container reach this 127.0.0.1 listener.
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(signingKey.JWKS())
	}))
	defer jwks.Close()

	const rootToken = "root"
	// A name and port of its own, so two checkouts on one host do not remove each other's Vault.
	name := "sw-vault-oidc-e2e-" + strings.ToLower(rand.Text()[:8])
	free, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // a local port probe
	if err != nil {
		t.Fatal(err)
	}
	listen := free.Addr().String()
	_ = free.Close()
	vaultAddr := "http://" + listen
	ctx := context.Background()
	run := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--network", "host", "--cap-add=IPC_LOCK", //nolint:gosec // G204: a name and port this test chose
		"-e", "VAULT_DEV_ROOT_TOKEN_ID="+rootToken,
		"-e", "VAULT_DEV_LISTEN_ADDRESS="+listen,
		"--name", name, "hashicorp/vault:latest")
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("starting the Vault container: %v: %s", err, out)
	}
	defer func() { _ = exec.CommandContext(context.Background(), "docker", "rm", "-f", name).Run() }() //nolint:gosec // G204: this test's own container

	// Wait for Vault to be ready.
	ready := false
	for i := 0; i < 240; i++ {
		resp, herr := http.Get(vaultAddr + "/v1/sys/health") //nolint:noctx,gosec // local test poll
		if herr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !ready {
		t.Fatal("vault did not become ready")
	}

	subject := "organization:dev-test:project:default:workspace:production:run_phase:plan"
	vaultDo := func(method, path string, body any) {
		var buf bytes.Buffer
		if body != nil {
			if encErr := json.NewEncoder(&buf).Encode(body); encErr != nil {
				t.Fatalf("encode vault request body: %v", encErr)
			}
		}
		req, _ := http.NewRequestWithContext(context.Background(), method, vaultAddr+path, &buf)
		req.Header.Set("X-Vault-Token", rootToken)
		req.Header.Set("Content-Type", "application/json")
		resp, derr := http.DefaultClient.Do(req)
		if derr != nil {
			t.Fatalf("vault %s %s: %v", method, path, derr)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode >= 300 {
			t.Fatalf("vault %s %s -> HTTP %d", method, path, resp.StatusCode)
		}
	}

	// Enable + configure JWT auth trusting our JWKS, and a role bound to our audience + subject.
	vaultDo(http.MethodPost, "/v1/sys/auth/jwt", map[string]string{"type": "jwt"})
	vaultDo(http.MethodPost, "/v1/auth/jwt/config", map[string]string{"jwks_url": jwks.URL})
	vaultDo(http.MethodPost, "/v1/sys/mounts/workload-proof", map[string]string{"type": "kv"})
	vaultDo(http.MethodPost, "/v1/workload-proof/marker", map[string]string{"value": "lease-survived"})
	vaultDo(http.MethodPut, "/v1/sys/policies/acl/workload-proof", map[string]string{
		"policy": `path "workload-proof/marker" { capabilities = ["read"] }
path "auth/token/create" { capabilities = ["update"] }`,
	})
	vaultDo(http.MethodPost, "/v1/auth/jwt/role/stackweaver", map[string]any{
		"role_type":       "jwt",
		"bound_audiences": []string{oidc.VaultWorkloadIdentityAudience},
		"user_claim":      "sub",
		"bound_subject":   subject,
		"token_policies":  []string{"default", "workload-proof"},
		"token_ttl":       "4s",
		"token_type":      "service",
	})

	for _, test := range []struct {
		name       string
		childToken bool
	}{
		{name: "managed token"},
		{name: "child token", childToken: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkVaultProviderLease(t, ts, vaultAddr, test.childToken)
		})
	}
}

func checkVaultProviderLease(t *testing.T, ts *oidc.TokenService, vaultAddr string, childToken bool) {
	t.Helper()
	dir := t.TempDir()
	const config = `
terraform {
  required_providers {
    vault = {
      source  = "hashicorp/vault"
      version = "5.9.0"
    }
  }
}

provider "vault" {
  max_lease_ttl_seconds = 3
}

resource "terraform_data" "start" {}

data "vault_generic_secret" "before" {
  path       = "workload-proof/marker"
  depends_on = [terraform_data.start]
}

resource "terraform_data" "wait" {
  depends_on = [data.vault_generic_secret.before]
  provisioner "local-exec" {
    command = "sleep 8"
  }
}

data "vault_generic_secret" "after" {
  path       = "workload-proof/marker"
  depends_on = [terraform_data.wait]
}

output "marker_after_wait" {
  value     = data.vault_generic_secret.after.data["value"]
  sensitive = true
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	cliConfig := filepath.Join(dir, "test.tfrc")
	if err := os.WriteFile(cliConfig, []byte("provider_installation {\n  direct {}\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTofu := func(env map[string]string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "tofu", args...) //nolint:gosec // G204: arguments are fixed by the test
		cmd.Dir = dir
		cmd.Env = slices.DeleteFunc(cmd.Environ(), func(kv string) bool {
			return strings.HasPrefix(kv, "VAULT_") || strings.HasPrefix(kv, "TERRAFORM_VAULT_") ||
				strings.HasPrefix(kv, "TF_CLI_ARGS") || strings.HasPrefix(kv, "TF_LOG") ||
				strings.HasPrefix(kv, "TF_CLI_CONFIG_FILE=") || strings.HasPrefix(kv, "TF_PLUGIN_CACHE_") ||
				strings.HasPrefix(kv, "TF_REATTACH_PROVIDERS=") ||
				strings.HasPrefix(kv, "TF_DATA_DIR=") || strings.HasPrefix(kv, "TF_WORKSPACE=")
		})
		cmd.Env = append(cmd.Env, "TF_CLI_CONFIG_FILE="+cliConfig)
		for name, value := range env {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	tofu := func(args ...string) string {
		t.Helper()
		out, err := runTofu(nil, args...)
		if err != nil {
			t.Fatalf("running tofu %s: %v\n%s", args[0], err, out)
		}
		return out
	}
	tofu("init", "-input=false", "-no-color")

	// Mint the token the runner would mint, and exercise the real login path.
	token, err := ts.GenerateToken(oidc.TokenRequest{Audience: oidc.VaultWorkloadIdentityAudience, OrganizationName: "dev-test", ProjectName: "default", WorkspaceName: "production", RunID: "run-e2e", RunPhase: "plan"})
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	env := map[string]string{"VAULT_OIDC_RAW_TOKEN": token, "VAULT_OIDC_ADDRESS": vaultAddr, "VAULT_OIDC_ROLE": "stackweaver", "TFC_VAULT_PROVIDER_AUTH": "true"}
	if childToken {
		env["TERRAFORM_VAULT_SKIP_CHILD_TOKEN"] = "false"
	}
	session, err := MaterializeVaultToken(t.Context(), env, dir)
	if err != nil {
		t.Fatalf("logging in to a real Vault: %v", err)
	}
	defer func() { session.Close() }()
	tokenStatus := func() int {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, vaultAddr+"/v1/auth/token/lookup-self", nil)
		req.Header.Set("X-Vault-Token", env["VAULT_TOKEN"])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("looking the token up: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := tokenStatus(); got != http.StatusOK {
		t.Fatalf("Vault returned HTTP %d for the token it issued", got)
	}
	// Both reads are deferred into the same apply. The second read must use a live token
	// after any child created for the first read would have expired.
	out, err := runTofu(env, "apply", "-auto-approve", "-input=false", "-no-color")
	if childToken {
		if err == nil || !strings.Contains(out, "data.vault_generic_secret.before: Read complete") ||
			!strings.Contains(out, "with data.vault_generic_secret.after,") || !strings.Contains(out, "Code: 403") {
			t.Fatalf("want the first read to succeed and the second to get HTTP 403, got %v\n%s", err, out)
		}
		t.Log("first Vault read succeeded and second read returned HTTP 403 with the provider's child token")
	} else {
		if err != nil {
			t.Fatalf("running tofu apply: %v\n%s", err, out)
		}
		if got := strings.TrimSpace(tofu("output", "-raw", "marker_after_wait")); got != "lease-survived" {
			t.Errorf("the provider read back %q after the wait", got)
		}
		t.Log("second Vault read succeeded with the managed token")
	}
	if got := tokenStatus(); got != http.StatusOK {
		t.Errorf("Vault returned HTTP %d for the managed token after apply, want HTTP 200", got)
	}
	session.Close()
	session = nil
	if got := tokenStatus(); got != http.StatusForbidden {
		t.Errorf("Vault returned HTTP %d for the revoked token, want HTTP 403", got)
	}
}
