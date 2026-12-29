// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package identity

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testVaultToken = "hvs.placeholder" //nolint:gosec // G101: a fixture value

// leasingVault is a Vault that logs a job in with a short lease and holds it to it: a token that
// expired or was revoked is refused, as a real Vault refuses it.
type leasingVault struct {
	mu          sync.Mutex
	lease       time.Duration
	loginDelay  time.Duration
	renewDelay  time.Duration
	loginStatus int
	noRenew     bool
	expires     time.Time
	calls       []string
	namespaces  []string
}

func (v *leasingVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	action := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	v.calls = append(v.calls, action)
	v.namespaces = append(v.namespaces, r.Header.Get("X-Vault-Namespace"))
	auth := fmt.Sprintf(`{"auth":{"client_token":%q,"lease_duration":%d,"renewable":true}}`, testVaultToken, int(v.lease.Seconds()))
	if action == "login" {
		if v.loginStatus != 0 {
			w.WriteHeader(v.loginStatus)
			return
		}
		v.expires = time.Now().Add(v.lease)
		time.Sleep(v.loginDelay)
		_, _ = io.WriteString(w, auth)
		return
	}
	if r.Header.Get("X-Vault-Token") != testVaultToken || time.Now().After(v.expires) || (action == "renew-self" && v.noRenew) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch action {
	case "renew-self":
		v.expires = time.Now().Add(v.lease)
		time.Sleep(v.renewDelay)
		_, _ = io.WriteString(w, auth)
	case "revoke-self":
		v.expires = time.Time{}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (v *leasingVault) count(action string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := 0
	for _, c := range v.calls {
		if c == action {
			n++
		}
	}
	return n
}

func (v *leasingVault) live() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return time.Now().Before(v.expires)
}

func vaultEnv(address string, extra map[string]string) map[string]string {
	env := map[string]string{ //nolint:gosec // G101: fixture values, not credentials
		"VAULT_OIDC_RAW_TOKEN": "eyJ.placeholder.token", "VAULT_OIDC_ADDRESS": address, "VAULT_OIDC_ROLE": "r", "VAULT_OIDC_NAMESPACE": "team",
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

// A job longer than the Vault role's TTL keeps its token, also after the job's context was canceled
// while its processes shut down, and the token is gone once the job ends.
func TestVaultSession_RenewsUntilClosedThenRevokes(t *testing.T) {
	vault := &leasingVault{lease: 2 * time.Second}
	srv := httptest.NewServer(vault)
	defer srv.Close()
	ctx, cancel := context.WithCancel(t.Context())
	env := vaultEnv(srv.URL, nil)
	session, err := MaterializeVaultToken(ctx, env, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if env["VAULT_TOKEN"] != testVaultToken {
		t.Fatal("the job was not given the Vault token")
	}
	cancel()
	deadline := time.Now().Add(20 * time.Second)
	for vault.count("renew-self") < 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := vault.count("renew-self"); n < 3 || !vault.live() {
		t.Fatalf("after %d renewals the token is live: %v; want it kept past its first lease", n, vault.live())
	}
	session.Close()
	if vault.count("revoke-self") != 1 || vault.live() {
		t.Errorf("revocations = %d, token live = %v; want it revoked when the job ends", vault.count("revoke-self"), vault.live())
	}
	for i, ns := range vault.namespaces {
		if ns != "team" {
			t.Errorf("%s went to namespace %q, want the registration's", vault.calls[i], ns)
		}
	}
}

// A role whose policies do not allow renewal is asked once, not in a loop.
func TestVaultSession_StopsWhenRenewalIsRefused(t *testing.T) {
	vault := &leasingVault{lease: 2 * time.Second, noRenew: true}
	srv := httptest.NewServer(vault)
	defer srv.Close()
	session, err := MaterializeVaultToken(t.Context(), vaultEnv(srv.URL, nil), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-session.done:
	case <-time.After(20 * time.Second):
		t.Fatal("the renewal did not stop after Vault refused it")
	}
	session.Close()
	if n := vault.count("renew-self"); n != 1 {
		t.Errorf("renewals = %d, want 1", n)
	}
}

func TestMaterializeVaultToken_AFailedLogin(t *testing.T) {
	rejecting := httptest.NewServer(&leasingVault{loginStatus: http.StatusBadRequest})
	defer rejecting.Close()
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	for name, address := range map[string]string{"rejected": rejecting.URL, "unreachable": gone.URL} {
		t.Run(name+" leaves a job without a token", func(t *testing.T) {
			env := vaultEnv(address, nil)
			session, err := MaterializeVaultToken(t.Context(), env, t.TempDir())
			if err != nil {
				t.Fatalf("the job was failed: %v", err)
			}
			defer session.Close()
			if !strings.Contains(session.Warning(), "without a Vault token") || strings.Contains(session.Warning(), "eyJ") {
				t.Errorf("warning = %q, want the reason, and no signed token", session.Warning())
			}
			for name := range env {
				if strings.HasPrefix(name, "VAULT_") {
					t.Errorf("the job still sees %s", name)
				}
			}
		})
		t.Run(name+" fails a job that needs Vault", func(t *testing.T) {
			if _, err := MaterializeVaultToken(t.Context(), vaultEnv(address, map[string]string{"TFC_VAULT_PROVIDER_AUTH": "true"}), t.TempDir()); err == nil {
				t.Error("the job went on without the Vault login it asked for")
			}
		})
	}
}

// A Vault token the launcher's operator passes through is not used in place of the refused login.
func TestMaterializeVaultToken_AFailedLoginHidesTheMachinesToken(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "machine-placeholder")
	srv := httptest.NewServer(&leasingVault{loginStatus: http.StatusForbidden})
	defer srv.Close()
	env := vaultEnv(srv.URL, nil)
	if _, err := MaterializeVaultToken(t.Context(), env, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if v, set := env["VAULT_TOKEN"]; !set || v != "" {
		t.Error("the job would inherit the machine's Vault token")
	}
}

// Every request to Vault carries a credential, so none follows a redirect to another address.
func TestVaultClient_StaysAtTheRegisteredAddress(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path+"?hint=placeholder", http.StatusTemporaryRedirect) //nolint:gosec // G710: the redirect under test
	}))
	defer vault.Close()
	c, err := newVaultClient(vault.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"jwt/login", "token/renew-self", "token/revoke-self"} {
		_, err := c.post(t.Context(), "test", path, testVaultToken, struct{}{})
		if err == nil || strings.Contains(err.Error(), other.URL) || strings.Contains(err.Error(), "hint") {
			t.Errorf("%s: error = %v, want a refusal without the redirect's address", path, err)
		}
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("%d requests reached the other address", n)
	}
}

// The shortest lease Vault can give is renewed in time.
func TestVaultSession_RenewsAOneSecondLease(t *testing.T) {
	vault := &leasingVault{lease: time.Second}
	srv := httptest.NewServer(vault)
	defer srv.Close()
	session, err := MaterializeVaultToken(t.Context(), vaultEnv(srv.URL, nil), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	deadline := time.Now().Add(20 * time.Second)
	for vault.count("renew-self") < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !vault.live() {
		t.Error("the token expired between renewals")
	}
}

func TestVaultSession_RenewsAfterADelayedLogin(t *testing.T) {
	vault := &leasingVault{lease: time.Second, loginDelay: 650 * time.Millisecond}
	srv := httptest.NewServer(vault)
	defer srv.Close()
	session, err := MaterializeVaultToken(t.Context(), vaultEnv(srv.URL, nil), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	deadline := time.Now().Add(5 * time.Second)
	for vault.count("renew-self") < 2 && time.Now().Before(deadline) {
		select {
		case <-session.done:
			t.Fatal("renewal stopped after the delayed login let the one-second token expire")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if vault.count("renew-self") < 2 || !vault.live() {
		t.Fatal("the token did not stay live past its initial lease")
	}
}

func TestVaultSession_KeepsRenewingAfterDelayedResponses(t *testing.T) {
	vault := &leasingVault{lease: time.Second, renewDelay: 300 * time.Millisecond}
	srv := httptest.NewServer(vault)
	defer srv.Close()
	session, err := MaterializeVaultToken(t.Context(), vaultEnv(srv.URL, nil), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	deadline := time.Now().Add(5 * time.Second)
	for vault.count("renew-self") < 4 && time.Now().Before(deadline) {
		select {
		case <-session.done:
			t.Fatal("renewal stopped while Vault was extending the one-second lease")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if vault.count("renew-self") < 4 || !vault.live() {
		t.Fatal("the token did not stay live through four delayed renewals")
	}
}

// The in-process launcher outlives its jobs, so a closed session leaves no connection behind.
func TestVaultSession_CloseLeavesNoConnection(t *testing.T) {
	var open atomic.Int32
	srv := httptest.NewUnstartedServer(&leasingVault{lease: time.Hour})
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state { //nolint:exhaustive // only opening and closing matter
		case http.StateNew:
			open.Add(1)
		case http.StateClosed:
			open.Add(-1)
		}
	}
	srv.Start()
	defer srv.Close()
	session, err := MaterializeVaultToken(t.Context(), vaultEnv(srv.URL, nil), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	session.Close()
	deadline := time.Now().Add(10 * time.Second)
	for open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := open.Load(); n != 0 {
		t.Errorf("%d connections are still open after Close", n)
	}
}

// Nothing that Vault or the network answers is quoted: the message ends in the job's log.
func TestVaultClient_ErrorsQuoteNoAnswer(t *testing.T) {
	const marker = "placeholder-marker"
	redirect := func(location string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusTemporaryRedirect)
		}
	}
	for name, answer := range map[string]http.HandlerFunc{
		"malformed redirect": redirect("https://" + marker + ":port/%zz"),
		"redirect elsewhere": redirect("https://" + marker + ".example.test/"),
		"body":               func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, marker) },
		"refusal": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, marker)
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(answer)
			defer srv.Close()
			assertQuotesNothing(t, srv.URL, marker)
		})
	}
	t.Run("invalid address", func(t *testing.T) { assertQuotesNothing(t, "https://"+marker+":port", marker) })
}

func assertQuotesNothing(t *testing.T, address, marker string) {
	t.Helper()
	c, err := newVaultClient(address, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.login(t.Context(), "jwt", "r", testVaultToken); err == nil || strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), testVaultToken) {
		t.Errorf("error = %v, want one that quotes nothing", err)
	}
}

// A renewal that hangs does not use up the lease: another is made in time.
func TestVaultSession_AHangingRenewalIsTriedAgain(t *testing.T) {
	vault := &leasingVault{lease: 4 * time.Second}
	var renewals atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/renew-self") && renewals.Add(1) == 1 {
			_, _ = io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
			return
		}
		vault.ServeHTTP(w, r)
	}))
	defer srv.Close()
	session, err := MaterializeVaultToken(t.Context(), vaultEnv(srv.URL, nil), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	deadline := time.Now().Add(20 * time.Second)
	for vault.count("renew-self") < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !vault.live() {
		t.Error("the token expired behind a hanging renewal")
	}
}

// A loop within the registered address is not reported as a move to another one.
func TestVaultClient_ARedirectLoopSaysSo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/v1/auth/jwt/login")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, err := newVaultClient(srv.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.login(t.Context(), "jwt", "r", testVaultToken); err == nil || !strings.Contains(err.Error(), "too many times") {
		t.Errorf("error = %v, want the redirect loop", err)
	}
}

// A session that exists and has not reached the code that closes it at the job's end is closed by
// whoever holds it when that code panics: the token is revoked and its renewal stops, and the panic
// goes on to the launcher that recovers it.
func TestVaultSession_ClosedWhenItsHolderPanics(t *testing.T) {
	vault := &leasingVault{lease: 2 * time.Second}
	srv := httptest.NewServer(vault)
	defer srv.Close()
	session, err := MaterializeVaultToken(t.Context(), vaultEnv(srv.URL, nil), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	passed := func() (recovered any) {
		defer func() { recovered = recover() }()
		func() {
			defer session.CloseOnPanic()
			panic("the job's setup failed")
		}()
		return nil
	}()
	if passed != "the job's setup failed" {
		t.Errorf("the panic became %v, want it passed on", passed)
	}
	if vault.count("revoke-self") != 1 || vault.live() {
		t.Errorf("revocations = %d, token live = %v; want the token revoked", vault.count("revoke-self"), vault.live())
	}

	// Without a panic the holder keeps the session, and a session that is nil is left alone.
	kept, err := MaterializeVaultToken(t.Context(), vaultEnv(srv.URL, nil), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	func() { defer kept.CloseOnPanic() }()
	if n := vault.count("revoke-self"); n != 1 {
		t.Errorf("revocations = %d after a holder that returned, want the session kept", n)
	}
	kept.Close()
	var none *VaultSession
	func() { defer none.CloseOnPanic() }()
}
