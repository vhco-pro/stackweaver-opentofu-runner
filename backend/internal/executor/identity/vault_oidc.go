// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/michielvha/logger"
)

// Vault OIDC (JWT auth) runtime wiring. Unlike the cloud providers - where we mint a token and let the
// provider perform the exchange - Vault requires an active login: the runner exchanges the signed JWT
// for a Vault client token via the JWT auth method, then exports VAULT_ADDR + VAULT_TOKEN so the run's
// `vault` provider works with no auth block (matching Terraform Cloud's Vault dynamic credentials).
const (
	// vaultCACertFile is the filename the runner writes a custom Vault CA cert to (0600) inside the run
	// working dir; VAULT_CACERT points at it.
	vaultCACertFile = ".stackweaver-vault-ca.pem"
	// defaultVaultAuthPath is the default JWT auth mount path when the config leaves auth_path empty.
	defaultVaultAuthPath = "jwt"
	// vaultRequestTimeout bounds one request to Vault, so an unreachable one cannot hold a job back.
	vaultRequestTimeout = 30 * time.Second
	// vaultRevokeTimeout bounds the revocation at the end of a job.
	vaultRevokeTimeout = 10 * time.Second
	// vaultMinRenewInterval keeps a token close to its maximum lifetime from being renewed in a loop.
	// It is well below half of the shortest lease, one second.
	vaultMinRenewInterval = 100 * time.Millisecond
	// vaultMaxTTLHint is what to do when a job outlives its token.
	vaultMaxTTLHint = "raise token_max_ttl on the Vault role to at least the job's timeout"
)

// decodeVaultCACert accepts the config's encoded-cacert value, which may be either a raw PEM string or
// a base64-encoded PEM blob, and returns the PEM bytes (nil when empty).
func decodeVaultCACert(encoded string) []byte {
	if encoded == "" {
		return nil
	}
	if strings.Contains(encoded, "-----BEGIN") {
		return []byte(encoded)
	}
	if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded)); err == nil && bytes.Contains(decoded, []byte("-----BEGIN")) {
		return decoded
	}
	return []byte(encoded)
}

// ValidVaultCACert reports whether the optional registration value can be used during Vault login.
func ValidVaultCACert(encoded string) bool {
	if encoded == "" {
		return true
	}
	_, err := vaultCACertPool(decodeVaultCACert(encoded))
	return err == nil
}

func vaultCACertPool(caPEM []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("vault oidc: encoded-cacert holds no usable certificate")
	}
	return pool, nil
}

// vaultClient talks to one Vault on behalf of one job. It honours the registration's namespace
// (X-Vault-Namespace header) and custom CA certificate.
type vaultClient struct {
	http      *http.Client
	address   string
	namespace string
}

func newVaultClient(address, namespace string, caPEM []byte) (*vaultClient, error) {
	transport := &http.Transport{}
	if len(caPEM) > 0 {
		pool, err := vaultCACertPool(caPEM)
		if err != nil {
			return nil, err
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &vaultClient{
		http:    &http.Client{Timeout: vaultRequestTimeout, Transport: transport, CheckRedirect: sameOrigin},
		address: strings.TrimRight(address, "/"), namespace: namespace,
	}, nil
}

// errVaultRedirect refuses a redirect the client does not follow.
var errVaultRedirect = errors.New("redirected to another address; register the address of the active Vault node or its load balancer")

// errVaultRedirectLoop ends a chain of redirects within the registered address.
var errVaultRedirectLoop = errors.New("redirected too many times")

// requestFailure says why a request got no answer, without the error's own text: that text can quote
// a URL or a response header, and it ends in the job's log.
func requestFailure(err error) string {
	var (
		dns     *net.DNSError
		cert    *tls.CertificateVerificationError
		timeout net.Error
		op      *net.OpError
	)
	switch {
	case errors.Is(err, errVaultRedirect):
		return errVaultRedirect.Error()
	case errors.Is(err, errVaultRedirectLoop):
		return errVaultRedirectLoop.Error()
	case errors.Is(err, context.Canceled):
		return "the job was stopped"
	case errors.As(err, &dns):
		return "the registered host name could not be resolved"
	case errors.As(err, &cert):
		return "the server's TLS certificate is not trusted for the registered address"
	case errors.As(err, &timeout) && timeout.Timeout():
		return "no answer in time"
	case errors.As(err, &op):
		return "the registered address could not be reached"
	}
	return "no usable answer"
}

// sameOrigin follows a redirect only within the registered address, because every request carries the
// job's signed token or its Vault token.
func sameOrigin(req *http.Request, via []*http.Request) error {
	first := via[0].URL
	if req.URL.Scheme != first.Scheme || req.URL.Host != first.Host {
		return errVaultRedirect
	}
	if len(via) >= 3 {
		return errVaultRedirectLoop
	}
	return nil
}

// close lets go of the client's idle connections: the in-process launcher outlives its jobs.
func (c *vaultClient) close() { c.http.CloseIdleConnections() }

// vaultAuth is the part of Vault's auth responses the executor uses.
type vaultAuth struct {
	ClientToken   string `json:"client_token"`
	LeaseDuration int    `json:"lease_duration"` // seconds; zero never expires
	Renewable     bool   `json:"renewable"`
}

// vaultStatusError is a request Vault answered with a status other than success.
type vaultStatusError struct {
	action string
	code   int
}

func (e *vaultStatusError) Error() string {
	return fmt.Sprintf("vault oidc: %s rejected (HTTP %d)", e.action, e.code)
}

// post sends body to path, authenticated with token when there is one, and returns the auth block
// of the answer, which is empty for one without content.
func (c *vaultClient) post(ctx context.Context, action, path, token string, body any) (vaultAuth, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return vaultAuth{}, fmt.Errorf("vault oidc: encoding the %s request: %w", action, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.address+"/v1/auth/"+path, bytes.NewReader(raw))
	if err != nil {
		return vaultAuth{}, fmt.Errorf("vault oidc: %s failed: the registered address or auth path is not a valid URL", action)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return vaultAuth{}, fmt.Errorf("vault oidc: %s failed: %s", action, requestFailure(err))
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return vaultAuth{}, nil
	case http.StatusOK:
	default:
		return vaultAuth{}, &vaultStatusError{action: action, code: resp.StatusCode}
	}
	var parsed struct {
		Auth vaultAuth `json:"auth"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return vaultAuth{}, fmt.Errorf("vault oidc: %s failed: the answer is not valid JSON", action)
	}
	return parsed.Auth, nil
}

// login exchanges the job's signed token for a Vault client token through the JWT auth method at
// authPath.
func (c *vaultClient) login(ctx context.Context, authPath, role, token string) (vaultAuth, error) {
	if c.address == "" {
		return vaultAuth{}, errors.New("vault oidc: address is empty")
	}
	if role == "" {
		return vaultAuth{}, errors.New("vault oidc: role is empty")
	}
	if token == "" {
		return vaultAuth{}, errors.New("vault oidc: token is empty")
	}
	if authPath == "" {
		authPath = defaultVaultAuthPath
	}
	auth, err := c.post(ctx, "login", authPath+"/login", "", map[string]string{"role": role, "jwt": token})
	if err != nil {
		return vaultAuth{}, err
	}
	if auth.ClientToken == "" {
		return vaultAuth{}, errors.New("vault oidc: login response contained no client token")
	}
	return auth, nil
}

// VaultSession is a job's login to Vault. The job reads its token from the environment it was
// started with, so the same token has to last until the job ends: the session renews it until
// Close, which revokes it. A nil session, a job without a Vault registration, does nothing.
type VaultSession struct {
	client  *vaultClient
	auth    vaultAuth
	warning string
	stop    context.CancelFunc
	done    chan struct{}
}

// Warning says why the job runs without a Vault token although its organization registered a Vault,
// or is empty.
func (s *VaultSession) Warning() string {
	if s == nil {
		return ""
	}
	return s.warning
}

// Close stops the renewal and revokes the token. The token's own expiry is the fallback when Vault
// cannot be reached. It must be called once, after the job's processes have ended.
func (s *VaultSession) Close() {
	if s == nil || s.client == nil {
		return
	}
	s.stop()
	<-s.done
	defer s.client.close()
	ctx, cancel := context.WithTimeout(context.Background(), vaultRevokeTimeout)
	defer cancel()
	if _, err := s.client.post(ctx, "token revocation", "token/revoke-self", s.auth.ClientToken, struct{}{}); err != nil {
		logger.Warnf("The job's Vault token stays valid until it expires: %v", err)
	}
}

// CloseOnPanic is deferred by a function that holds a session it has not yet handed to the code that
// closes it at the job's end. When that function panics the session is closed, so its renewal does
// not go on in a launcher that recovers the panic, and the panic goes on.
func (s *VaultSession) CloseOnPanic() {
	if r := recover(); r != nil {
		s.Close()
		panic(r)
	}
}

// keep renews the token halfway through its lease, until ctx ends, Vault refuses, or the
// lease cannot be extended any further.
func (s *VaultSession) keep(ctx context.Context, loginStarted time.Time) {
	defer close(s.done)
	if !s.auth.Renewable || s.auth.LeaseDuration <= 0 {
		return
	}
	renewedOnce, failing := false, false
	// Vault starts the lease before the response reaches the executor.
	lease := time.Duration(s.auth.LeaseDuration) * time.Second
	expires := loginStarted.Add(lease)
	renewAt := loginStarted.Add(lease / 2)
	for {
		left := time.Until(expires)
		if left <= 0 {
			logger.Warnf("The job's Vault token expired before the job ended: %s", vaultMaxTTLHint)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(time.Until(renewAt), vaultMinRenewInterval)):
		}
		if left = time.Until(expires); left <= 0 {
			continue
		}
		// Allow for a slow response while keeping some of the lease for a retry.
		renewalStarted := time.Now()
		attempt, cancel := context.WithTimeout(ctx, left-left/4)
		renewed, err := s.client.post(attempt, "token renewal", "token/renew-self", s.auth.ClientToken, struct{}{})
		cancel()
		if ctx.Err() != nil {
			return
		}
		var refused *vaultStatusError
		switch {
		case errors.As(err, &refused) && refused.code == http.StatusForbidden && renewedOnce:
			logger.Warnf("Vault ended the job's token before the job ended: %s", vaultMaxTTLHint)
			return
		case errors.As(err, &refused) && refused.code == http.StatusForbidden:
			logger.Warnf("Vault does not let the job's token renew itself, so it lasts %s from login: %v", time.Duration(s.auth.LeaseDuration)*time.Second, err)
			return
		case err != nil:
			if !failing {
				logger.Warnf("Renewing the job's Vault token failed and is tried again until it expires: %v", err)
			}
			failing = true
			renewAt = time.Now().Add(time.Until(expires) / 2)
		default:
			renewedOnce, failing = true, false
			lease = time.Duration(renewed.LeaseDuration) * time.Second
			expires = renewalStarted.Add(lease)
			renewAt = renewalStarted.Add(lease / 2)
		}
	}
}

// vaultRunEnv assembles the environment a Terraform run needs to talk to Vault after a successful
// login. It writes the CA cert (if any) to a 0600 file in dir and points VAULT_CACERT at it.
func vaultRunEnv(address, namespace, authPath, clientToken, role string, caPEM []byte, dir string) (map[string]string, error) {
	env := map[string]string{
		"VAULT_ADDR":              address,
		"VAULT_TOKEN":             clientToken,
		"TFC_VAULT_PROVIDER_AUTH": "true",
		"TFC_VAULT_ADDR":          address,
		"TFC_VAULT_RUN_ROLE":      role,
	}
	// The provider's short-lived child token would expire independently of this session.
	env["TERRAFORM_VAULT_SKIP_CHILD_TOKEN"] = "true"
	if authPath == "" {
		authPath = defaultVaultAuthPath
	}
	env["TFC_VAULT_AUTH_PATH"] = authPath
	if namespace != "" {
		env["VAULT_NAMESPACE"] = namespace
		env["TFC_VAULT_NAMESPACE"] = namespace
	}
	if len(caPEM) > 0 {
		caPath := filepath.Join(dir, vaultCACertFile)
		//nolint:gosec // G306: a CA certificate is public material; 0600 is already conservative
		if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
			return nil, fmt.Errorf("vault oidc: write CA cert file: %w", err)
		}
		env["VAULT_CACERT"] = caPath
	}
	return env, nil
}

// vaultTransportVars carry the registration and the signed token from the API to the executor. The
// job itself never sees them.
var vaultTransportVars = []string{
	"VAULT_OIDC_RAW_TOKEN", "VAULT_OIDC_ADDRESS", "VAULT_OIDC_ROLE", "VAULT_OIDC_NAMESPACE", "VAULT_OIDC_AUTH_PATH", "VAULT_OIDC_ENCODED_CACERT",
}

// vaultRequired reports whether the job's owner said it needs Vault, with the variable HCP Terraform
// uses to turn Vault credentials on for a workspace.
func vaultRequired(env map[string]string) bool {
	required, err := strconv.ParseBool(env["TFC_VAULT_PROVIDER_AUTH"])
	return err == nil && required
}

// MaterializeVaultToken logs in to the Vault the organization registered, whose settings and signed
// token arrive as VAULT_OIDC_* variables, and replaces them in env with VAULT_ADDR, VAULT_TOKEN and
// their companions; a variable the job already sets keeps its value. The caller closes the session
// when the job's processes have ended.
//
// The registration applies to every job of the organization, and a Vault role usually admits only
// some of them, so a login that fails leaves the job without a Vault token and the session says why.
// It is an error for a job that needs Vault (see vaultRequired).
func MaterializeVaultToken(ctx context.Context, env map[string]string, dir string) (*VaultSession, error) {
	token := env["VAULT_OIDC_RAW_TOKEN"]
	address, role, namespace, authPath := env["VAULT_OIDC_ADDRESS"], env["VAULT_OIDC_ROLE"], env["VAULT_OIDC_NAMESPACE"], env["VAULT_OIDC_AUTH_PATH"]
	encodedCACert := env["VAULT_OIDC_ENCODED_CACERT"]
	for _, name := range vaultTransportVars {
		delete(env, name)
	}
	if env["VAULT_TOKEN"] != "" {
		return nil, nil //nolint:nilnil // the job supplies its token and owns its lifetime
	}
	if token == "" {
		if vaultRequired(env) {
			return nil, errors.New("a Vault token is required by TFC_VAULT_PROVIDER_AUTH but the job has no Vault login or VAULT_TOKEN")
		}
		return nil, nil //nolint:nilnil // a job without a Vault registration has no session
	}

	caPEM := decodeVaultCACert(encodedCACert)
	var auth vaultAuth
	client, err := newVaultClient(address, namespace, caPEM)
	loginStarted := time.Now()
	if err == nil {
		auth, err = client.login(ctx, authPath, role, token)
	}
	if err != nil {
		if client != nil {
			client.close()
		}
		if ctx.Err() != nil || vaultRequired(env) {
			return nil, err
		}
		// A token the operator passes through from the launcher's own environment is not this job's.
		if os.Getenv("VAULT_TOKEN") != "" {
			env["VAULT_TOKEN"] = ""
		}
		return &VaultSession{warning: fmt.Sprintf("Warning: continuing without a Vault token: %v.", err)}, nil
	}

	keepCtx, stop := context.WithCancel(context.WithoutCancel(ctx))
	session := &VaultSession{client: client, auth: auth, stop: stop, done: make(chan struct{})}
	go session.keep(keepCtx, loginStarted)
	defer session.CloseOnPanic() //nolint:contextcheck // the revocation outlives a canceled job
	runEnv, err := vaultRunEnv(address, namespace, authPath, auth.ClientToken, role, caPEM, dir)
	if err != nil {
		session.Close() //nolint:contextcheck // the revocation outlives a canceled job
		return nil, err
	}
	for name, value := range runEnv {
		if env[name] == "" {
			env[name] = value
		}
	}
	return session, nil
}
