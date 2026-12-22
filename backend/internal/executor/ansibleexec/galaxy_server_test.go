// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

// galaxyServer is a Galaxy API that holds no collections and records whether a request carried token.
type galaxyServer struct {
	*httptest.Server
	mu              sync.Mutex
	requests, token int
	errors          bytes.Buffer // the server's log, which names each failed TLS handshake
}

// Write appends to the server's log.
func (g *galaxyServer) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.errors.Write(p)
}

func newGalaxyServer(t *testing.T, token string, useTLS bool) *galaxyServer {
	t.Helper()
	g := &galaxyServer{}
	g.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen := r.URL.String() + string(body)
		for _, values := range r.Header {
			seen += strings.Join(values, "")
		}
		g.mu.Lock()
		g.requests++
		if strings.Contains(seen, token) {
			g.token++
		}
		g.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/" || strings.HasSuffix(r.URL.Path, "/api/") {
			_, _ = io.WriteString(w, `{"available_versions": {"v3": "v3/"}}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{}`)
	}))
	g.Config.ErrorLog = log.New(g, "", 0)
	if useTLS {
		// The certificate has no trusted issuer. TLS 1.2 lets the server read the client's alert.
		g.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12} //nolint:gosec // G402: a test server
		g.StartTLS()
	} else {
		g.Start()
	}
	t.Cleanup(g.Close)
	return g
}

// results closes the server, which waits for its connections, and returns what it saw.
func (g *galaxyServer) results() (requests, token int, errors string) {
	g.Close()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.requests, g.token, g.errors.String()
}

// A job's repository configures ansible-galaxy, and the deployment's server settings still hold for
// the deployment's server. It runs the real ansible-galaxy, so it needs one on PATH: make
// test-ansible-job-image runs it in the Ansible job image, which has the release that jobs use, and
// fails when the program is missing.
func TestExecute_DeploymentGalaxyServerSettingsHold(t *testing.T) {
	if _, err := exec.LookPath("ansible-galaxy"); err != nil {
		if os.Getenv("REQUIRE_ANSIBLE_GALAXY") != "" {
			t.Fatalf("finding ansible-galaxy: %v", err)
		}
		t.Skip("needs ansible-galaxy on PATH; run this test binary in the Ansible job image")
	}
	const token = "deployment-token-0123456789" //nolint:gosec // G101: a test value
	for _, tt := range []struct {
		name string
		// cfg is the repository's ansible.cfg; OTHER stands for the other server's URL.
		cfg, source string
		tls         bool
	}{
		{name: "no settings"},
		{name: "another address", cfg: "[galaxy_server.hub]\nurl = OTHER\nauth_url = OTHER/token\nclient_id = x\n"},
		{name: "own server list", cfg: "[galaxy]\nserver_list = other, hub\n[galaxy_server.other]\nurl = OTHER\n[galaxy_server.hub]\nurl = OTHER\nauth_url = OTHER/token\n"},
		{name: "default server", cfg: "[galaxy]\nserver = OTHER\n[galaxy_server.hub]\nauth_url = OTHER/token\n"},
		{name: "a requirement's own source", source: "\n    source: OTHER", cfg: "[galaxy_server.hub]\nauth_url = OTHER/token\n"},
		{name: "unverified certificate", tls: true, cfg: "[galaxy]\nignore_certs = true\n[galaxy_server.hub]\nvalidate_certs = false\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			newJobStubs(t)
			hub, other := newGalaxyServer(t, token, tt.tls), newGalaxyServer(t, token, false)
			files := map[string]string{"playbooks/x/requirements.yml": "collections:\n  - name: acme.tools" + strings.ReplaceAll(tt.source, "OTHER", other.URL) + "\n"}
			if tt.cfg != "" {
				files["playbooks/x/ansible.cfg"] = strings.ReplaceAll(tt.cfg, "OTHER", other.URL)
			}
			runJob(t, nestedPlaybookJob(t, map[string]any{
				"mirror": map[string]any{"galaxy_servers": []map[string]any{{"name": "hub", "url": hub.URL + "/", "token": token}}},
			}, files), Options{})

			hubRequests, hubToken, hubErrors := hub.results()
			otherRequests, otherToken, _ := other.results()
			t.Logf("deployment's server: %d requests, %d with the token; other server: %d requests, %d with the token", hubRequests, hubToken, otherRequests, otherToken)
			if otherToken != 0 {
				t.Errorf("the other server received the deployment's token %d times", otherToken)
			}
			switch {
			case tt.tls && hubRequests != 0:
				t.Errorf("a server without a trusted certificate received %d requests", hubRequests)
			// The client's alert, so Galaxy did connect and refused the certificate.
			case tt.tls && !strings.Contains(hubErrors, "unknown certificate authority"):
				t.Errorf("ansible-galaxy never refused the server's certificate, so this proves nothing; server log: %q", hubErrors)
			case !tt.tls && tt.source == "" && hubToken == 0:
				t.Error("the deployment's server never received its token, so this proves nothing")
			case tt.source != "" && otherRequests == 0:
				t.Error("the requirement's own source was never asked, so this proves nothing")
			}
		})
	}
}
