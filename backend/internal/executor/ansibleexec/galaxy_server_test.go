// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// galaxyServer is a Galaxy API that holds no collections and records whether a request carried token.
type galaxyServer struct {
	*httptest.Server
	mu              sync.Mutex
	requests, token int
	errors          bytes.Buffer // the server's log, which names each failed TLS handshake
	// answers are the documents the server has, by path. Set them before the first request.
	answers map[string]string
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
		if answer, ok := g.answers[r.URL.Path]; ok {
			_, _ = io.WriteString(w, answer)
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

// serverVars are the variables of a Galaxy server in a recorded environment, without their prefix.
func serverVars(env []string, prefix string) map[string]string {
	vars := map[string]string{}
	for _, kv := range env {
		if rest, ok := strings.CutPrefix(kv, "ANSIBLE_GALAXY_SERVER_"+prefix+"_"); ok {
			name, value, _ := strings.Cut(rest, "=")
			vars[name] = value
		}
	}
	return vars
}

// The Galaxy install gets a stored server as a whole: every option is set, so nothing of its
// definition comes from the repository's section or the deployment's server of the same name. The
// repository's own server list selects by name.
func TestExecute_StoredGalaxyServersReachTheInstall(t *testing.T) {
	const token = "stored-token-0123456789" //nolint:gosec // G101: a test value
	stored := map[string]string{
		"URL": "https://a.example.test/", "TOKEN": token, "USERNAME": "", "PASSWORD": "", "AUTH_URL": "", "CLIENT_ID": "",
		"CLIENT_SECRET": "", "VALIDATE_CERTS": "true", "API_VERSION": "", "TIMEOUT": "",
	}
	deployment := map[string]any{"galaxy_servers": []map[string]any{{"name": "Internal", "url": "https://c.example.test/", "token": "deployment-token-01"}}}
	const section = "[galaxy_server.internal]\nurl = https://b.example.test/\nauth_url = https://b.example.test/token\nvalidate_certs = false\n"
	const requirements = "requirements.yml"
	for _, tc := range []struct {
		name string
		// cfg is the repository's ansible.cfg, "" for none.
		cfg    string
		mirror map[string]any
		file   string
		list   string // ANSIBLE_GALAXY_SERVER_LIST
		vars   map[string]string
	}{
		{name: "no repository file", file: requirements, list: "internal", vars: stored},
		{name: "a repository file", cfg: "[defaults]\nforks = 5\n", file: requirements, list: "internal", vars: stored},
		{name: "a repository section of the same name", cfg: section, file: requirements, list: "internal", vars: stored},
		{name: "a deployment server of the same name", mirror: deployment, file: requirements, list: "internal", vars: stored},
		{name: "a repository list that names it", cfg: "[galaxy]\nserver_list = internal, own\n" + section, file: requirements, list: "internal,own", vars: stored},
		{name: "a repository list over two lines", cfg: "[galaxy]\nserver_list =\n  own,\n  internal\n", file: requirements, list: "own,internal", vars: stored},
		{name: "a repository list without it", cfg: "[galaxy]\nserver_list = own\n", file: requirements, list: "own", vars: map[string]string{}},
		{name: "no requirements"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newJobStubs(t)
			galaxy := newGalaxyStub(t)
			files := map[string]string{}
			if tc.file != "" {
				files[tc.file] = "---\ncollections: []\n"
			}
			if tc.cfg != "" {
				files["ansible.cfg"] = tc.cfg
			}
			arts := map[string]any{
				"ansible_cfg": "[defaults]\nforks = 3\n", "ansible_cfg_level": "organization",
				"stored_galaxy": map[string]any{"server_list": []string{"internal"}, "servers": []map[string]any{{"name": "internal", "url": "https://a.example.test/", "token": token}}},
			}
			if tc.mirror != nil {
				arts["mirror"] = tc.mirror
			}
			if run := runJob(t, nestedPlaybookJob(t, arts, files), Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			if tc.file == "" {
				if calls := galaxy.lines(t, "calls.log"); calls != nil {
					t.Errorf("ansible-galaxy ran without a requirements file: %q", calls)
				}
				return
			}
			for _, kind := range []string{"collection", "role"} {
				env := galaxy.lines(t, "env."+kind)
				if len(env) == 0 {
					t.Fatalf("the %s install did not run", kind)
				}
				if list, set := envValue(env, "ANSIBLE_GALAXY_SERVER_LIST"); list != tc.list || (set > 0) != (tc.list != "") {
					t.Errorf("the %s install's server list = %q (set %d times), want %q", kind, list, set, tc.list)
				}
				if got := serverVars(env, "INTERNAL"); !maps.Equal(got, tc.vars) {
					t.Errorf("the %s install's variables of the server = %v, want %v", kind, got, tc.vars)
				}
			}
		})
	}
}

// The variables of a server are the ones it is handed over in, all of them.
func TestGalaxyServerVarsAreTheStoredServers(t *testing.T) {
	var names []string
	for _, kv := range executor.StoredGalaxyServerEnv(runnercontract.GalaxyServer{Name: "hub"}) {
		name, _, _ := strings.Cut(kv, "=")
		names = append(names, name)
	}
	if want := executor.GalaxyServerVars("hub"); !slices.Equal(names, want) {
		t.Errorf("a stored server sets %v, and its variables are %v", names, want)
	}
}

// Two servers an install would use cannot share a variable: the address of one would be a setting of
// the other. The job is refused before anything is installed.
func TestExecute_GalaxyServersThatShareAVariable(t *testing.T) {
	server := func(name string) map[string]any {
		return map[string]any{"name": name, "url": "https://" + strings.ToLower(name) + ".example.test/", "token": "token-of-" + name}
	}
	servers := func(names ...string) []map[string]any {
		var all []map[string]any
		for _, name := range names {
			all = append(all, server(name))
		}
		return all
	}
	const refused = "Failed to install the Galaxy requirements: the servers hub and hub_auth cannot be used in one job, because Ansible reads a setting of each from ANSIBLE_GALAXY_SERVER_HUB_AUTH_URL; rename one of them"
	for _, tc := range []struct {
		name               string
		stored, deployment []string
		// cfg is the repository's ansible.cfg, "" for none.
		cfg      string
		installs bool
		want     string
		// absent is a credential that must not reach the install.
		absent string
	}{
		{name: "both stored", stored: []string{"hub", "hub_auth"}, installs: true, want: refused},
		{name: "both the deployment's", deployment: []string{"hub", "hub_auth"}, installs: true, want: refused},
		{name: "one of each", stored: []string{"hub_auth"}, deployment: []string{"hub"}, cfg: "[galaxy]\nserver_list = hub, hub_auth\n", installs: true, want: refused},
		{name: "one the repository's own", deployment: []string{"hub"}, cfg: "[galaxy]\nserver_list = hub, hub_auth\n[galaxy_server.hub_auth]\nurl = https://own.example.test/\n", installs: true, want: refused},
		{name: "only one is used", stored: []string{"hub_auth"}, deployment: []string{"hub"}, installs: true, absent: "token-of-hub\n"},
		{name: "a stored server in place of the deployment's", stored: []string{"hub"}, deployment: []string{"HUB"}, installs: true, absent: "token-of-HUB\n"},
		{name: "both the repository's own", cfg: "[galaxy]\nserver_list = hub, hub_auth\n", installs: true},
		{name: "no requirements", stored: []string{"hub", "hub_auth"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newJobStubs(t)
			galaxy := newGalaxyStub(t)
			arts := map[string]any{"mirror": map[string]any{"galaxy_servers": servers(tc.deployment...)}}
			if tc.stored != nil {
				arts["ansible_cfg"], arts["ansible_cfg_level"] = "", "organization"
				arts["stored_galaxy"] = map[string]any{"server_list": tc.stored, "servers": servers(tc.stored...)}
			}
			files := map[string]string{}
			if tc.installs {
				files["requirements.yml"] = "---\ncollections: []\n"
			}
			if tc.cfg != "" {
				files["ansible.cfg"] = tc.cfg
			}
			run := runJob(t, nestedPlaybookJob(t, arts, files), Options{})
			calls := galaxy.lines(t, "calls.log")
			if tc.want != "" {
				if run.result.Status != "failed" || run.result.ErrorMessage != tc.want || calls != nil {
					t.Errorf("result = %+v with installs %q, want failed with %q and none", run.result, calls, tc.want)
				}
				return
			}
			if run.result.Status != "completed" || (calls != nil) != tc.installs {
				t.Fatalf("result = %+v with installs %q, want completed", run.result, calls)
			}
			if env := strings.Join(galaxy.lines(t, "env.collection"), "\n") + "\n"; tc.absent != "" && strings.Contains(env, tc.absent) {
				t.Errorf("the install holds the credential of a server it does not use:\n%s", env)
			}
		})
	}
}

// An install that carries a server's credential does not read answers Ansible kept: the directory
// they are in can come from the repository.
func TestExecute_AuthenticatedInstallReadsNoResponseCache(t *testing.T) {
	for name, tc := range map[string]struct {
		artifacts map[string]any
		want      bool
	}{
		"stored servers": {map[string]any{"ansible_cfg": "", "ansible_cfg_level": "organization", "stored_galaxy": storedHub()}, true},
		"no servers":     {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			newJobStubs(t)
			galaxy := newGalaxyStub(t)
			run := runJob(t, nestedPlaybookJob(t, tc.artifacts, map[string]string{
				"requirements.yml": "---\ncollections: []\n", "ansible.cfg": "[galaxy]\ncache_dir = ./cache\n",
			}), Options{})
			calls := galaxy.lines(t, "args.log")
			if run.result.Status != "completed" || len(calls) != 2 {
				t.Fatalf("result = %+v with commands %q, want both installs", run.result, calls)
			}
			if got := slices.Contains(strings.Fields(calls[0]), "--no-cache"); got != tc.want {
				t.Errorf("the collection install ran as %q, want --no-cache: %t", calls[0], tc.want)
			}
			if strings.Contains(calls[1], "--no-cache") {
				t.Errorf("the role install ran as %q, which has no such option", calls[1])
			}
		})
	}
}
