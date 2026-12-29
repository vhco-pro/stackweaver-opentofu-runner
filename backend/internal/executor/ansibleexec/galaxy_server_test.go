// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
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
	tokenPaths      map[string]bool
	errors          bytes.Buffer // the server's log, which names each failed TLS handshake
	// answers and redirects are the responses the server has, by path.
	answers   map[string]string
	redirects map[string]string
}

func (g *galaxyServer) configure(answers, redirects map[string]string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.answers, g.redirects = answers, redirects
}

// Write appends to the server's log.
func (g *galaxyServer) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.errors.Write(p)
}

func newGalaxyServer(t *testing.T, token string, useTLS bool) *galaxyServer {
	t.Helper()
	g := &galaxyServer{tokenPaths: make(map[string]bool)}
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
			g.tokenPaths[r.URL.Path] = true
		}
		target, redirect := g.redirects[r.URL.Path]
		answer, answered := g.answers[r.URL.Path]
		g.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if redirect {
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path == "/" || strings.HasSuffix(r.URL.Path, "/api/") {
			_, _ = io.WriteString(w, `{"available_versions": {"v3": "v3/"}}`)
			return
		}
		if answered {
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
	// An older installer pages and fails differently from the one in the job image.
	version, err := exec.CommandContext(t.Context(), "ansible-galaxy", "--version").Output()
	if err != nil {
		t.Fatalf("reading the version of ansible-galaxy: %v", err)
	}
	var minor int
	if _, err := fmt.Sscanf(string(version), "ansible-galaxy [core 2.%d", &minor); err != nil || minor < 21 {
		if os.Getenv("REQUIRE_ANSIBLE_GALAXY") != "" {
			t.Fatalf("needs ansible-core 2.21 or newer, as in the Ansible job image; got %q", version)
		}
		t.Skipf("needs ansible-core 2.21 or newer, as in the Ansible job image; got 2.%d", minor)
	}
	const token = "deployment-token-0123456789" //nolint:gosec // G101: a test value
	for _, tt := range []struct {
		name string
		// cfg is the repository's ansible.cfg; OTHER stands for the other server's URL.
		cfg, source string
		tls         bool
	}{
		{name: "no settings"},
		{name: "another address", cfg: "[galaxy_server.hub]\nurl = OTHER\nauth_url = OTHER/token\nclient_id = x\nclient_secret = x\n"},
		{name: "repository basic authentication", cfg: "[galaxy_server.hub]\nusername = repo-user\npassword = repo-password\n"},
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
				t.Errorf("the deployment's server received %d requests but none carried its token", hubRequests)
			case tt.source != "" && otherRequests == 0:
				t.Error("the requirement's own source was never asked, so this proves nothing")
			}
		})
	}

	// The operator passes a credential through the launcher. The repository names another server and
	// another authentication endpoint, and neither gets it.
	for _, operatorURL := range []bool{true, false} {
		t.Run(fmt.Sprintf("passed-through token, operator URL %t", operatorURL), func(t *testing.T) {
			newJobStubs(t)
			hub, other := newGalaxyServer(t, token, false), newGalaxyServer(t, token, false)
			const tokenVar, urlVar = "ANSIBLE_GALAXY_SERVER_HUB_TOKEN", "ANSIBLE_GALAXY_SERVER_HUB_URL" //nolint:gosec // G101: variable names
			t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", tokenVar+","+urlVar)
			t.Setenv(tokenVar, token)
			if operatorURL {
				t.Setenv(urlVar, hub.URL+"/")
			}
			runJob(t, nestedPlaybookJob(t, nil, map[string]string{
				"requirements.yml": "collections:\n  - name: acme.tools\n",
				"ansible.cfg": "[galaxy]\nserver_list = hub\n[galaxy_server.hub]\nurl = " + other.URL +
					"/\nauth_url = " + other.URL + "/token\nclient_id = x\n",
			}), Options{})

			_, hubToken, _ := hub.results()
			otherRequests, otherToken, _ := other.results()
			if otherToken != 0 {
				t.Errorf("the repository's server received the launcher's token %d times", otherToken)
			}
			if operatorURL && hubToken == 0 {
				t.Error("the operator's server never received its token, so this proves nothing")
			}
			if !operatorURL && otherRequests == 0 {
				t.Error("the repository's server was never asked, so this proves nothing")
			}
		})
	}

	const versions = "/v3/collections/acme/tools/versions/"
	const artifact = "/acme-tools-1.0.0.tar.gz"
	for _, path := range []string{"metadata redirect", "metadata pagination", "absolute download", "download redirect", "same origin redirect"} {
		for _, passthrough := range []bool{false, true} {
			name := path
			if passthrough {
				name += " via passthrough"
			}
			t.Run(name, func(t *testing.T) {
				newJobStubs(t)
				hub, other := newGalaxyServer(t, token, true), newGalaxyServer(t, token, false)
				// A trusted HTTPS hub may direct the client to a different HTTP origin.
				ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: hub.Certificate().Raw})
				answers := map[string]string{
					versions: `{"data":[{"version":"1.0.0"}],"links":{"next":null}}`,
				}
				collection := string(testSnapshot(t, map[string]string{
					"MANIFEST.json": `{"collection_info":{"namespace":"acme","name":"tools","version":"1.0.0"}}`,
					"FILES.json":    `{"files":[]}`,
				}))
				other.configure(map[string]string{
					"/versions/": answers[versions],
					artifact:     collection,
				}, nil)
				download := hub.URL + artifact
				var redirects map[string]string
				switch path {
				case "metadata redirect":
					redirects = map[string]string{versions: other.URL + "/versions/"}
				case "metadata pagination":
					answers[versions] = fmt.Sprintf(`{"data":[],"links":{"next":%q}}`, other.URL+"/versions/")
				case "absolute download":
					download = other.URL + artifact
				case "download redirect":
					redirects = map[string]string{artifact: other.URL + artifact}
				case "same origin redirect":
					redirects = map[string]string{versions: "/versions/"}
					answers["/versions/"] = answers[versions]
				}
				answers[versions+"1.0.0/"] = fmt.Sprintf(`{
				"namespace":{"name":"acme"},"collection":{"name":"tools"},"version":"1.0.0",
				"download_url":%q,"artifact":{"sha256":""},"metadata":{"dependencies":{}},"href":%q
			}`, download, versions+"1.0.0/")
				answers[artifact] = collection
				hub.configure(answers, redirects)
				mirror := map[string]any{"ca_certificates": string(ca)}
				files := map[string]string{"requirements.yml": "collections:\n  - name: acme.tools\n"}
				if passthrough {
					const tokenVar = "ANSIBLE_GALAXY_SERVER_HUB_TOKEN" //nolint:gosec // G101: a variable name
					t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", tokenVar)
					t.Setenv(tokenVar, token)
					const urlVar = "ANSIBLE_GALAXY_SERVER_HUB_URL"
					t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", tokenVar+","+urlVar)
					t.Setenv(urlVar, hub.URL+"/")
					files["ansible.cfg"] = "[galaxy]\nserver_list = hub\n"
				} else {
					mirror["galaxy_servers"] = []map[string]any{{"name": "hub", "url": hub.URL + "/", "token": token}}
				}
				run := runJob(t, nestedPlaybookJob(t, map[string]any{"mirror": mirror}, files), Options{})

				_, hubToken, hubErrors := hub.results()
				otherRequests, otherToken, _ := other.results()
				if run.result.Status != "completed" {
					t.Errorf("job did not install the collection: %+v", run.result)
				}
				if path == "same origin redirect" {
					if otherRequests != 0 || !hub.tokenPaths["/versions/"] || !hub.tokenPaths[artifact] {
						t.Errorf("want the token on the same-origin metadata redirect and download, got %v and %d other requests", hub.tokenPaths, otherRequests)
					}
					return
				}
				if hubToken == 0 || otherRequests == 0 {
					t.Fatalf("want authenticated requests to the hub and a request to the other origin, got %d and %d; hub log: %s", hubToken, otherRequests, hubErrors)
				}
				if otherToken != 0 {
					t.Errorf("the other origin received the token on %d requests", otherToken)
				}
			})
		}
	}
	t.Run("missing guard stops an install without credentials", func(t *testing.T) {
		newJobStubs(t)
		galaxy, err := exec.LookPath("ansible-galaxy")
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		script := "#!/bin/sh\nunset PYTHONPATH\nexec '" + strings.ReplaceAll(galaxy, "'", `'\''`) + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(dir, "ansible-galaxy"), []byte(script), 0o700); err != nil { //nolint:gosec // the wrapper must be executable
			t.Fatal(err)
		}
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		hub := newGalaxyServer(t, token, false)
		cp := nestedPlaybookJob(t, nil, map[string]string{
			"ansible.cfg":      "[galaxy]\nserver_list = hub\n[galaxy_server.hub]\nurl = " + hub.URL + "/\n",
			"requirements.yml": "collections:\n  - name: acme.tools\n",
		})
		run := runJob(t, cp, Options{})
		requests, _, _ := hub.results()
		if requests != 0 || run.result.Status != "failed" {
			t.Errorf("guard unavailable: contacted the hub %d times, job status %s", requests, run.result.Status)
		}
		cp.mu.Lock()
		defer cp.mu.Unlock()
		if !slices.ContainsFunc(cp.events, func(event Event) bool {
			return event.Event == "galaxy_install_failed" && strings.Contains(event.Stderr, "Galaxy credential origin checks were not initialized")
		}) {
			t.Error("the install did not report the missing origin checks")
		}
	})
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

// A credential that the launcher passes through goes only where the operator's own settings send it.
// The repository's ansible.cfg names the server, and chooses neither its URL nor its auth URL.
func TestExecute_PassedThroughGalaxyCredentialDestinations(t *testing.T) {
	const credential = "launcher-credential-0123456789" //nolint:gosec // G101: a test value
	const repoCfg = "[galaxy]\nserver_list = hub\n[galaxy_server.hub]\nurl = https://repo.example.test/\n" +
		"auth_url = https://repo.example.test/token\nusername = repo-user\nvalidate_certs = false\n"
	pinned := func(set map[string]string) map[string]string {
		vars := map[string]string{
			"URL": "https://operator.example.test/", "TOKEN": "", "USERNAME": "", "PASSWORD": "", "AUTH_URL": "",
			"CLIENT_ID": "", "CLIENT_SECRET": "", "VALIDATE_CERTS": "true", "API_VERSION": "", "TIMEOUT": "",
		}
		maps.Copy(vars, set)
		return vars
	}
	for _, tc := range []struct {
		name   string
		passed map[string]string // by option of the server hub
		want   map[string]string // the variables of hub in the install, by option
	}{
		{
			name:   "token and URL",
			passed: map[string]string{"TOKEN": credential, "URL": "https://operator.example.test/"},
			want:   pinned(map[string]string{"TOKEN": credential}),
		},
		{
			name:   "an auth URL of the operator's",
			passed: map[string]string{"TOKEN": credential, "URL": "https://operator.example.test/", "AUTH_URL": "https://sso.example.test/token"},
			want:   pinned(map[string]string{"TOKEN": credential, "AUTH_URL": "https://sso.example.test/token"}),
		},
		{
			name:   "a password",
			passed: map[string]string{"USERNAME": "operator", "PASSWORD": credential, "URL": "https://operator.example.test/"},
			want:   pinned(map[string]string{"USERNAME": "operator", "PASSWORD": credential}),
		},
		{
			name:   "no URL of the operator's",
			passed: map[string]string{"TOKEN": credential},
			want:   map[string]string{"TOKEN": "", "USERNAME": "", "PASSWORD": "", "CLIENT_SECRET": ""},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newJobStubs(t)
			galaxy := newGalaxyStub(t)
			var names []string
			for option, value := range tc.passed {
				name := "ANSIBLE_GALAXY_SERVER_HUB_" + option
				names = append(names, name)
				t.Setenv(name, value)
			}
			t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", strings.Join(names, ","))
			run := runJob(t, nestedPlaybookJob(t, nil, map[string]string{
				"ansible.cfg": repoCfg, "requirements.yml": "---\ncollections: []\n",
			}), Options{})
			if run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			for _, kind := range []string{"collection", "role"} {
				if got := serverVars(galaxy.lines(t, "env."+kind), "HUB"); !maps.Equal(got, tc.want) {
					t.Errorf("the %s install's variables of the server = %v, want %v", kind, got, tc.want)
				}
			}
		})
	}
	// A token file is the credential of the default server, which a repository can name too.
	t.Run("a token file", func(t *testing.T) {
		newJobStubs(t)
		galaxy := newGalaxyStub(t)
		t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", "ANSIBLE_GALAXY_TOKEN_PATH")
		t.Setenv("ANSIBLE_GALAXY_TOKEN_PATH", filepath.Join(t.TempDir(), "token"))
		runJob(t, nestedPlaybookJob(t, nil, map[string]string{
			"ansible.cfg":      "[galaxy]\nserver = https://repo.example.test/\n",
			"requirements.yml": "---\ncollections: []\n",
		}), Options{})
		got, _ := envValue(galaxy.lines(t, "env.collection"), "ANSIBLE_GALAXY_SERVER")
		if got != "https://galaxy.ansible.com" {
			t.Errorf("the install's default server = %q, want the public one", got)
		}
	})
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
