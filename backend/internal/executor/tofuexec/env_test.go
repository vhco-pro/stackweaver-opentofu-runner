// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What the OpenTofu executor hands the processes it starts for a run (#932, #933 AC1). The
// executor's environment holds its token and whatever else the host or container carries; a run's
// configuration executes code the run's author controls (providers, the external data source,
// local-exec). The defect this test was first written against: tofu init, plan, apply and show
// were started with the agent's whole environment.
//
// The tofu binary is a shell script installed where core/tofu looks for a versioned binary, so the
// real run path resolves and runs it. It records what it was handed per subcommand.

package tofuexec

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

var agentSecrets = map[string]string{
	"STACKWEAVER_TOKEN":        "placeholder-agent-token",
	"DATABASE_PASSWORD":        "placeholder-database-password",
	"ENCRYPTION_KEY":           "placeholder-encryption-key",
	"OIDC_SIGNING_KEY":         "placeholder-signing-key",
	"SOME_FUTURE_PLATFORM_KEY": "placeholder-future-secret",
}

func TestRun_UserCodeCannotReadExecutorSecrets(t *testing.T) {
	const version = "0.0.0-envtest"                                           // never installed in /usr/local/bin, so the HOME fallback is used
	const poolProxy = "http://pool-user:pool-password@pool.example.test:3128" //nolint:gosec // G101: a placeholder credential
	const fallback = "http://deployment.example.test:3128"
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("HTTPS_PROXY", poolProxy)
	t.Setenv("https_proxy", "")
	home, record := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	for name, value := range agentSecrets {
		t.Setenv(name, value)
	}
	script := `#!/bin/sh
env > "` + record + `/$1.env"
# show prints JSON and nothing else, as OpenTofu does.
if [ "$1" = show ]; then echo '{}'; exit 0; fi
echo "user code read: [$STACKWEAVER_TOKEN][$DATABASE_PASSWORD][$ENCRYPTION_KEY][$OIDC_SIGNING_KEY]"
if [ "$1" = init ]; then
  printf '%s\n' '{"backend":{"type":"local","config":{"path":null,"workspace_dir":null}}}' > "$TF_DATA_DIR/terraform.tfstate"
fi
if [ "$1" = plan ]; then for a in "$@"; do case "$a" in -out=*) : > "${a#-out=}" ;; esac; done; fi
exit 0
`
	installStub(t, version, script)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/status") {
			_, _ = w.Write([]byte(`{"status":"running"}`))
		}
	}))
	t.Cleanup(srv.Close)
	c := executor.NewClient(srv.URL, "placeholder-job-token", "runner-1")
	res, _ := run(t.Context(), c, Job{ID: "envtest", RunType: "plan"},
		&runnercontract.TofuArtifacts{TofuVersion: version, Mirror: &runnercontract.Mirror{HTTPProxy: fallback, HTTPSProxy: fallback}, EnvironmentVars: map[string]string{"TF_VAR_region": "eu-west-1", "HOME": home}}, Options{Console: io.Discard})
	exitCode, output, err := res.ExitCode, res.Output, res.Err
	if err != nil || exitCode != 0 {
		t.Fatalf("run = %d, %v (output %q)", exitCode, err, output)
	}

	check := func(where, text string) {
		t.Helper()
		for name, value := range agentSecrets {
			if strings.Contains(text, name+"=") || strings.Contains(text, value) {
				t.Errorf("%s: user code could read the agent's %s", where, name)
			}
		}
	}
	check("run output", output)
	for _, sub := range []string{"init", "plan", "show"} {
		data, err := os.ReadFile(filepath.Join(record, sub+".env")) //nolint:gosec // G304: a file this test's own stand-in wrote
		if err != nil {
			t.Fatalf("tofu %s recorded no environment: %v", sub, err)
		}
		check("tofu "+sub+" environment", string(data))
		if !strings.Contains(string(data), "HTTPS_PROXY="+poolProxy+"\n") ||
			strings.Contains(string(data), "https_proxy="+fallback+"\n") ||
			!strings.Contains(string(data), "HTTP_PROXY="+fallback+"\n") {
			t.Errorf("tofu %s did not prefer the pool HTTPS proxy and fall back for HTTP", sub)
		}
		if !strings.Contains(string(data), "TF_VAR_region=eu-west-1\n") {
			t.Errorf("tofu %s was not handed the run's own TF_VAR_region", sub)
		}
		// The launcher's home is every job's in this process, so a run gets one of its own.
		_, rest, _ := strings.Cut("\n"+string(data), "\nHOME=")
		jobHome, _, _ := strings.Cut(rest, "\n")
		if jobHome == "" || jobHome == home {
			t.Errorf("tofu %s ran with HOME %q, want the job's own", sub, jobHome)
		}
		if _, err := os.Stat(jobHome); !os.IsNotExist(err) { //nolint:gosec // G703: the path the test's own stand-in recorded
			t.Errorf("the job's home %s outlived the job (%v)", jobHome, err)
		}
	}
}
