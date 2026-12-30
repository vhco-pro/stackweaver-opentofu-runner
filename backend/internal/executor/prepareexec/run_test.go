// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package prepareexec_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/syncexec"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/runenv"
)

type fakeAPI struct {
	arts runnercontract.WorkItemArtifacts

	mu      sync.Mutex
	output  strings.Builder
	archive []byte
	result  *runnercontract.PreparationResult
}

func (f *fakeAPI) serve(t *testing.T) *executor.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/artifacts"):
			_ = json.NewEncoder(w).Encode(f.arts)
		case strings.HasSuffix(r.URL.Path, "/status"):
			_, _ = io.WriteString(w, `{"status":"running"}`)
		case strings.HasSuffix(r.URL.Path, "/output"):
			var req runnercontract.JobOutputRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			f.output.WriteString(req.Output)
			_, _ = io.WriteString(w, `{"status":"ok"}`)
		case strings.HasSuffix(r.URL.Path, "/snapshot"):
			body, _ := io.ReadAll(r.Body)
			size, _ := strconv.Atoi(r.Header.Get(runnercontract.HeaderPreparationResultSize))
			f.archive = body[:len(body)-size]
			if size > 0 {
				result, err := runnercontract.DecodePreparationResult(body[len(body)-size:])
				if err != nil {
					t.Error(err)
				}
				f.result = result
			}
			_, _ = io.WriteString(w, `{"status":"ok"}`)
		default:
			_, _ = io.WriteString(w, `{"status":"ok"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return executor.NewClient(srv.URL, "job-token", "runner")
}

func archiveOf(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(files[name]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func filesOf(t *testing.T, archive []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			data, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			files[h.Name] = string(data)
		}
	}
}

// testTools holds the shipped definitions and one that only these tests have, whose units are the
// directories the command made below "out".
func testTools(t *testing.T) *preparation.Table {
	t.Helper()
	tools, err := preparation.DefaultTable().With(preparation.Definition{
		ID: "test-tool", Name: "Test", OutputDirectory: "out",
		ReadUnits: func(fsys fs.FS, _, output string) ([]preparation.Unit, error) {
			entries, err := fs.ReadDir(fsys, output)
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil
			}
			var units []preparation.Unit
			for _, e := range entries {
				units = append(units, preparation.Unit{Name: e.Name(), Directory: output + "/" + e.Name()})
			}
			return units, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &tools
}

func run(t *testing.T, job *runnercontract.PreparationJob, timeout int, mirror ...*runnercontract.Mirror) (*fakeAPI, syncexec.Result) {
	t.Helper()
	api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
		ContractVersion: runnercontract.Version, JobID: "wi-prepare", Kind: models.WorkItemConfigurationPrepare,
		Preparation: job, TimeoutSeconds: timeout,
	}}
	if len(mirror) > 0 {
		api.arts.Mirror = mirror[0]
	}
	client := api.serve(t)
	res := syncexec.Execute(t.Context(), client, "wi-prepare", syncexec.Options{
		WorkRoot: t.TempDir(), Tools: testTools(t),
		// The installed binary carries its version in its name, as core/tofu caches it.
		Tofu: func(version, _ string) (string, error) {
			binary := filepath.Join(t.TempDir(), "tofu-"+version)
			return binary, os.WriteFile(binary, []byte("#!/bin/sh\necho '{}'\n"), 0o700) //nolint:gosec // the stub must be executable
		},
	})
	return api, res
}

func TestPrepare_PacksTheSourceWithTheOutput(t *testing.T) {
	t.Setenv("STACKWEAVER_SERVER", "http://platform.example.test")
	t.Setenv("OPERATOR_TOKEN", "passed-through")
	t.Setenv(runenv.PassthroughVar, "OPERATOR_TOKEN")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/token")
	t.Setenv("JAVA_HOME", "/opt/java/openjdk")
	// The launcher bridges the pod's tenant to this name for Ansible.
	t.Setenv("AZURE_TENANT", "tenant-of-the-pod")

	api, res := run(t, &runnercontract.PreparationJob{
		Tool: "test-tool", Directory: "infra", WorkingDirectory: "infra/out/network", TofuVersion: "1.13.14",
		Environment: map[string]string{"OWN_SETTING": "of the definition"},
		Command: `rm -r out/stale
mkdir -p out/network out/app node_modules
env > out/network/env
echo '{}' > out/app/cdk.tf.json
echo changed > package.json
echo x > node_modules/pkg
echo synthesized`,
		Source: archiveOf(t, map[string]string{"infra/package.json": "{}", "infra/out/stale/cdk.tf.json": "{}", "README.md": "r"}),
	}, 0)

	if res.Status != "completed" {
		t.Fatalf("ended %q: %s\n%s", res.Status, res.ErrorMessage, api.output.String())
	}
	files := filesOf(t, api.archive)
	if got, want := slices.Sorted(maps.Keys(files)), []string{"README.md", "infra/out/app/cdk.tf.json", "infra/out/network/env", "infra/package.json"}; !slices.Equal(got, want) {
		t.Errorf("the prepared files are %v, want %v", got, want)
	}
	if files["infra/package.json"] != "{}" {
		t.Errorf("a source file the command changed was kept changed: %q", files["infra/package.json"])
	}
	env := files["infra/out/network/env"]
	for _, want := range []string{"CI=true\n", "OWN_SETTING=of the definition\n", "JAVA_HOME=/opt/java/openjdk\n", "TERRAFORM_BINARY_NAME=tofu\n", "/bin:"} {
		if !strings.Contains(env, want) {
			t.Errorf("the command's environment lacks %q", want)
		}
	}
	for _, never := range []string{"STACKWEAVER_", "OPERATOR_TOKEN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AZURE_TENANT"} {
		if strings.Contains(env, never) {
			t.Errorf("the command's environment holds %s", never)
		}
	}
	if api.result == nil || len(api.result.Units) != 2 || api.result.Units[1].Directory != "infra/out/network" {
		t.Errorf("units %+v", api.result)
	}
	if !strings.Contains(api.output.String(), "synthesized") {
		t.Errorf("the output lacks what the command wrote: %q", api.output.String())
	}
}

// The command's tofu takes its providers from the deployment's mirror, as a plan's does.
func TestPrepare_ProviderMirror(t *testing.T) {
	api, res := run(t, &runnercontract.PreparationJob{
		Tool: "test-tool", Directory: "infra", TofuVersion: "1.13.14",
		Command: `mkdir -p out/app && echo '{}' > out/app/cdk.tf.json && cat "$TF_CLI_CONFIG_FILE" > out/app/cli`,
		Source:  archiveOf(t, map[string]string{"infra/package.json": "{}"}),
	}, 0, &runnercontract.Mirror{ProviderNetworkMirror: "https://mirror.internal/providers"})
	if res.Status != "completed" {
		t.Fatalf("ended %q: %s\n%s", res.Status, res.ErrorMessage, api.output.String())
	}
	want := "network_mirror {\n    url = \"https://mirror.internal/providers/\""
	if got := filesOf(t, api.archive)["infra/out/app/cli"]; !strings.Contains(got, want) {
		t.Errorf("the CLI configuration is %q", got)
	}
}

func TestPrepare_NodeUsesTheJobCAUnlessConfigured(t *testing.T) {
	const extraCA = "test operator CA"
	const nodeCA = "NODE_EXTRA_CA_CERTS"
	t.Setenv(nodeCA, "")
	if err := os.Unsetenv(nodeCA); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		mirror   *runnercontract.Mirror
		override *string
		want     string
	}{
		{name: "job bundle", mirror: &runnercontract.Mirror{CACertificates: extraCA}, want: "job bundle"},
		{name: "image override", mirror: &runnercontract.Mirror{CACertificates: extraCA}, override: new("/image/ca.pem"), want: "/image/ca.pem"},
		{name: "empty image override", mirror: &runnercontract.Mirror{CACertificates: extraCA}, override: new("")},
		{name: "no job bundle", want: "unset"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.override != nil {
				t.Setenv(nodeCA, *tc.override)
			}
			api, res := run(t, &runnercontract.PreparationJob{
				Tool: "test-tool", Directory: "infra", TofuVersion: "1.13.14",
				Command: `mkdir -p out/app
if [ -n "${SSL_CERT_FILE-}" ] && [ "${NODE_EXTRA_CA_CERTS-unset}" = "$SSL_CERT_FILE" ]; then
    printf 'job bundle' > out/app/node-ca
    cat "$NODE_EXTRA_CA_CERTS" > out/app/bundle
else
    printf '%s' "${NODE_EXTRA_CA_CERTS-unset}" > out/app/node-ca
fi`,
				Source: archiveOf(t, map[string]string{"infra/package.json": "{}"}),
			}, 0, tc.mirror)
			if res.Status != "completed" {
				t.Fatalf("ended %q: %s\n%s", res.Status, res.ErrorMessage, api.output.String())
			}
			files := filesOf(t, api.archive)
			if got := files["infra/out/app/node-ca"]; got != tc.want {
				t.Errorf("Node CA = %q, want %q", got, tc.want)
			}
			if tc.want == "job bundle" && !strings.Contains(files["infra/out/app/bundle"], extraCA) {
				t.Error("the file Node receives does not contain the operator CA")
			}
		})
	}
}

func TestPrepare_Failures(t *testing.T) {
	source := map[string]string{"infra/package.json": "{}", "infra/plain/readme": ""}
	for name, tc := range map[string]struct {
		job     runnercontract.PreparationJob
		timeout int
		want    string
	}{
		"a failing command":            {job: runnercontract.PreparationJob{Command: "false\necho never"}, want: "the command exited with code 1"},
		"the time limit":               {job: runnercontract.PreparationJob{Command: "sleep 30"}, timeout: 1, want: "exceeded its time limit"},
		"no unit":                      {job: runnercontract.PreparationJob{Command: "true"}, want: "produced no"},
		"a missing directory":          {job: runnercontract.PreparationJob{Command: "true", Directory: "gone"}, want: `directory "gone" is not in the repository`},
		"a missing working directory":  {job: runnercontract.PreparationJob{Command: "mkdir -p out/a", WorkingDirectory: "infra/out/b"}, want: `working directory "infra/out/b" is not in the prepared files`},
		"custom without configuration": {job: runnercontract.PreparationJob{Tool: "custom", Command: "true", WorkingDirectory: "infra/plain"}, want: "holds no OpenTofu configuration"},
		"an unknown tool":              {job: runnercontract.PreparationJob{Tool: "other", Command: "true"}, want: `does not know the tool "other"`},
	} {
		t.Run(name, func(t *testing.T) {
			job := tc.job
			if job.Tool == "" {
				job.Tool = "test-tool"
			}
			if job.Directory == "" {
				job.Directory = "infra"
			}
			job.TofuVersion, job.Source = "1.13.14", archiveOf(t, source)
			api, res := run(t, &job, tc.timeout)
			if res.Status != "failed" || !strings.Contains(res.ErrorMessage, tc.want) {
				t.Errorf("ended %q %q, want a failure with %q", res.Status, res.ErrorMessage, tc.want)
			}
			if api.archive != nil {
				t.Error("something was uploaded")
			}
		})
	}
}

// Custom keeps the working directory as the command left it.
// A driver that placed a toolchain says where, and the command finds its programs on the path.
func TestPrepare_Toolchain(t *testing.T) {
	toolchain := t.TempDir()
	if err := os.MkdirAll(filepath.Join(toolchain, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	stub := filepath.Join(toolchain, "bin", "sw-toolchain-stub")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\necho '{}'\n"), 0o700); err != nil { //nolint:gosec // the stub must be executable
		t.Fatal(err)
	}
	t.Setenv("STACKWEAVER_TOOLCHAIN_DIR", toolchain)
	_, res := run(t, &runnercontract.PreparationJob{
		Tool: "custom", Command: "mkdir -p gen && sw-toolchain-stub > gen/main.tf.json", WorkingDirectory: "gen",
		TofuVersion: "1.13.14", Source: archiveOf(t, map[string]string{"gen.sh": ""}),
	}, 0)
	if res.Status != "completed" {
		t.Fatalf("ended %q: %s", res.Status, res.ErrorMessage)
	}
}

func TestPrepare_Custom(t *testing.T) {
	api, res := run(t, &runnercontract.PreparationJob{
		Tool: "custom", Command: "mkdir -p gen && tofu > gen/main.tf.json && echo x > scratch", WorkingDirectory: "gen",
		TofuVersion: "1.13.14", Source: archiveOf(t, map[string]string{"gen.sh": ""}),
	}, 0)
	if res.Status != "completed" {
		t.Fatalf("ended %q: %s", res.Status, res.ErrorMessage)
	}
	if got, want := slices.Sorted(maps.Keys(filesOf(t, api.archive))), []string{"gen.sh", "gen/main.tf.json"}; !slices.Equal(got, want) {
		t.Errorf("the prepared files are %v, want %v", got, want)
	}
}
