// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/tofu"
	"golang.org/x/mod/sumdb/dirhash"
)

const lockTestSource = "registry.opentofu.org/example/test"

// foreignHash stands for the package of a platform the job does not run on.
const foreignHash = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// lockTestPackages are packages no engine starts: tests that stop before the plan read only their hashes.
func lockTestPackages(t *testing.T) map[string][]byte {
	t.Helper()
	return lockPackages(t, []byte("#!/bin/sh\nexit 1\n"))
}

// lockEnginePackages hold the provider binary STACKWEAVER_TEST_TOFU_PROVIDER names, because the engine
// starts every locked provider for its schema during a plan.
func lockEnginePackages(t *testing.T) map[string][]byte {
	t.Helper()
	lockEngineBinary(t)
	path := os.Getenv("STACKWEAVER_TEST_TOFU_PROVIDER")
	if path == "" {
		if os.Getenv("STACKWEAVER_TEST_TOFU_REQUIRED") == "1" {
			t.Fatal("STACKWEAVER_TEST_TOFU_PROVIDER must name a local provider binary that can serve its schema")
		}
		t.Skip("STACKWEAVER_TEST_TOFU_PROVIDER is unset")
	}
	provider, err := os.ReadFile(path) //nolint:gosec // G304: the provider binary the tester names
	if err != nil {
		t.Fatal(err)
	}
	return lockPackages(t, provider)
}

func lockPackages(t *testing.T, provider []byte) map[string][]byte {
	t.Helper()
	packages := map[string][]byte{}
	for _, version := range []string{"1.0.0", "1.1.0"} {
		var buf bytes.Buffer
		writer := zip.NewWriter(&buf)
		header := &zip.FileHeader{Name: "terraform-provider-test_v" + version}
		header.SetMode(0o755)
		entry, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(provider); err != nil {
			t.Fatal(err)
		}
		// Tells the two packages apart.
		if entry, err = writer.Create("VERSION"); err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(version)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		packages[version] = buf.Bytes()
	}
	return packages
}

func lockTestMirror(t *testing.T, packages map[string][]byte) *runnercontract.Mirror {
	t.Helper()
	mux := http.NewServeMux()
	prefix := "/" + lockTestSource + "/"
	mux.HandleFunc(prefix+"index.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"versions":{"1.0.0":{},"1.1.0":{}}}`)
	})
	for version, body := range packages {
		name := "terraform-provider-test_" + version + "_" + platform() + ".zip"
		mux.HandleFunc(prefix+version+".json", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"archives":{%q:{"url":%q,"hashes":["zh:%s"]}}}`, platform(), name, sum(body))
		})
		mux.HandleFunc(prefix+name, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) })
	}
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	return &runnercontract.Mirror{ProviderNetworkMirror: server.URL + "/", CACertificates: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))}
}

// The executor turns the two cached packages into a packed filesystem mirror.
func lockTestFilesystemMirror(t *testing.T, packages map[string][]byte) *tofuHarness {
	t.Helper()
	const id = "run-provider-lock-cache"
	blobs := map[string][]byte{}
	descriptor := &runnercontract.CacheDescriptor{OrganizationID: "org"}
	for version, body := range packages {
		ref := entry(id, runnercontract.CacheKindProvider, lockTestSource, version, body)
		ref.SizeBytes = int64(len(body))
		descriptor.Entries = append(descriptor.Entries, ref)
		blobs[ref.Path] = body
	}
	h, _ := cacheHarness(t, id, blobs)
	h.api.artifacts.Cache = descriptor
	return h
}

func lockEngineBinary(t *testing.T) string {
	t.Helper()
	binary := os.Getenv("STACKWEAVER_TEST_TOFU")
	if binary == "" {
		if os.Getenv("STACKWEAVER_TEST_TOFU_REQUIRED") == "1" {
			t.Fatal("STACKWEAVER_TEST_TOFU must name the OpenTofu binary")
		}
		t.Skip("STACKWEAVER_TEST_TOFU is unset")
	}
	return binary
}

func lockEngine(t *testing.T, source string, packages map[string][]byte) *tofuHarness {
	t.Helper()
	binary := lockEngineBinary(t)
	var h *tofuHarness
	if source == "filesystem" {
		h = lockTestFilesystemMirror(t, packages)
	} else {
		h = newTofuHarness(t, "run-provider-lock")
		h.api.artifacts.Mirror = lockTestMirror(t, packages)
	}
	dir := t.TempDir()
	t.Cleanup(tofu.SetInstallDir(dir))
	path, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, filepath.Join(dir, "tofu-"+stubTofuVersion)); err != nil {
		t.Fatal(err)
	}
	if _, ok := tofu.Baked(stubTofuVersion); !ok {
		t.Fatal("OpenTofu binary is unavailable")
	}
	return h
}

func lockConfig(t *testing.T, lock string) string {
	t.Helper()
	main, err := os.ReadFile("testdata/provider-lock/main.tf")
	if err != nil {
		t.Fatal(err)
	}
	return lockConfigTarball(t, string(main), lock)
}

func lockConfigTarball(t *testing.T, main, lock string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{"main.tf": main, ".terraform.lock.hcl": lock} {
		if body == "" {
			continue
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestProviderLockEngineMissing(t *testing.T) {
	packages := lockEnginePackages(t)
	for _, source := range []string{"filesystem", "network"} {
		t.Run(source, func(t *testing.T) {
			h := lockEngine(t, source, packages)
			h.api.artifacts.ConfigTarball = lockConfig(t, "")
			h.api.artifacts.ProviderLock = &runnercontract.ProviderLockAssignment{Mode: "readonly", Level: "workspace"}
			result := h.execute(t, "plan")
			completion := h.api.completed
			if result.Status != "failed" || len(h.api.plan) != 0 || completion == nil || completion.ProviderLock == nil {
				t.Fatalf("missing lock file: status %s, plan bytes %d, completion %+v", result.Status, len(h.api.plan), completion)
			}
			if completion.ProviderLock.BeforeSHA256 != "" || completion.ProviderLock.AfterSHA256 != "" {
				t.Fatal("unexpected lock file")
			}
			for _, text := range []string{"workspace", platform(), ".terraform.lock.hcl"} {
				if !strings.Contains(runLog(h), text) || !strings.Contains(completion.ErrorMessage, text) {
					t.Fatalf("missing %q in log or failure reason", text)
				}
			}
		})
	}
}

func TestProviderLockExecutor(t *testing.T) {
	// The stub installs an empty package.
	installed, err := dirhash.HashDir(t.TempDir(), "", dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	lock := fmt.Sprintf(`provider "registry.opentofu.org/example/test" {
 version = "1.0.0"
 hashes = ["zh:example", %q]
}
`, installed)
	for _, tc := range []struct {
		name, mode, action, before, after, source string
	}{
		{"readonly", "readonly", "", lock, lock, "registry"},
		{"changed", "readonly", "echo changed >> .terraform.lock.hcl", lock, lock + "changed\n", "registry"},
		{"appeared", "readonly", "touch .terraform.lock.hcl", "", "", ""},
		{"failed", "readonly", "trap 'exit 1' EXIT", lock, lock, "registry"},
		{"update", "update", "", lock, lock, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTofuHarness(t, "run-lock")
			t.Setenv("TF_CLI_CONFIG_FILE", filepath.Join(t.TempDir(), "inherited"))
			t.Setenv("TF_PLUGIN_CACHE_DIR", t.TempDir())
			t.Setenv("TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE", "true")
			script := strings.Replace(stubTofu, "init)\n", "init)\n  mkdir -p \"$TF_DATA_DIR/providers/"+lockTestSource+"/1.0.0/"+platform()+"\"\n  "+tc.action+"\n", 1)
			installStub(t, stubTofuVersion, script)
			assignment := &runnercontract.ProviderLockAssignment{Mode: tc.mode, Level: "workspace"}
			h.api.artifacts.ProviderLock = assignment
			if tc.before != "" {
				assignment.LockFileSHA256 = sum([]byte(tc.before))
				h.api.artifacts.ConfigTarball = configWithLock(t, tc.before)
			}
			result := h.execute(t, "plan")
			if tc.action != "" && (result.Status != "failed" || len(h.api.plan) != 0) {
				t.Fatalf("init should stop the plan, got %s", result.Status)
			}
			if tc.action == "" && result.Status != "completed" {
				t.Fatal(result.Err)
			}
			env := h.read(t, "init.env")
			if tc.mode == "readonly" {
				if !strings.Contains(h.read(t, "calls"), "-lockfile=readonly") || strings.Contains(env, "TF_PLUGIN_CACHE") || strings.Contains(env, os.Getenv("TF_CLI_CONFIG_FILE")) || !strings.Contains(runLog(h), "TF_CLI_CONFIG_FILE") {
					t.Error("init used the launcher's settings or omitted the read-only flag or log")
				}
				if !strings.Contains(h.read(t, "tofurc"), "direct") {
					t.Error("missing direct installation")
				}
				if tc.action != "" && !strings.Contains(h.api.completed.ErrorMessage, "tofu providers lock -platform="+platform()) {
					t.Error("missing recovery instructions")
				}
			} else if !strings.Contains(env, os.Getenv("TF_CLI_CONFIG_FILE")) || strings.Contains(h.read(t, "calls"), "-lockfile=readonly") {
				t.Error("update mode changed the inherited settings")
			}
			obs := h.api.completed.ProviderLock
			if obs == nil || obs.Initialized != (tc.action == "") || obs.BeforeSHA256 != assignment.LockFileSHA256 || obs.AfterSizeBytes != int64(len(tc.after)) {
				t.Fatalf("observation = %+v", obs)
			}
			if tc.before != tc.after || tc.before == "" {
				if obs.AfterSHA256 != sum([]byte(tc.after)) {
					t.Error("wrong digest after init")
				}
			} else if obs.AfterSHA256 != obs.BeforeSHA256 || len(obs.Providers) != 1 || !obs.Providers[0].Installed || obs.Providers[0].ConfiguredSource != tc.source {
				t.Errorf("observation = %+v", obs)
			}
		})
	}
}

func TestProviderLockRestoredMismatch(t *testing.T) {
	h := newTofuHarness(t, "run-lock")
	committed, different := lockTestFiles(t, lockTestPackages(t))
	h.api.artifacts.ProviderLock = &runnercontract.ProviderLockAssignment{Mode: "readonly", Level: "organization", LockFileSHA256: sum([]byte(committed))}
	h.api.artifacts.ConfigTarball = configWithLock(t, committed)
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	entry, err := z.Create(".terraform.lock.hcl")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte(different)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	h.api.plan = buf.Bytes()
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{Path: "/api/v2/runner/jobs/run-lock/plan", SizeBytes: int64(buf.Len())}
	res := h.execute(t, "apply")
	if res.Status != "failed" || !strings.Contains(h.api.completed.ErrorMessage, "differ from the committed") || strings.Contains(h.read(t, "calls"), "init ") {
		t.Fatalf("mismatched plan reached init or lacked the reason, got %+v", res)
	}
}

func lockOverride(t *testing.T, dir string) (string, string) {
	t.Helper()
	marker := filepath.Join(dir, "override-used")
	bin := filepath.Join(dir, "terraform-provider-test")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\ntouch "+marker+"\nexit 1\n"), 0o700); err != nil { //nolint:gosec // G306: the marker script must be executable
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, ".tofurc")
	body := fmt.Sprintf("provider_installation {\n dev_overrides {\n  %q = %q\n }\n direct {}\n}\n", lockTestSource, dir)
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, marker
}

func lockTestFiles(t *testing.T, packages map[string][]byte) (string, string) {
	t.Helper()
	zipPath := filepath.Join(t.TempDir(), "provider.zip")
	if err := os.WriteFile(zipPath, packages["1.0.0"], 0o600); err != nil {
		t.Fatal(err)
	}
	hash, err := dirhash.HashZip(zipPath, dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	zh := "zh:" + sum(packages["1.0.0"])
	block := func(version, hashes string) string {
		return fmt.Sprintf("provider %q {\n  version = %q\n  hashes = [%s]\n}\n", lockTestSource, version, hashes)
	}
	full := block("1.0.0", fmt.Sprintf("%q, %q", hash, zh))
	return full, block("1.0.0", fmt.Sprintf("%q", zh))
}

func TestProviderLockEngineCases(t *testing.T) {
	packages := lockEnginePackages(t)
	full, zipOnly := lockTestFiles(t, packages)
	for name, lock := range map[string]string{
		"missing-provider":   "# empty\n",
		"extra-provider":     full + strings.Replace(full, "example/test", "example/extra", 1),
		"outside-constraint": strings.Replace(full, "1.0.0", "2.0.0", 1),
	} {
		t.Run(name, func(t *testing.T) {
			h := lockEngine(t, "filesystem", packages)
			h.api.artifacts.ConfigTarball = lockConfig(t, lock)
			h.api.artifacts.ProviderLock = &runnercontract.ProviderLockAssignment{Mode: "readonly", Level: "project", LockFileSHA256: sum([]byte(lock))}
			result := h.execute(t, "plan")
			if result.Status != "failed" || len(h.api.plan) != 0 || !strings.Contains(runLog(h), "tofu providers lock -platform="+platform()) || !strings.Contains(h.api.completed.ErrorMessage, "project") {
				t.Fatalf("unexpected result %+v", result)
			}
		})
	}
	for _, source := range []string{"filesystem", "network"} {
		for name, lock := range map[string]string{
			"complete": "# Written by terraform init\r\n" + strings.ReplaceAll(full, "\n", "\r\n"),
			// Lock files of several platforms hold an h1: hash for each of them.
			"several-platforms": strings.Replace(full, "hashes = [", "hashes = ["+fmt.Sprintf("%q, ", foreignHash), 1),
		} {
			t.Run(source+"/"+name, func(t *testing.T) {
				h := lockEngine(t, source, packages)
				cfg, marker := lockOverride(t, t.TempDir())
				t.Setenv("TF_CLI_CONFIG_FILE", cfg)
				t.Setenv("TF_PLUGIN_CACHE_DIR", t.TempDir())
				t.Setenv("TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE", "true")
				h.api.artifacts.ConfigTarball = lockConfig(t, lock)
				assignment := &runnercontract.ProviderLockAssignment{Mode: "readonly", Level: "workspace", LockFileSHA256: sum([]byte(lock))}
				h.api.artifacts.ProviderLock = assignment
				want := "cache"
				if source == "network" {
					want = "mirror"
				}
				for _, phase := range []string{"plan", "apply"} {
					if phase == "apply" {
						lockTestApply(h)
						if h.api.plan == nil {
							t.Fatal("plan was not uploaded")
						}
					}
					res := h.execute(t, phase)
					obs := h.api.completed.ProviderLock
					if _, err := os.Stat(marker); !os.IsNotExist(err) || !strings.Contains(runLog(h), "TF_CLI_CONFIG_FILE") {
						t.Fatal("launcher override or missing log")
					}
					if res.Status != "completed" || obs == nil || obs.BeforeSHA256 != assignment.LockFileSHA256 || obs.AfterSHA256 != assignment.LockFileSHA256 || len(obs.Providers) != 1 || !obs.Providers[0].Installed || obs.Providers[0].Version != "1.0.0" || obs.Providers[0].ConfiguredSource != want {
						t.Fatalf("%s: %+v, observation %+v", phase, res, obs)
					}
				}
			})
		}
	}
	for _, source := range []string{"filesystem", "network"} {
		for name, lock := range map[string]string{
			"zh":               zipOnly,
			"foreign-platform": strings.Replace(zipOnly, "hashes = [", "hashes = ["+fmt.Sprintf("%q, ", foreignHash), 1),
		} {
			t.Run("no-platform-hash/"+source+"/"+name, func(t *testing.T) {
				h := lockEngine(t, source, packages)
				h.api.artifacts.ConfigTarball = lockConfig(t, lock)
				h.api.artifacts.ProviderLock = &runnercontract.ProviderLockAssignment{Mode: "readonly", Level: "workspace", LockFileSHA256: sum([]byte(lock))}
				res := h.execute(t, "plan")
				obs := h.api.completed.ProviderLock
				if res.Status != "failed" || len(h.api.plan) != 0 || obs == nil || obs.Initialized || obs.AfterSHA256 != sum([]byte(lock)) {
					t.Fatalf("plan: %+v, observation %+v", res, obs)
				}
				for _, text := range []string{lockTestSource + " 1.0.0", platform(), "tofu providers lock -platform=" + platform(), "jobs run on."} {
					if !strings.Contains(runLog(h), text) || !strings.Contains(h.api.completed.ErrorMessage, text) {
						t.Errorf("missing %q in the log or the failure reason:\n%s", text, h.api.completed.ErrorMessage)
					}
				}
				if !strings.Contains(h.api.completed.ErrorMessage, "jobs run on. Cause: the lock file does not cover this job's platform") {
					t.Errorf("failure reason: %s", h.api.completed.ErrorMessage)
				}
				if strings.Contains(runLog(h), "does not match any of the checksums") {
					t.Error("the engine started its plan")
				}
			})
		}
	}
	t.Run("restored-mismatch", func(t *testing.T) {
		h := lockEngine(t, "filesystem", packages)
		h.api.artifacts.ConfigTarball = lockConfig(t, full)
		assignment := &runnercontract.ProviderLockAssignment{Mode: "readonly", Level: "workspace", LockFileSHA256: sum([]byte(full))}
		h.api.artifacts.ProviderLock = assignment
		if res := h.execute(t, "plan"); res.Status != "completed" {
			t.Fatal(res.Err)
		}
		lockTestApply(h)
		h.api.artifacts.ConfigTarball = lockConfig(t, zipOnly)
		assignment.LockFileSHA256 = sum([]byte(zipOnly))
		res := h.execute(t, "apply")
		obs := h.api.completed.ProviderLock
		if res.Status != "failed" || obs == nil || obs.BeforeSHA256 != sum([]byte(zipOnly)) || obs.AfterSHA256 != "" || !strings.Contains(h.api.completed.ErrorMessage, "differ from the committed") {
			t.Fatalf("mismatched plan reached init or changed the reported committed digest: %+v, observation %+v", res, obs)
		}
	})
	t.Run("builtin", func(t *testing.T) {
		for _, tc := range []struct{ name, lock string }{
			{name: "absent"},
			{name: "comments", lock: "# Committed comment\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := lockEngine(t, "filesystem", packages)
				const config = `resource "terraform_data" "example" { input = "example" }`
				h.api.artifacts.ConfigTarball = lockConfigTarball(t, config, tc.lock)
				assignment := &runnercontract.ProviderLockAssignment{Mode: "readonly", Level: "workspace"}
				if tc.lock != "" {
					assignment.LockFileSHA256 = sum([]byte(tc.lock))
				}
				h.api.artifacts.ProviderLock = assignment
				for _, phase := range []string{"plan", "apply"} {
					if phase == "apply" {
						lockTestApply(h)
					}
					res := h.execute(t, phase)
					obs := h.api.completed.ProviderLock
					if res.Status != "completed" || obs == nil || !obs.Initialized || obs.AfterSHA256 != assignment.LockFileSHA256 || obs.BeforeSHA256 != assignment.LockFileSHA256 {
						t.Fatalf("%s: %+v, observation %+v", phase, res, obs)
					}
				}
			})
		}
	})
	for _, source := range []string{"cache", "unknown"} {
		t.Run("update/"+source, func(t *testing.T) {
			h := lockEngine(t, "filesystem", packages)
			if source == "unknown" {
				h.api.artifacts.Cache = nil
				dir := t.TempDir()
				path := filepath.Join(dir, lockTestSource)
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
				for version, data := range packages {
					if err := os.WriteFile(filepath.Join(path, "terraform-provider-test_"+version+"_"+platform()+".zip"), data, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				cfg := filepath.Join(t.TempDir(), "config.tfrc")
				if err := os.WriteFile(cfg, []byte(providerInstallation("", dir, []string{lockTestSource})), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("TF_CLI_CONFIG_FILE", cfg)
			}
			h.api.artifacts.ConfigTarball = lockConfig(t, "")
			h.api.artifacts.ProviderLock = &runnercontract.ProviderLockAssignment{Mode: "update", Level: "organization"}
			res := h.execute(t, "plan")
			obs := h.api.completed.ProviderLock
			if res.Status != "completed" || obs == nil || obs.BeforeSHA256 != "" || obs.AfterSHA256 == "" || len(obs.Providers) != 1 || !obs.Providers[0].Installed || obs.Providers[0].Version != "1.1.0" || obs.Providers[0].ConfiguredSource != source {
				t.Fatalf("update: %+v, observation %+v", res, obs)
			}
		})
	}
}

func lockTestApply(h *tofuHarness) {
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{Path: "/api/v2/runner/jobs/" + h.api.artifacts.JobID + "/plan", SizeBytes: int64(len(h.api.plan)), SHA256: sum(h.api.plan), InvocationSHA256: h.api.planInvocation, EngineSHA256: h.api.planEngine}
}
