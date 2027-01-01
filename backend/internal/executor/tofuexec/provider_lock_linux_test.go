// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

type lockBacking struct{ retention.Backing }

func (b lockBacking) Verify(context.Context, string) (retention.Backing, error) {
	return b.Backing, nil
}

func (lockBacking) AcknowledgeReservation(context.Context, retention.Reservation) error {
	return nil
}

func TestGuardedConfigurationCopiesLinks(t *testing.T) {
	const content = `variable "region" { type = string }`
	encoded := configFileTarball(t, "shared/vars.tf", content, tar.Header{
		Typeflag: tar.TypeSymlink, Name: "prod/vars.tf", Linkname: "../shared/vars.tf",
	})
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"inline", "blob"} {
		t.Run(source, func(t *testing.T) {
			backing := lockBacking{retention.Backing{Handle: "fixture", KeyID: "test"}}
			root, err := os.MkdirTemp(t.TempDir(), "guarded-")
			if err != nil {
				t.Fatal(err)
			}
			store, err := retention.Open(root, backing, backing, retention.Budget{Scopes: 1, Bytes: 5 * retention.MaxSnapshotBytes})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			p := linuxMutation{
				supervisor: &LinuxSupervisor{config: LinuxSupervisorConfig{WorkRoot: t.TempDir()}, store: store},
				reserve:    retention.Reservation{Backing: backing.Backing},
				artifacts:  runnercontract.TofuArtifacts{WorkingDirectory: "prod", Plan: &runnercontract.PlanDescriptor{Path: "plan"}},
			}
			if source == "blob" {
				p.artifacts.ConfigTarballBlob = &runnercontract.BlobRef{Path: "configuration", SHA256: sum(raw), SizeBytes: int64(len(raw))}
			} else {
				p.artifacts.ConfigTarball = encoded
			}
			stop := errors.New("stop after preparing the configuration")
			fetch := func(_ context.Context, ref runnercontract.BlobRef, _, dest string, _ int64) error {
				if ref.Path == "configuration" {
					return os.WriteFile(dest, raw, 0o600)
				}
				return stop
			}
			if err := p.prepareFiles(t.Context(), Job{}, fetch, uuid.New(), 0, 0); !errors.Is(err, stop) {
				t.Fatalf("preparing the guarded configuration: %v", err)
			}
			file := filepath.Join(p.dir, "vars.tf")
			if info, err := os.Lstat(file); err != nil || !info.Mode().IsRegular() {
				t.Fatalf("stat = %v, %v, want the linked configuration as a regular file", info, err)
			}
			if data, err := os.ReadFile(file); err != nil || string(data) != content { //nolint:gosec // G304: a file of the test
				t.Errorf("vars.tf = %q, %v, want %q", data, err, content)
			}
		})
	}
}

// Stop at the digest check, before starting a confined process. The mirror must
// already be available to the engine under its own data directory.
func TestGuardedProviderLockCache(t *testing.T) {
	h := lockTestFilesystemMirror(t, lockTestPackages(t))
	backing := lockBacking{retention.Backing{Handle: "fixture", KeyID: "test"}}
	root, err := os.MkdirTemp(t.TempDir(), "guarded-")
	if err != nil {
		t.Fatal(err)
	}
	store, err := retention.Open(root, backing, backing, retention.Budget{Scopes: 1, Bytes: 5 * retention.MaxSnapshotBytes})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	assignment := &runnercontract.ProviderLockAssignment{Mode: "readonly", Level: "workspace", LockFileSHA256: sum([]byte("expected"))}
	h.api.artifacts.ProviderLock = assignment
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{}
	p := linuxMutation{
		supervisor: &LinuxSupervisor{config: LinuxSupervisorConfig{WorkRoot: root}, store: store},
		reserve:    retention.Reservation{Backing: backing.Backing},
		artifacts:  h.api.artifacts,
	}
	job := Job{ID: h.api.artifacts.JobID, lock: &providerLockCheck{assignment: assignment}}
	job.cache = newCacheUse(h.client, "", h.api.artifacts.Cache, "", false, nil)
	fetch := func(_ context.Context, _ runnercontract.BlobRef, _, dest string, _ int64) error {
		return os.WriteFile(dest, []byte("plan"), 0o600)
	}
	err = p.prepareFiles(t.Context(), job, fetch, uuid.New(), uint32(os.Getuid()), uint32(os.Getgid())) //nolint:gosec // G115: ids of this process
	if err == nil || !strings.Contains(err.Error(), "differs from the committed") {
		t.Fatalf("preparing guarded apply: %v", err)
	}
	if p.cache.source != "registry" || len(p.cache.include) == 0 || p.cache.mirror == filepath.Join(p.data, "providers") {
		t.Fatalf("guarded apply omitted the cached provider: %+v", p.cache)
	}
	path := filepath.Join(p.cache.mirror, lockTestSource, "terraform-provider-test_1.0.0_"+platform()+".zip")
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestGuardedProviderLockEnvironment(t *testing.T) {
	dir := t.TempDir()
	cfg, _ := lockOverride(t, dir)
	t.Setenv("TF_CLI_CONFIG_FILE", cfg)
	t.Setenv("TF_PLUGIN_CACHE_DIR", t.TempDir())
	t.Setenv("TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE", "true")
	p := linuxMutation{dir: dir, data: filepath.Join(dir, "data"), artifacts: runnercontract.TofuArtifacts{ProviderLock: &runnercontract.ProviderLockAssignment{Mode: "readonly"}}}
	env, secrets, vault, err := p.engineEnvironment(t.Context(), nil, uint32(os.Getuid()), uint32(os.Getgid())) //nolint:gosec // G115: ids of this process
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	defer func() { _ = secrets.Shred() }()
	for _, kv := range env {
		if strings.HasPrefix(kv, "TF_PLUGIN_CACHE") {
			t.Fatal(kv)
		}
		if path, ok := strings.CutPrefix(kv, "TF_CLI_CONFIG_FILE="); ok {
			body, err := os.ReadFile(path) //nolint:gosec // G304: a file under the test's own directory
			if err != nil || path == cfg || !strings.Contains(string(body), "direct") || strings.Contains(string(body), "dev_overrides") {
				t.Fatalf("guarded configuration %s, %v", body, err)
			}
			return
		}
	}
	t.Fatal("guarded apply did not select the platform CLI configuration")
}

// The guarded apply needs the fixture's delegated cgroup and policy.
func TestProviderLockEngineGuarded(t *testing.T) {
	root, profile := os.Getenv("TEST_RETENTION_ROOT"), os.Getenv("TEST_RETENTION_PROFILE")
	if root == "" || profile == "" {
		if os.Getenv("STACKWEAVER_TEST_TOFU_REQUIRED") == "1" {
			t.Fatal("guarded apply requires TEST_RETENTION_ROOT and TEST_RETENTION_PROFILE")
		}
		t.Skip("requires the isolated installed retention fixture")
	}
	group, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || !bytes.HasPrefix(group, []byte("0::/")) {
		t.Fatalf("reading the delegated service cgroup: %v", err)
	}
	cgroup := filepath.Join("/sys/fs/cgroup", strings.TrimSpace(string(group[3:])))
	policy := retention.LinuxPolicy{
		RevisionFile: os.Getenv("TEST_RETENTION_POLICY_REVISION"),
		Supervisor:   profile + "-supervisor", SupervisorSHA256: os.Getenv("TEST_RETENTION_SUPERVISOR_SHA256"),
		Engine: profile + "-engine", EngineSHA256: os.Getenv("TEST_RETENTION_ENGINE_SHA256"),
		Descendant: profile + "-descendant", DescendantSHA256: os.Getenv("TEST_RETENTION_DESCENDANT_SHA256"),
	}
	const uid = 51498
	packages := lockEnginePackages(t)
	full, _ := lockTestFiles(t, packages)
	for _, source := range []string{"filesystem", "network"} {
		for name, lock := range map[string]string{
			"complete":          full,
			"several-platforms": strings.Replace(full, "hashes = [", "hashes = ["+strconv.Quote(foreignHash)+", ", 1),
		} {
			t.Run(source+"/"+name, func(t *testing.T) {
				h := lockEngine(t, source, packages)
				artifacts := &h.api.artifacts
				artifacts.ConfigTarball = lockConfig(t, lock)
				artifacts.ProviderLock = &runnercontract.ProviderLockAssignment{Mode: "readonly", Level: "workspace", LockFileSHA256: sum([]byte(lock))}
				if res := h.execute(t, "plan"); res.Status != "completed" {
					t.Fatal(res.Err)
				}
				lockTestApply(h)
				engine, err := filepath.Abs(os.Getenv("STACKWEAVER_TEST_TOFU"))
				if err != nil {
					t.Fatal(err)
				}
				scopeName := "state-" + uuid.NewString()
				scope, err := retention.OpenLinuxScope(retention.LinuxScopeConfig{
					DelegatedCgroup: cgroup, Scope: scopeName, Policy: policy,
					EnginePath: engine, EngineSHA256: h.api.planEngine, EngineUID: uid, EngineGID: uid,
				})
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					scope.Close()
					if err := os.Remove(filepath.Join(cgroup, scopeName)); err != nil { //nolint:gosec // G703: the test's own scope
						t.Error(err)
					}
				}()
				backing := lockBacking{retention.Backing{Handle: "fixture", KeyID: "test"}}
				store, err := retention.Open(filepath.Join(root, "vault"), backing, backing, retention.Budget{Scopes: 1, Bytes: 5 * retention.MaxSnapshotBytes})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = store.Close() }()
				work := filepath.Join(root, "work")
				hold := uuid.New()
				defer func() { _ = os.RemoveAll(filepath.Join(work, hold.String())) }() //nolint:gosec // G703: the test's own directory
				artifacts.MutationClaim = &runnercontract.MutationClaim{RunID: artifacts.JobID}
				p := linuxMutation{
					supervisor: &LinuxSupervisor{config: LinuxSupervisorConfig{WorkRoot: work}, store: store},
					reserve:    retention.Reservation{Backing: backing.Backing}, scope: scope, artifacts: *artifacts,
				}
				job := Job{ID: artifacts.JobID, lock: &providerLockCheck{assignment: artifacts.ProviderLock}}
				job.cache = newCacheUse(h.client, "", artifacts.Cache, "", false, nil)
				var marker string
				fetch := func(_ context.Context, _ runnercontract.BlobRef, _, dest string, _ int64) error {
					_, marker = lockOverride(t, filepath.Dir(dest))
					return os.WriteFile(dest, h.api.plan, 0o600)
				}
				if err := p.prepareFiles(t.Context(), job, fetch, hold, uid, uid); err != nil {
					t.Fatal(err)
				}
				obs := job.lock.observation
				digest := artifacts.ProviderLock.LockFileSHA256
				if obs.BeforeSHA256 != digest || obs.AfterSHA256 != digest || len(obs.Providers) != 1 || !obs.Providers[0].Installed || obs.Providers[0].Version != "1.0.0" {
					t.Fatalf("guarded observation %+v", obs)
				}
				env, secrets, vault, err := p.engineEnvironment(t.Context(), nil, uid, uid)
				if err != nil {
					t.Fatal(err)
				}
				defer vault.Close()
				defer func() { _ = secrets.Shred() }()
				args, _, _ := phaseArgs("apply", p.plan, "", nil)
				var output bytes.Buffer
				if err := scope.Run(t.Context(), p.dir, args, env, &output, &output); err != nil {
					t.Fatalf("applying the saved plan: %v\n%s", err, output.String())
				}
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Fatal("guarded apply used the working directory override")
				}
				if _, err := os.Stat(filepath.Join(p.dir, managedStateFile)); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}
