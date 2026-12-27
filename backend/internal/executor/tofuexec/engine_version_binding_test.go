// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/tofu"
)

func TestLinuxSupervisorChecksHandoutEngineVersion(t *testing.T) {
	const configured = "1.9.2"
	s := &LinuxSupervisor{config: LinuxSupervisorConfig{EngineVersion: configured}}
	// The intentionally unqualified executable stops Prepare at Ready once it accepts the handout.
	qualificationErr := s.Ready().Error()
	for _, version := range []string{configured, "1.9.4"} {
		t.Run(version, func(t *testing.T) {
			artifacts := &runnercontract.TofuArtifacts{
				TofuVersion: version,
				StateInput:  &runnercontract.PlanStateDescriptor{},
				Plan:        &runnercontract.PlanDescriptor{},
				MutationClaim: &runnercontract.MutationClaim{
					Driver: runnercontract.DriverInProcess,
					PublicationProfile: runnercontract.PublicationProfile{
						Name: runnercontract.PublicationStandard, Qualification: "test",
					},
				},
			}
			fetch := func(context.Context, runnercontract.BlobRef, string, string, int64) error {
				t.Fatal("the test supervisor must stop before fetching artifacts")
				return nil
			}
			_, err := s.Prepare(t.Context(), Job{ID: "run-version", RunType: "apply"}, artifacts, fetch)
			if version == configured {
				if err == nil || err.Error() != qualificationErr {
					t.Errorf("matching version reached %v, want the executable qualification check", err)
				}
			} else if !errors.Is(err, retention.ErrScopeUnavailable) {
				t.Errorf("different version reached %v, want a refusal before qualification", err)
			}
		})
	}
}

func TestDecidedVersionAppliesItsPlanWithTheRealEngine(t *testing.T) {
	binary := os.Getenv("STACKWEAVER_TEST_TOFU")
	if binary == "" {
		t.Skip("STACKWEAVER_TEST_TOFU names no OpenTofu binary")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	output, err := exec.CommandContext(t.Context(), binary, "version", "-json").Output() //nolint:gosec // G204: the engine test lane provides the binary
	if err != nil {
		t.Fatal(err)
	}
	var engine struct {
		Version string `json:"terraform_version"`
	}
	if err := json.Unmarshal(output, &engine); err != nil || tofu.ValidateVersion(engine.Version) != nil {
		t.Fatalf("reading the installed OpenTofu version: %s (%v)", output, err)
	}
	binDir := t.TempDir()
	if err := os.Symlink(binary, filepath.Join(binDir, "tofu")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	h := newTofuHarness(t, "run-engine-version")
	h.api.artifacts.TofuVersion = engine.Version
	h.api.artifacts.ConfigTarball = configFileTarball(t, "main.tf", "output \"value\" { value = \"saved-plan-output\" }\n")
	h.api.artifacts.StateInput = &runnercontract.PlanStateDescriptor{}
	// Require the locally supplied engine before execution so a missing binary cannot fetch a release.
	if found, ok := tofu.Baked(engine.Version); !ok {
		t.Fatalf("OpenTofu %s is unavailable locally", engine.Version)
	} else if digest, err := selectedEngineDigest(found); err != nil {
		t.Fatal(err)
	} else if want, err := selectedEngineDigest(binary); err != nil || digest != want {
		t.Fatalf("selected binary %q differs from %q (%v)", found, binary, err)
	}
	if result := h.execute(t, "plan"); result.Status != "completed" {
		t.Fatalf("planning with OpenTofu %s: %v\n%s", engine.Version, result.Err, result.Output)
	}
	binding := managedInvocationFingerprint(engine.Version)
	if len(h.api.plan) == 0 || h.api.planInvocation != binding || h.api.planEngine == "" {
		t.Fatal("the plan did not publish its engine binding")
	}
	digest := sha256.Sum256(h.api.plan)
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{
		Path: "/api/v2/runner/jobs/run-engine-version/plan", SizeBytes: int64(len(h.api.plan)),
		SHA256: hex.EncodeToString(digest[:]), EngineSHA256: h.api.planEngine,
		StateInput: h.api.artifacts.StateInput, InvocationSHA256: h.api.planInvocation,
	}
	h.api.outputs = nil
	if result := h.execute(t, "apply"); result.Status != "completed" {
		t.Fatalf("applying the saved plan with OpenTofu %s: %v\n%s", engine.Version, result.Err, result.Output)
	}
	if h.api.planGets != 1 || !strings.Contains(string(h.api.state), "saved-plan-output") {
		t.Errorf("apply downloaded the plan %d times and produced state %s", h.api.planGets, h.api.state)
	}
	if want := "OpenTofu " + engine.Version + " from the image"; firstLine(h) != want {
		t.Errorf("apply first line = %q, want %q", firstLine(h), want)
	}
}
