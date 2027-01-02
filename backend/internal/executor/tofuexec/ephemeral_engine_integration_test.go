// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration && linux

package tofuexec

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/tofu"
)

func engineHarness(t *testing.T, config string) *tofuHarness {
	t.Helper()
	bin := os.Getenv("STACKWEAVER_TEST_TOFU")
	if bin == "" && os.Getenv("STACKWEAVER_REQUIRE_TOFU") == "" {
		t.Skip("use make test-tofu-engine with STACKWEAVER_TEST_TOFU")
	}
	if bin == "" {
		t.Fatal("STACKWEAVER_TEST_TOFU must name the OpenTofu binary")
	}
	bin, err := filepath.Abs(bin)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmd := exec.CommandContext(t.Context(), bin, "version", "-json")
	cmd.Env = []string{"HOME=" + dir}
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var version struct {
		Version string `json:"terraform_version"`
	}
	if err := json.Unmarshal(raw, &version); err != nil || version.Version == "" {
		t.Fatalf("engine version %q: %v", raw, err)
	}
	t.Setenv("HOME", t.TempDir())
	if _, present := os.LookupEnv("TF_VAR_credential"); present {
		t.Fatal("remove TF_VAR_credential before running this test")
	}
	t.Cleanup(tofu.SetInstallDir(dir))
	if err := tofu.ValidateVersion(version.Version); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bin, tofu.VersionedPath(version.Version)); err != nil {
		t.Fatal(err)
	}
	return startTofuHarness(t, runnercontract.TofuArtifacts{
		JobID: "run-engine", ContractVersion: runnercontract.Version, TofuVersion: version.Version,
		ConfigTarball: configFileTarball(t, "main.tf", config),
	})
}

func executeEngine(t *testing.T, h *tofuHarness, phase string) Result {
	t.Helper()
	return Execute(t.Context(), h.client, Job{ID: h.api.artifacts.JobID, RunType: phase}, Options{Console: io.Discard})
}

func enginePlan(t *testing.T, h *tofuHarness, phase string) {
	t.Helper()
	a := &h.api.artifacts
	a.Plan = nil
	a.StateInput = &runnercontract.PlanStateDescriptor{}
	if len(h.api.state) > 0 {
		a.StateJSON = base64.StdEncoding.EncodeToString(h.api.state)
		a.StateInput.VersionID = "sv-engine"
		a.StateInput.SHA256 = sum(h.api.state)
		a.StateInput.SizeBytes = int64(len(h.api.state))
	}
	h.api.plan, h.api.planModules = nil, nil
	h.api.outputs = nil
	h.api.checkpointKey = nil
	if res := executeEngine(t, h, phase); res.Status != "completed" || len(h.api.plan) == 0 {
		t.Fatalf("%s: %+v %s", phase, res, runLog(h))
	}
	a.Plan = &runnercontract.PlanDescriptor{Path: "/api/v2/runner/jobs/run-engine/plan", SizeBytes: int64(len(h.api.plan)), SHA256: sum(h.api.plan), StateInput: a.StateInput, InvocationSHA256: h.api.planInvocation, EngineSHA256: h.api.planEngine}
	if modules := h.api.planModules; len(modules) != 0 {
		a.Plan.Modules = &runnercontract.BlobRef{
			Path: "/api/v2/runner/jobs/run-engine/plan-modules", SizeBytes: int64(len(modules)), SHA256: sum(modules),
		}
	}
}

func checkEngineState(t *testing.T, raw []byte, present bool) {
	t.Helper()
	var state struct{ Resources []struct{ Type, Name string } }
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if present && len(state.Resources) == 1 && state.Resources[0].Type == "terraform_data" && state.Resources[0].Name == "sample" {
		return
	}
	if !present && len(state.Resources) == 0 {
		return
	}
	t.Fatalf("resources = %+v, want sample present = %t", state.Resources, present)
}

const ephemeralConfig = `
variable "credential" {
 type = string
 ephemeral = true
}
variable "ordinary" { type = string }
resource "terraform_data" "sample" {
 input = var.ordinary
 provisioner "local-exec" {
  command = "test \"$TOKEN\" = current"
  environment = { TOKEN = var.credential }
 }
}
`

func TestGuardedEngineCheckpoint(t *testing.T) {
	h := newTofuHarness(t, "run-engine")
	h.api.artifacts.ConfigTarball = configFileTarball(t, "main.tf", ephemeralConfig)
	h.prepare(t)
	enginePlan(t, h, "plan")
	guardedEngineApply(t, h, "apply")
	if !strings.Contains(string(h.api.state), `"serial":2`) {
		t.Fatalf("uploaded state = %s", h.api.state)
	}
}

func TestEphemeralEngine(t *testing.T) {
	for _, path := range []string{"ordinary", "guarded"} {
		t.Run(path, func(t *testing.T) {
			h := engineHarness(t, ephemeralConfig)
			for _, suffix := range []string{"", "-destroy"} {
				h.api.artifacts.Variables = map[string]string{"credential": "planned", "ordinary": "saved"}
				enginePlan(t, h, "plan"+suffix)
				h.api.artifacts.Variables["credential"] = "current"
				h.api.state = nil
				if path == "guarded" {
					guardedEngineApply(t, h, "apply"+suffix)
				} else if res := executeEngine(t, h, "apply"+suffix); res.Status != "completed" {
					t.Fatalf("apply: %+v %s", res, runLog(h))
				}
				checkEngineState(t, h.api.state, suffix == "")
			}
		})
	}
	t.Run("removed", func(t *testing.T) {
		h := engineHarness(t, ephemeralConfig)
		h.api.artifacts.Variables = map[string]string{"credential": "planned", "ordinary": "saved"}
		enginePlan(t, h, "plan")
		h.api.outputs = nil
		delete(h.api.artifacts.Variables, "credential")
		if res := executeEngine(t, h, "apply"); res.Status != "failed" || !strings.Contains(runLog(h), "credential") {
			t.Fatalf("apply: %+v %s", res, runLog(h))
		}
	})
	t.Run("invalid plan", func(t *testing.T) {
		h := engineHarness(t, ephemeralConfig+"output \"bad\" { value = var.undeclared }")
		h.api.artifacts.Variables = map[string]string{"credential": "planned", "ordinary": "saved"}
		if res := executeEngine(t, h, "plan"); res.Status != "failed" || len(h.api.plan) != 0 || !strings.Contains(runLog(h), "undeclared") {
			t.Fatalf("plan: %+v %s", res, runLog(h))
		}
	})
}

// Only the kernel process boundary is simulated. The supervisor prepares the
// files, executes the admitted mutation, retains the state and signs the upload.
type engineScope struct {
	binary string
	record string
}

func (s engineScope) Init(ctx context.Context, dir string, env []string, readonly bool, out, stderr io.Writer) error {
	args := []string{"init", "-no-color", "-input=false", "-reconfigure", "-get=false"}
	if readonly {
		args = append(args, "-lockfile=readonly")
	}
	return s.Run(ctx, dir, args, env, out, stderr)
}

func (s engineScope) Show(ctx context.Context, dir, plan string, env []string, out, stderr io.Writer) error {
	return s.Run(ctx, dir, []string{"show", "-json", plan}, env, out, stderr)
}

func (s engineScope) Run(ctx context.Context, dir string, args, env []string, out, stderr io.Writer) error {
	if s.record != "" {
		env = append(env, "STUB_RECORD="+s.record)
	}
	cmd := exec.CommandContext(ctx, s.binary, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, out, stderr
	return cmd.Run()
}

func (engineScope) Isolate(context.Context) error { return nil }
func (engineScope) Close()                        {}

type engineVolume struct{}

func (engineVolume) Verify(context.Context, string) (retention.Backing, error) {
	return retention.Backing{Handle: "temporary", KeyID: "fixture"}, nil
}

func (engineVolume) AcknowledgeReservation(context.Context, retention.Reservation) error {
	return nil
}

type engineSupervisor struct {
	*linuxMutation
}

func (s engineSupervisor) Prepare(ctx context.Context, job Job, artifacts *runnercontract.TofuArtifacts, fetch FetchMutationArtifact) (PreparedMutation, error) {
	s.artifacts = *artifacts
	if err := s.prepareFiles(ctx, job, fetch, s.reserve.ID, s.uid, s.gid); err != nil {
		return nil, err
	}
	if err := s.signPreparation(); err != nil {
		return nil, err
	}
	var err error
	s.work, err = os.OpenRoot(s.dir)
	return s.linuxMutation, err
}

func guardedEngineApply(t *testing.T, h *tofuHarness, phase string) {
	t.Helper()
	api := h.api
	a := &api.artifacts
	bin, ok := tofu.Installed(a.TofuVersion)
	if !ok {
		t.Fatal("missing test engine")
	}
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(t.TempDir(), "retention-")
	if err != nil {
		t.Fatal(err)
	}
	store, err := retention.Open(root, engineVolume{}, engineVolume{}, retention.Budget{Scopes: 1, Bytes: 5 * retention.MaxSnapshotBytes})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	placement := retention.Placement{
		HoldID: uuid.New(), WorkspaceID: "ws-engine", RunID: a.JobID,
		OrganizationID: uuid.New(), PoolID: uuid.New(), LauncherID: uuid.New(),
		Original: runnercontract.MutationPlacement{
			Attempt: 1, Driver: runnercontract.DriverInProcess,
			PlacementID: "fixture", RuntimeIdentity: `{"boot_id":"test","scope_id":"test"}`,
		},
	}
	reserve, err := store.Reserve(t.Context(), placement, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	profile := runnercontract.PublicationProfile{Name: runnercontract.PublicationStandard, Qualification: "fixture"}
	deadline := time.Now().Add(time.Minute)
	proof := runnercontract.MutationPreparation{
		HoldID: reserve.ID.String(), RunID: a.JobID, RunType: phase, Attempt: 1,
		PlanSHA256: a.Plan.SHA256, InvocationSHA256: a.Plan.InvocationSHA256, State: *a.StateInput,
		PublicationProfile: profile.Name, PublicationQualification: profile.Qualification,
		ExecutionDeadline: deadline, ReportDeadline: deadline.Add(time.Minute),
		RuntimeIdentity: placement.Original.RuntimeIdentity,
	}
	p := &linuxMutation{
		supervisor: &LinuxSupervisor{store: store, config: LinuxSupervisorConfig{WorkRoot: t.TempDir(), Signer: signer, StopBudget: time.Minute}},
		scope:      engineScope{binary: bin, record: h.record}, reserve: reserve, proof: proof, uid: uint32(os.Getuid()), gid: uint32(os.Getgid()),
	}
	a.MutationClaim = &runnercontract.MutationClaim{
		RunID: a.JobID, RunType: phase, Attempt: 1, PublicationProfile: profile,
		ExecutionDeadline: proof.ExecutionDeadline, ReportDeadline: proof.ReportDeadline,
	}
	a.Variables, a.EnvironmentVars = nil, nil
	api.checkpointKey, api.checkpointUploaded, api.state = pub, false, nil
	res := Execute(t.Context(), h.client, Job{ID: a.JobID, RunType: phase}, Options{MutationSupervisor: engineSupervisor{p}})
	a.MutationClaim = nil
	if res.Status != "completed" {
		t.Fatalf("guarded %s: %+v", phase, res)
	}
	if !api.checkpointUploaded {
		t.Fatal("guarded apply did not upload a signed state checkpoint")
	}
}
