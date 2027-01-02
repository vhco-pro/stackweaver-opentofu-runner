// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/identity"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/tofu"
)

type LinuxSupervisorConfig struct {
	WorkRoot        string
	DelegatedCgroup string
	Engine          string
	EngineVersion   string
	EngineSHA256    string
	FirstEngineUID  uint32
	FirstEngineGID  uint32
	Policy          retention.LinuxPolicy
	AuthorityID     string
	Signer          ed25519.PrivateKey
	DisposalKey     ed25519.PublicKey
	RunbookVersion  string
	StopBudget      time.Duration
	OCI             *OCIRecoveryPlacement
}

// OCIRecoveryPlacement is provisioned by the installation for one original
// outer runtime. The mounted work and retained paths are exclusive to it.
type OCIRecoveryPlacement struct {
	Driver      string
	ContainerID string
	Scope       retention.OCIScopeConfig
	PodName     string
	PodUID      string
	NodeUID     string
}

type LinuxSupervisor struct {
	config LinuxSupervisorConfig
	store  *retention.Store
}

func NewLinuxSupervisor(config LinuxSupervisorConfig, store *retention.Store) (*LinuxSupervisor, error) {
	if store == nil || !filepath.IsAbs(config.WorkRoot) || !filepath.IsAbs(config.DelegatedCgroup) ||
		config.EngineVersion == "" || config.FirstEngineUID == 0 || config.FirstEngineGID == 0 ||
		config.AuthorityID == "" || len(config.Signer) != ed25519.PrivateKeySize || len(config.DisposalKey) != ed25519.PublicKeySize ||
		config.RunbookVersion == "" || config.StopBudget <= 0 {
		return nil, retention.ErrScopeUnavailable
	}
	supervisor := &LinuxSupervisor{config: config, store: store}
	if err := supervisor.Ready(); err != nil {
		return nil, err
	}
	return supervisor, nil
}

func (s *LinuxSupervisor) Ready() error {
	if !tofu.QualifiedEmergencyJSON(s.config.EngineVersion, s.config.EngineSHA256) {
		return errors.New("the installed OpenTofu build has no matching emergency renderer qualification")
	}
	if placement := s.config.OCI; placement != nil {
		if !validContainerIdentity(placement.ContainerID) ||
			!placement.validPlacement() ||
			s.config.Engine != placement.Scope.EnginePath || s.config.EngineSHA256 != placement.Scope.EngineSHA256 {
			return retention.ErrScopeUnavailable
		}
		return placement.Scope.Policy.Verify()
	}
	return retention.VerifyLinuxPreparation(s.config.Policy, s.config.Engine, s.config.EngineSHA256)
}

func (p OCIRecoveryPlacement) validPlacement() bool {
	if p.Driver == runnercontract.DriverKubernetes || (p.Driver == runnercontract.DriverInProcess && p.PodName != "") {
		pod, podErr := uuid.Parse(p.PodUID)
		node, nodeErr := uuid.Parse(p.NodeUID)
		return p.PodName != "" && podErr == nil && nodeErr == nil && pod != uuid.Nil && node != uuid.Nil
	}
	return (p.Driver == runnercontract.DriverContainer || p.Driver == runnercontract.DriverInProcess) &&
		p.PodName == "" && p.PodUID == "" && p.NodeUID == ""
}

func validContainerIdentity(id string) bool {
	raw, err := hex.DecodeString(id)
	return err == nil && len(raw) == sha256.Size
}

func (s *LinuxSupervisor) Placement(ctx context.Context, jobID string, attempt int, placementID string) (runnercontract.MutationPlacement, error) {
	record, err := s.store.Placement(ctx, jobID, attempt, placementID)
	return record.Placement.Original, err
}

func (s *LinuxSupervisor) Isolation(ctx context.Context, placementID string, holdID string) (runnercontract.MutationIsolationRequest, error) {
	id, err := uuid.Parse(holdID)
	if err != nil {
		return runnercontract.MutationIsolationRequest{}, err
	}
	record, err := s.store.Reservation(ctx, id)
	if err != nil {
		return runnercontract.MutationIsolationRequest{}, err
	}
	placement := record.Placement
	original := placement.Original
	identity, ok := runnercontract.ParseMutationRuntimeIdentity(original.Driver, original.RuntimeIdentity)
	if !ok || original.PlacementID != placementID {
		return runnercontract.MutationIsolationRequest{}, retention.ErrIsolationUnconfirmed
	}
	if err := s.verifyOriginalScope(record, identity); err != nil {
		return runnercontract.MutationIsolationRequest{}, err
	}
	evidence := runnercontract.MutationIsolationEvidence{
		MutationPlacement: original, EvidenceID: uuid.NewString(), HoldID: holdID,
		WorkspaceID: placement.WorkspaceID, OrganizationID: placement.OrganizationID.String(), PoolID: placement.PoolID.String(),
		LauncherID: placement.LauncherID.String(), RunID: placement.RunID, Observation: runnercontract.IsolationCgroupEmpty, ObservedAt: time.Now().UTC(),
	}
	wire, err := json.Marshal(evidence)
	if err != nil {
		return runnercontract.MutationIsolationRequest{}, err
	}
	return runnercontract.MutationIsolationRequest{
		AuthorityID: s.config.AuthorityID, Evidence: wire,
		Signature: ed25519.Sign(s.config.Signer, append([]byte(runnercontract.MutationIsolationDomain), wire...)),
	}, nil
}

func (s *LinuxSupervisor) verifyOriginalScope(res retention.Reservation, identity runnercontract.MutationRuntimeIdentity) error {
	placement := res.Placement.Original
	if oci := s.config.OCI; oci != nil {
		if placement.Driver != oci.Driver || identity.ContainerID != oci.ContainerID ||
			identity.PodUID != oci.PodUID || identity.NodeID != oci.NodeUID ||
			identity.ScopeID != filepath.Base(oci.Scope.DelegatedGroup) || identity.BootID != oci.Scope.OriginalBoot {
			return retention.ErrIsolationUnconfirmed
		}
		group := oci.Scope.DelegatedGroup
		return retention.VerifyOriginalLinuxScope(filepath.Dir(group), filepath.Base(group), identity.BootID)
	}
	if placement.Driver != runnercontract.DriverInProcess || identity.ScopeID != "state-"+res.ID.String() {
		return retention.ErrIsolationUnconfirmed
	}
	return retention.VerifyOriginalLinuxScope(s.config.DelegatedCgroup, identity.ScopeID, identity.BootID)
}

func (s *LinuxSupervisor) Dispose(ctx context.Context, request retention.SignedDisposalAuthorization) (retention.DisposalReceipt, error) {
	var exact runnercontract.MutationRuntimeIdentity
	verify := func(res retention.Reservation) error {
		placement := res.Placement.Original
		identity, ok := runnercontract.ParseMutationRuntimeIdentity(placement.Driver, placement.RuntimeIdentity)
		if !ok {
			return retention.ErrIsolationUnconfirmed
		}
		exact = identity
		return s.verifyOriginalScope(res, identity)
	}
	cleanup := func(res retention.Reservation) error { return s.removeWork(ctx, res) }
	result, err := s.store.Dispose(ctx, request, s.config.DisposalKey, verify, cleanup)
	if err == nil && exact.ScopeID != "" && s.config.OCI == nil {
		_ = os.Remove(filepath.Join(s.config.DelegatedCgroup, exact.ScopeID))
	}
	return result, err
}

// removeWork removes everything a guarded apply left below the work root.
func (s *LinuxSupervisor) removeWork(ctx context.Context, res retention.Reservation) error {
	if err := s.store.VerifyBacking(ctx, res, s.config.WorkRoot); err != nil {
		return err
	}
	root, err := os.OpenRoot(s.config.WorkRoot)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return errors.Join(root.RemoveAll(res.ID.String()), root.RemoveAll(engineTempName(res.ID)))
}

type mutationScope interface {
	Init(context.Context, string, []string, bool, io.Writer, io.Writer) error
	// Show writes the saved plan as JSON. It comes before Run, which ends the scope's use.
	Show(ctx context.Context, dir, plan string, environment []string, stdout, stderr io.Writer) error
	Run(context.Context, string, []string, []string, io.Writer, io.Writer) error
	Isolate(context.Context) error
	Close()
}

type linuxMutation struct {
	supervisor *LinuxSupervisor
	scope      mutationScope
	cache      cacheUse
	reserve    retention.Reservation
	proof      runnercontract.MutationPreparation
	request    runnercontract.MutationAdmissionRequest
	dir        string
	work       *os.Root
	data       string
	temp       string // the engine's TMPDIR, empty where it uses /tmp
	plan       string
	artifacts  runnercontract.TofuArtifacts
	mask       *outputmask.Mask
	applyTFC   map[string]string
	uid        uint32
	gid        uint32
}

func (s *LinuxSupervisor) Prepare(ctx context.Context, job Job, artifacts *runnercontract.TofuArtifacts, fetch FetchMutationArtifact) (PreparedMutation, error) {
	claim, input, plan := artifacts.MutationClaim, artifacts.StateInput, artifacts.Plan
	if claim == nil || input == nil || plan == nil || fetch == nil || !s.isOriginalDriver(claim) ||
		!claim.PublicationProfile.Valid() || input.SizeBytes > claim.PublicationProfile.DecodedLimit() ||
		artifacts.TofuVersion != s.config.EngineVersion {
		return nil, retention.ErrScopeUnavailable
	}
	if err := s.Ready(); err != nil {
		return nil, err
	}
	ids, err := parsePlacementIDs(claim)
	if err != nil {
		return nil, err
	}
	holdID := uuid.NewSHA1(ids[2], []byte(job.ID+":"+strconv.Itoa(claim.Attempt)+":"+claim.ReporterID))
	boot, err := retention.LinuxBootID()
	if err != nil {
		return nil, err
	}
	identity := runnercontract.MutationRuntimeIdentity{BootID: boot, ScopeID: "state-" + holdID.String()}
	if oci := s.config.OCI; oci != nil {
		if oci.Scope.OriginalBoot != boot {
			return nil, retention.ErrIsolationUnconfirmed
		}
		identity.ScopeID, identity.ContainerID = filepath.Base(oci.Scope.DelegatedGroup), oci.ContainerID
		identity.PodUID, identity.NodeID = oci.PodUID, oci.NodeUID
	}
	binding, err := json.Marshal(identity)
	if err != nil {
		return nil, err
	}
	placement := retention.Placement{
		HoldID: holdID, WorkspaceID: claim.WorkspaceID, RunID: claim.RunID, OrganizationID: ids[0], PoolID: ids[1], LauncherID: ids[2],
		Original: runnercontract.MutationPlacement{Attempt: claim.Attempt, Driver: claim.Driver, PlacementID: claim.PlacementID, RuntimeIdentity: string(binding)},
	}
	reservation, err := s.store.Reserve(ctx, placement, s.config.RunbookVersion)
	if err != nil {
		return nil, err
	}
	if reservation.Slot < 0 || reservation.Slot >= 1024 {
		return nil, retention.ErrScopeUnavailable
	}
	slot := uint32(reservation.Slot)
	uid := s.config.FirstEngineUID + slot
	gid := s.config.FirstEngineGID + slot
	if uid < s.config.FirstEngineUID || gid < s.config.FirstEngineGID {
		return nil, retention.ErrScopeUnavailable
	}
	scope, err := s.openProcessScope(identity.ScopeID, uid, gid)
	if err != nil {
		return nil, err
	}
	if scope.BootID() != boot {
		scope.Close()
		return nil, retention.ErrIsolationUnconfirmed
	}
	p := &linuxMutation{supervisor: s, scope: scope, reserve: reservation, artifacts: *artifacts, uid: uid, gid: gid, mask: job.mask}
	p.proof = runnercontract.MutationPreparation{
		HoldID: holdID.String(), OrganizationID: claim.OrganizationID, PoolID: claim.PoolID, LauncherID: claim.LauncherID,
		ReporterID: claim.ReporterID, WorkspaceID: claim.WorkspaceID, RunID: claim.RunID, Attempt: claim.Attempt, RunType: claim.RunType,
		Driver: claim.Driver, PlacementID: claim.PlacementID, RuntimeIdentity: string(binding), PlanSHA256: plan.SHA256,
		State: *input, InvocationSHA256: managedInvocationFingerprint(artifacts.TofuVersion), EngineSHA256: s.config.EngineSHA256,
		PublicationProfile: claim.PublicationProfile.Name, PublicationQualification: claim.PublicationProfile.Qualification,
		RecoveryReservationID: reservation.ID.String(), ExecutionDeadline: claim.ExecutionDeadline, ReportDeadline: claim.ReportDeadline,
	}
	if err := p.prepareFiles(ctx, job, fetch, holdID, uid, gid); err != nil {
		scope.Close()
		return nil, err
	}
	if err := p.signPreparation(); err != nil {
		scope.Close()
		return nil, err
	}
	p.work, err = os.OpenRoot(p.dir)
	if err != nil {
		scope.Close()
		return nil, err
	}
	return p, nil
}

func (p *linuxMutation) signPreparation() error {
	s := p.supervisor
	wire, err := json.Marshal(p.proof)
	if err != nil {
		return err
	}
	p.request = runnercontract.MutationAdmissionRequest{
		AuthorityID: s.config.AuthorityID, Preparation: wire,
		Signature: ed25519.Sign(s.config.Signer, append([]byte(runnercontract.MutationPreparationDomain), wire...)),
	}
	return nil
}

func (p *linuxMutation) applyArguments(secrets *executor.SecretDir, receipt runnercontract.MutationAdmissionReceipt) ([]string, error) {
	path, err := writeTFVars(secrets, &runnercontract.TofuArtifacts{
		Variables: receipt.Variables, VariablesHCL: receipt.VariablesHCL, RunVariableKeys: receipt.RunVariableKeys,
	})
	if err != nil {
		return nil, err
	}
	if path != "" {
		if err := os.Chown(path, int(p.uid), int(p.gid)); err != nil {
			return nil, fmt.Errorf("granting the engine access to its variable file: %w", err)
		}
	}
	args, _, _ := phaseArgs(p.proof.RunType, p.plan, path, nil)
	return append([]string{args[0], "-json"}, args[1:]...), nil
}

// plannedVariableFile reads the plan inside the engine's own boundary, after admission, because an
// encrypted plan can need the admitted environment.
func (p *linuxMutation) plannedVariableFile(ctx context.Context, secrets *executor.SecretDir, environment []string) (string, error) {
	version := p.artifacts.TofuVersion
	if !comparesPlannedVariables(version) {
		return "", nil
	}
	shown := planJSONBuffer{limit: models.MaxPrivatePlanJSONBytes}
	if err := p.scope.Show(ctx, p.dir, p.plan, environment, &shown, io.Discard); err != nil {
		logger.Warnf("Reading the saved plan before its guarded apply: %v", err)
		return "", nil
	}
	path, err := writePlannedVariables(secrets, version, shown.content.Bytes())
	if err != nil || path == "" {
		return "", err
	}
	if err := os.Chown(path, int(p.uid), int(p.gid)); err != nil {
		return "", fmt.Errorf("granting the engine access to the planned variables: %w", err)
	}
	return path, nil
}

func (s *LinuxSupervisor) isOriginalDriver(claim *runnercontract.MutationClaim) bool {
	if oci := s.config.OCI; oci != nil {
		if oci.Driver == runnercontract.DriverKubernetes {
			return claim.Driver == oci.Driver && claim.PlacementID == oci.PodName
		}
		return oci.Driver == claim.Driver && (oci.Driver == runnercontract.DriverInProcess || claim.PlacementID == oci.ContainerID ||
			(len(claim.PlacementID) == 12 && strings.HasPrefix(oci.ContainerID, claim.PlacementID)))
	}
	return claim.Driver == runnercontract.DriverInProcess
}

func (s *LinuxSupervisor) openProcessScope(scopeName string, uid, gid uint32) (*retention.LinuxScope, error) {
	if oci := s.config.OCI; oci != nil {
		if int64(uid) != int64(os.Geteuid()) || int64(gid) != int64(os.Getegid()) {
			return nil, retention.ErrScopeUnavailable
		}
		return retention.OpenOCIScope(oci.Scope)
	}
	return retention.OpenLinuxScope(retention.LinuxScopeConfig{
		DelegatedCgroup: s.config.DelegatedCgroup, Scope: scopeName, EnginePath: s.config.Engine, EngineSHA256: s.config.EngineSHA256,
		EngineUID: uid, EngineGID: gid, Policy: s.config.Policy,
	})
}

func parsePlacementIDs(claim *runnercontract.MutationClaim) ([3]uuid.UUID, error) {
	var ids [3]uuid.UUID
	for index, value := range []string{claim.OrganizationID, claim.PoolID, claim.LauncherID} {
		parsed, err := uuid.Parse(value)
		if err != nil || parsed == uuid.Nil {
			return ids, retention.ErrScopeUnavailable
		}
		ids[index] = parsed
	}
	return ids, nil
}

func (p *linuxMutation) prepareFiles(ctx context.Context, job Job, fetch FetchMutationArtifact, holdID uuid.UUID, uid, gid uint32) error {
	const maxConfigBytes = 128 << 20
	artifacts := &p.artifacts
	working := filepath.Join(p.supervisor.config.WorkRoot, holdID.String())
	if err := os.Mkdir(working, 0o700); err != nil {
		return err
	}
	if err := p.supervisor.store.VerifyBacking(ctx, p.reserve, working); err != nil {
		return err
	}
	switch {
	case artifacts.ConfigTarballBlob != nil:
		ref := *artifacts.ConfigTarballBlob
		archive := filepath.Join(working, "configuration.tar.gz")
		if err := fetch(ctx, ref, "\""+ref.SHA256+"\"", archive, maxConfigBytes); err != nil {
			return err
		}
		raw, err := os.ReadFile(archive) //nolint:gosec // the bounded verified download went into the new private job directory
		if err != nil {
			return err
		}
		// Only unpacked configuration entries may serve as link targets.
		if err := os.Remove(archive); err != nil {
			return fmt.Errorf("removing the downloaded configuration tarball: %w", err)
		}
		if err := ExtractTarGz(raw, working); err != nil {
			return err
		}
	case artifacts.ConfigTarball != "":
		if base64.StdEncoding.DecodedLen(len(artifacts.ConfigTarball)) > maxConfigBytes {
			return retention.ErrScopeUnavailable
		}
		raw, err := base64.StdEncoding.DecodeString(artifacts.ConfigTarball)
		if err != nil {
			return err
		}
		if err := ExtractTarGz(raw, working); err != nil {
			return err
		}
	default:
		return errors.New("guarded execution requires the saved configuration")
	}
	p.dir = working
	if relative := artifacts.WorkingDirectory; relative != "" && relative != "." && relative != "/" {
		p.dir = filepath.Join(working, relative)
	}
	if err := p.prepareConfig(working); err != nil {
		return err
	}
	p.plan = filepath.Join(working, "stackweaver-saved-plan")
	plan := artifacts.Plan
	ref := runnercontract.BlobRef{Path: plan.Path, SizeBytes: plan.SizeBytes, SHA256: plan.SHA256}
	if err := fetch(ctx, ref, "\""+ref.SHA256+"\"", p.plan, maxSavedPlanBytes); err != nil {
		return err
	}
	if !job.lock.readonly() {
		restorePlanLockFile(p.plan, p.dir)
	}
	// The modules the plan phase installed, bound to this plan: guarded apply restores them and
	// fetches no module source, so it never needs a Git credential (#1384).
	if err := restorePlanModules(ctx, fetchPlanModules(fetch), plan.Modules, working, p.data); err != nil {
		return err
	}
	statePath := filepath.Join(p.dir, managedStateFile)
	if artifacts.StateBlob != nil {
		ref := *artifacts.StateBlob
		if err := fetch(ctx, ref, "\""+ref.SHA256+"\"", statePath, artifacts.MutationClaim.PublicationProfile.DecodedLimit()); err != nil {
			return err
		}
	} else if artifacts.StateJSON != "" {
		state, err := base64.StdEncoding.DecodeString(artifacts.StateJSON)
		if err != nil {
			return err
		}
		if err := os.WriteFile(statePath, state, 0o600); err != nil {
			return err
		}
	}
	if err := verifyPlanningStateFile(artifacts.StateInput, p.dir); err != nil {
		return err
	}
	if job.cache != nil {
		// The guarded engine needs the mirror for both init and apply. Keep it
		// under the fresh data directory, away from paths supplied by the run.
		p.cache = *job.cache
		p.cache.scratch = filepath.Join(p.data, "cache")
		p.cache.placeProviders(ctx)
	}
	if err := giveEngineScope(working, uid, gid); err != nil {
		return err
	}
	if err := p.prepareTemp(holdID, uid, gid); err != nil {
		return err
	}
	// Init uses the original registry settings under the same kernel boundary.
	// Provider mutation variables only arrive in the first-start receipt.
	environment, secrets, vault, err := p.engineEnvironment(ctx, artifacts.GeneratedTFCEnvironment, uid, gid)
	if err != nil {
		return err
	}
	defer func() { _ = secrets.Shred() }()
	defer vault.Close() //nolint:contextcheck // the revocation outlives a canceled run
	if err := job.lock.before(p.dir, p.plan); err != nil {
		return err
	}
	initErr := p.scope.Init(ctx, p.dir, environment, job.lock.readonly(), io.Discard, io.Discard)
	if err := job.lock.after(p.dir, p.data, &p.cache, initErr); err != nil {
		return fmt.Errorf("initializing confined OpenTofu configuration: %w", err)
	}
	if err := verifyInitializedBackend(p.data); err != nil {
		return err
	}
	if plan.InvocationSHA256 != managedInvocationFingerprint(artifacts.TofuVersion) || job.ID != artifacts.MutationClaim.RunID {
		return retention.ErrScopeUnavailable
	}
	return nil
}

// engineTempName names the temporary folder of a hold below the work root. It is short, because a
// provider opens a Unix socket there and the kernel limits such a path to 107 bytes.
func engineTempName(holdID uuid.UUID) string {
	return "t-" + base64.RawURLEncoding.EncodeToString(holdID[:])
}

// prepareTemp makes the engine's own temporary folder. The AppArmor profiles refuse /tmp to the engine
// and its providers. It lies beside the configuration, not in it, so that a run that packs its own
// folder does not meet provider sockets. The SELinux policy lets a provider only read the work root:
// there the engine keeps the /tmp of its container.
func (p *linuxMutation) prepareTemp(holdID uuid.UUID, uid, gid uint32) error {
	if oci := p.supervisor.config.OCI; oci != nil && oci.Scope.Policy.SELinuxContext != "" {
		return nil
	}
	temp := filepath.Join(p.supervisor.config.WorkRoot, engineTempName(holdID))
	if err := os.Mkdir(temp, 0o700); err != nil {
		return fmt.Errorf("creating the engine's temporary folder: %w", err)
	}
	if err := os.Chown(temp, int(uid), int(gid)); err != nil {
		return fmt.Errorf("granting the engine access to its temporary folder: %w", err)
	}
	p.temp = temp
	return nil
}

func (p *linuxMutation) prepareConfig(root string) error {
	var err error
	p.data, err = prepareManagedTofuDirectory(root, p.dir, nil)
	if err != nil {
		return err
	}
	// Select inputs before handing the working directory to the engine for init.
	p.proof.EphemeralVariables, err = ephemeralVariables(p.dir)
	if err != nil {
		return err
	}
	p.applyTFC, err = applyTFCEnvironment(p.dir, p.artifacts.GeneratedTFCEnvironment, p.proof.EphemeralVariables)
	return err
}

func giveEngineScope(path string, uid, gid uint32) error {
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return fs.WalkDir(root.FS(), ".", func(name string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return retention.ErrScopeUnavailable
		}
		file, err := root.Open(name)
		if err != nil {
			return err
		}
		return errors.Join(file.Chown(int(uid), int(gid)), file.Close()) //nolint:gosec // ownership is updated on the descriptor opened within the protected root
	})
}

func (p *linuxMutation) engineEnvironment(ctx context.Context, variables map[string]string, uid, gid uint32) ([]string, *executor.SecretDir, *identity.VaultSession, error) {
	if err := validateWorkspaceEngineEnvironment(variables); err != nil {
		return nil, nil, nil, err
	}
	secrets, err := executor.NewSecretDir(p.dir)
	if err != nil {
		return nil, nil, nil, err
	}
	artifacts := p.artifacts
	artifacts.GeneratedTFCEnvironment = nil
	artifacts.EnvironmentVars = maps.Clone(variables)
	env, vault, err := runVars(ctx, &artifacts, secrets, &p.cache)
	if err != nil {
		_ = secrets.Shred()
		return nil, nil, nil, err
	}
	if err := giveEngineScope(secrets.Dir(), uid, gid); err != nil {
		if warning := vault.Warning(); warning != "" {
			err = errors.Join(err, errors.New(warning))
		}
		vault.Close() //nolint:contextcheck // the revocation outlives a canceled run
		_ = secrets.Shred()
		return nil, nil, nil, err
	}
	env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
	env["HOME"] = p.dir
	if p.temp != "" {
		env["TMPDIR"] = p.temp
	}
	env["TF_DATA_DIR"], env["TF_WORKSPACE"] = p.data, "default"
	built := make([]string, 0, len(env))
	for _, name := range slices.Sorted(maps.Keys(env)) {
		built = append(built, name+"="+env[name])
	}
	return built, secrets, vault, nil
}

func (p *linuxMutation) AdmissionRequest() runnercontract.MutationAdmissionRequest {
	return p.request
}

func (p *linuxMutation) Close() {
	p.scope.Close()
	_ = p.work.Close()
}

func (p *linuxMutation) Execute(ctx context.Context, receipt runnercontract.MutationAdmissionReceipt) (Result, *RetainedMutationState) {
	fail := func(err error) (Result, *RetainedMutationState) {
		return Result{Status: "failed", ExitCode: 1, Err: err}, nil
	}
	if receipt.HoldID != p.proof.HoldID || !receipt.ExecutionDeadline.Equal(p.proof.ExecutionDeadline) {
		return fail(retention.ErrScopeUnavailable)
	}
	if err := verifyPlanningStateFile(p.artifacts.StateInput, p.dir); err != nil {
		return fail(err)
	}
	if err := p.supervisor.store.VerifyBacking(ctx, p.reserve, p.dir); err != nil {
		return fail(err)
	}
	if err := verifyInitializedBackend(p.data); err != nil {
		return fail(err)
	}
	actual, err := selectedEngineDigest(p.plan)
	if err != nil || actual != p.proof.PlanSHA256 {
		return fail(errors.New("saved plan changed before the confined apply"))
	}
	variables := make(map[string]string, len(p.applyTFC)+len(receipt.EnvironmentVars))
	maps.Copy(variables, p.applyTFC)
	maps.Copy(variables, receipt.EnvironmentVars)
	environment, secrets, vault, err := p.engineEnvironment(ctx, variables, p.uid, p.gid)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = secrets.Shred() }()
	defer vault.Close() //nolint:contextcheck // the revocation outlives a canceled run
	fail = func(err error) (Result, *RetainedMutationState) {
		return Result{Status: "failed", ExitCode: 1, Err: err, warning: vault.Warning()}, nil
	}
	if p.mask == nil {
		p.mask = newRunMask(&p.artifacts)
	}
	maskSensitiveValues(p.mask, receipt.SensitiveValues)
	maskEnvironment(p.mask, environment)
	args, err := p.applyArguments(secrets, receipt)
	if err != nil {
		return fail(err)
	}
	plannedFile, err := p.plannedVariableFile(ctx, secrets, environment)
	if err != nil {
		return fail(err)
	}
	args = withPlannedVariables(args, plannedFile)
	var diagnosticStdout, diagnosticStderr privateDiagnosticBuffer
	progress := make(mutationProgress)
	reader, stdout := io.Pipe()
	finished := make(chan error, 1)
	go func() {
		defer func() { _ = reader.Close() }()
		finished <- captureEmergencyOutput(reader, &diagnosticStdout, func(frame io.Reader) error {
			captureCtx, finish := context.WithTimeout(context.WithoutCancel(ctx), p.supervisor.config.StopBudget)
			defer finish()
			_, err := p.supervisor.store.CaptureEmergencyFrame(captureCtx, p.reserve, frame)
			return err
		}, progress.observe)
	}()
	runErr := p.scope.Run(ctx, p.dir, args, environment, stdout, &diagnosticStderr)
	_ = stdout.Close()
	frameErr := <-finished
	captureCtx, finish := context.WithTimeout(context.WithoutCancel(ctx), p.supervisor.config.StopBudget)
	defer finish()
	private := diagnosticExcerpt(p.mask, diagnosticStdout, diagnosticStderr)
	verifiedProgress := progress.signed(receipt, p.proof, p.supervisor.config.Signer)
	var diagnosticErr error
	for _, stream := range []struct {
		kind retention.SnapshotKind
		data []byte
	}{{retention.DiagnosticStdout, diagnosticStdout.data}, {retention.DiagnosticStderr, diagnosticStderr.data}} {
		if len(stream.data) > 0 {
			_, err := p.supervisor.store.Capture(captureCtx, p.reserve, stream.kind, bytes.NewReader(stream.data))
			diagnosticErr = errors.Join(diagnosticErr, err)
		}
	}
	finishResult := func(result Result) (Result, *RetainedMutationState) {
		result.privateDiagnostics = private
		result.mutationProgress = verifiedProgress
		result.warning = vault.Warning()
		return result, nil
	}
	if err := p.scope.Isolate(captureCtx); err != nil {
		return finishResult(Result{Status: "failed", ExitCode: 1, Err: errors.Join(runErr, err)})
	}
	normal, err := p.capture(captureCtx, retention.Normal, managedStateFile)
	_, _ = p.capture(captureCtx, retention.Backup, managedStateFile+".backup")
	_, _ = p.capture(captureCtx, retention.EmergencyFile, managedEmergencyFile)
	if runErr != nil || err != nil || frameErr != nil || diagnosticErr != nil {
		return finishResult(Result{Status: "failed", ExitCode: 1, Err: errors.Join(runErr, err, frameErr, diagnosticErr)})
	}
	var raw limitedStateBuffer
	raw.limit = p.artifacts.MutationClaim.PublicationProfile.DecodedLimit()
	if err := p.supervisor.store.CopyVerified(captureCtx, p.reserve, normal, &raw); err != nil {
		return fail(err)
	}
	checkpoint := runnercontract.StateCheckpoint{
		HoldID: receipt.HoldID, RunID: p.proof.RunID, Attempt: p.proof.Attempt, PreparationSHA256: receipt.PreparationSHA256,
		RuntimeIdentity: p.proof.RuntimeIdentity, SHA256: normal.SHA256, SizeBytes: normal.SizeBytes,
		CheckpointID: "final-" + p.reserve.ID.String(), CompletedAt: normal.CapturedAt,
	}
	wire, err := json.Marshal(checkpoint)
	if err != nil {
		return fail(err)
	}
	return Result{Status: "completed", privateDiagnostics: private, mutationProgress: verifiedProgress, warning: vault.Warning()}, &RetainedMutationState{Bytes: raw.bytes, Checkpoint: runnercontract.SignedStateCheckpoint{
		Evidence: wire, Signature: ed25519.Sign(p.supervisor.config.Signer, append([]byte(runnercontract.StateCheckpointDomain), wire...)),
	}}
}

func (p *linuxMutation) capture(ctx context.Context, kind retention.SnapshotKind, name string) (retention.Snapshot, error) {
	incomplete := func(err error) (retention.Snapshot, error) {
		return retention.Snapshot{}, errors.Join(retention.ErrIncompleteSnapshot, err, p.supervisor.store.MarkIncomplete(ctx, p.reserve, kind))
	}
	info, err := p.work.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return incomplete(err)
	}
	file, err := p.work.Open(name)
	if err != nil {
		return incomplete(err)
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return incomplete(err)
	}
	return p.supervisor.store.Capture(ctx, p.reserve, kind, file)
}

type limitedStateBuffer struct {
	limit int64
	bytes []byte
}

func (b *limitedStateBuffer) Write(data []byte) (int, error) {
	if int64(len(data)) > b.limit-int64(len(b.bytes)) {
		return 0, errors.New("retained state exceeds the admitted publication profile")
	}
	b.bytes = append(b.bytes, data...)
	return len(data), nil
}
