// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package driver is where a launcher places an executor (#933, D4): in its own process, in a
// container on a Docker or Podman socket, or in a Kubernetes pod. Every placement implements one
// interface, and the launcher asks a driver what it isolates rather than assuming it. A new
// placement (Nomad, ECS, Firecracker) is a new package and a new RUNNER_DRIVER value, nothing else.
package driver

import (
	"context"
	"errors"
	"io"
	"net/url"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// Driver names, the RUNNER_DRIVER values.
const (
	NameInProcess  = runnercontract.DriverInProcess
	NameContainer  = runnercontract.DriverContainer
	NameKubernetes = runnercontract.DriverKubernetes
)

// Labels every placement carries, so a restarted launcher finds its own placements and any
// launcher of a pool can find the placements of one that went away (D3).
const (
	LabelManaged = "sh.stackweaver.managed"
	LabelPool    = "sh.stackweaver.pool"
	LabelRunner  = "sh.stackweaver.runner"
	LabelJob     = "sh.stackweaver.job"
	LabelAttempt = "sh.stackweaver.attempt"
	LabelKind    = "sh.stackweaver.kind"
	LabelRunType = "sh.stackweaver.run-type"
)

// Capabilities is what a driver can promise. The pool page prints them, and the launcher refuses a
// pool setting a driver cannot honour (limits marked required, a sandboxed runtime).
type Capabilities struct {
	EnforcesLimits     bool
	IsolatesNetwork    bool
	IsolatesFilesystem bool
	SupportsReattach   bool
	SupportsRuntime    bool
}

// Resources are a placement's requests and limits. Class names a resource class a resolver may
// later map to a node pool or a runtime (future-proofing scenario 7); drivers ignore what they
// cannot apply and say so in Placement.Applied.
type Resources struct {
	CPURequest    string
	CPULimit      string
	MemoryRequest string
	MemoryLimit   string
	// EphemeralStorageRequest and EphemeralStorageLimit are applied by the Kubernetes driver only;
	// the limit also bounds each of the pod's scratch volumes.
	EphemeralStorageRequest string
	EphemeralStorageLimit   string
	// Required refuses a placement whose limits the driver cannot enforce.
	Required bool
	Class    string
}

// Identity is a job's identity binding: its mechanism (aws-irsa, aws-pod-identity,
// azure-workload-identity, gcp-workload-identity) and the ServiceAccount it runs as, with the
// mechanism's annotations; PerJob clones that account for each job (D8, AC43).
type Identity struct {
	Mechanism      string
	ServiceAccount string
	Annotations    map[string]string
	PerJob         bool
}

// Mount is a host directory or volume made visible to the job.
type Mount struct {
	Source   string
	Target   string
	ReadOnly bool
}

// CacheMountPath is where a job reads its pool's node-local cache (#933, D7, decision 19),
// mounted read-only; the executor finds it through STACKWEAVER_CACHE_DIR.
const CacheMountPath = "/var/cache/stackweaver"

// CacheMount is the launcher's node-local copy of the job's pool's part of its organization's cache.
type CacheMount struct {
	// Dir is the pool's directory on the launcher's filesystem: what the in-process driver
	// hands the executor, and the container driver's bind source when Volume is empty.
	Dir string
	// Volume is the launcher's named volume holding every pool's directory; the container driver
	// mounts its Subpath, so a job sees its pool's entries and no other.
	Volume  string
	Subpath string
}

// PullPolicy is when a driver pulls a job image before placing it (one-launcher spec, A3, OD18).
// The zero value keeps each driver's behaviour before the policy existed: the container driver
// pulls an image only when it is missing, and the Kubernetes driver leaves the pod's
// imagePullPolicy to the cluster's default.
type PullPolicy string

// The pull policies RUNNER_JOB_IMAGE_PULL names.
const (
	// PullAlways pulls the job image on every placement, so a moved tag runs its current image.
	PullAlways PullPolicy = "always"
	// PullMissing pulls only an image the engine or node does not hold.
	PullMissing PullPolicy = "missing"
	// PullNever runs only an image already present and fails the placement otherwise.
	PullNever PullPolicy = "never"
)

// RunImagePull is the policy a job's run image is pulled with. A hosted launcher's engine or node is
// shared by the organizations it serves, and a run image there may be private to one of them, so it
// is pulled on every job, with the job's own credential, whatever the launcher's policy says about
// an image that is already present. Never stays never: a launcher that pulls nothing holds only the
// images its operator put there, which is how an install without registry access runs. A launcher
// of an agent pool serves one organization and keeps its policy.
func RunImagePull(policy PullPolicy, hosted bool) PullPolicy {
	if hosted && policy != PullNever {
		return PullAlways
	}
	return policy
}

// runImageRefusal is what a job is told when its run image could not be pulled. Where a hosted
// launcher pulls it although its policy would have used the engine's copy, the reason says so, and
// how an engine without registry access is set up.
func runImageRefusal(image string, hosted bool, policy PullPolicy) string {
	reason := "the run image " + image + " could not be pulled; check its name, its registry and the registry credential"
	if RunImagePull(policy, hosted) != policy {
		reason += ". A hosted launcher pulls a run image with the job's own credential before every job, also when its engine holds a copy, so the image must be in a registry the launcher can reach. An install whose engine has no registry access sets RUNNER_JOB_IMAGE_PULL=never and loads its images onto the engine itself"
	}
	return reason
}

// platformImageRefusal is the reason of a job whose platform image could not be pulled: the
// operator chose the image, so the reader of a run can only name it.
func platformImageRefusal(image string) string {
	return "the default image " + image + " could not be pulled; its operator checks that this launcher reaches its registry"
}

// RegistryAuth is a registry credential a pull is made with, which never reaches the job: a run
// image's, which the launcher fetched for the pull, or the launcher's own (RegistryCredentials).
type RegistryAuth struct {
	Registry string
	Username string
	Password string //nolint:gosec // G117: the registry credential the pull needs
	// IdentityToken is a Docker config identitytoken, which the engine exchanges for a token.
	IdentityToken string //nolint:gosec // G117: the registry credential the pull needs
}

// Request is everything a driver needs to place one executor.
type Request struct {
	JobID   string
	Attempt int
	// Kind is the engine: "tofu" or "ansible".
	Kind    string
	RunType string
	// Image is the job image and Digest its resolved digest, when known.
	Image  string
	Digest string
	// RunImage says Image is the job's own choice, also when it names the launcher's job image: its
	// failures are then the job's, not the launcher's.
	RunImage bool
	// PlatformImage says Image is one the platform chose for this job, a preparation's default image
	// (D3): it follows the job images' pull policy and credential, and its failures are the job's.
	PlatformImage bool
	// Toolchain is the pinned reference of the image whose tool runtime is placed read-only beside
	// Image; empty for none.
	Toolchain string
	// Command is the executor's command line inside the image; drivers that run no image ignore it.
	Command []string
	// Env is the executor's whole environment (launcher.ExecutorEnv), carrying the job token.
	Env         []string
	Mounts      []Mount
	NetworkMode string
	Labels      map[string]string
	Resources   Resources
	// KeepFailedFor keeps a failed job's container or pod for inspection this long (the pool's
	// keep_failed_jobs_for); zero removes it at once.
	KeepFailedFor time.Duration
	// Identity is the identity binding the job runs with (D8), on drivers that place pods; nil
	// is the platform identity.
	Identity *Identity
	// Runtime is a sandboxed runtime name (runsc, kata) on drivers that support one.
	Runtime string
	// Cache is the node-local read-only cache to mount, nil for none.
	Cache *CacheMount
	// CacheRemoteExhausted carries the launcher result to an in-process executor.
	CacheRemoteExhausted bool
	// PullAuth is the registry credential the job's image is pulled with, nil for none (#933, D6).
	PullAuth *RegistryAuth
	// ReportImagePull receives pull progress notices while Place waits on the engine.
	ReportImagePull func(models.ImagePull)
	// PullSecret is the pool's long-lived pull Secret for the image's registry (#933, D8): a pod
	// names it instead of a per-job Secret. A driver that cannot use one pulls with PullAuth.
	PullSecret string
	// Server, RunnerID and Token are the invocation again, for a driver that calls the executor in
	// memory rather than through Env (in-process), so the token never enters an environment.
	Server   string
	RunnerID string
	Token    string
}

// Placement is a placed executor.
type Placement struct {
	pull *pullObservation
	// podUID binds Kubernetes status to the original pod, whose name can be reused.
	podUID string
	// ID is the container id or pod name; empty in-process.
	ID     string
	Node   string
	Labels map[string]string
	// Applied says which of the requested limits the driver enforced, for the job's events.
	Applied []string
	// Ended is set by List for a placement that has already stopped, such as a container that died
	// while its launcher was down.
	Ended bool
	// CanStart is set by List on an Ended placement whose executor can still start, such as a pod
	// past its pull timeout whose registry can recover. It takes a stop to end it.
	CanStart bool
	// Canceled is set by the launcher on a placement it stopped because its job was canceled. A
	// cancel is not a failure, so Remove deletes the placement whatever keep_failed_jobs_for says,
	// and the container or pod is gone within the cancel's ten seconds (AC12).
	Canceled bool
}

// RestoreImagePull restores the last reason for a recovered pod before its status is read.
func (p *Placement) RestoreImagePull(pull models.ImagePull) {
	if pull.Image != "" {
		p.pull.observe(pull)
	}
}

// Exit is how a placement ended.
type Exit struct {
	// Code is the executor's exit code: 0 completed, 1 failed, 2 unreported, 3 stopped (executor.ExitCode).
	Code int
	// Reason is the driver's word for an abnormal end (OOMKilled, Evicted), empty otherwise.
	Reason string
	// ImagePull is the safe reason when a registry error kept the job from starting.
	ImagePull models.ImagePull
	// NeverRan is a placement the cluster never started and that is gone: its job can be placed again.
	NeverRan bool
	// Confirmed says that nothing of the placement runs any more. An end without it is the driver's best
	// answer, as when a pod's node was lost.
	Confirmed bool
}

// ErrNotFound is returned for a placement that no longer exists.
var ErrNotFound = errors.New("placement not found")

// UnavailableError is a placement failure of the driver's engine or cluster rather than of the job:
// the same job can be placed by another launcher, or by this one later. A failure the job itself
// causes, such as a run image that cannot be pulled, is never one, because the launcher stops
// asking for work after it and no job may bring that about.
type UnavailableError struct {
	Err error
	// MayRun is set when the last step of a placement got no answer, so the executor may have started
	// after all: the job must not be given to another launcher.
	MayRun bool
}

func (e *UnavailableError) Error() string { return e.Err.Error() }
func (e *UnavailableError) Unwrap() error { return e.Err }

// JobError is a placement failure the job's own settings cause, such as its run image. A driver returns it
// only before it made anything that could run, because its launcher reports such a job as never started.
// Public is
// what its organization may read anywhere; Err can carry the engine's own words.
type JobError struct {
	Public string
	Err    error
}

func (e *JobError) Error() string { return e.Err.Error() }
func (e *JobError) Unwrap() error { return e.Err }

// unavailableIf wraps err as an UnavailableError when is holds for it.
func unavailableIf(err error, is func(error) bool) error {
	if err == nil || !is(err) {
		return err
	}
	return &UnavailableError{Err: err}
}

// unreachable reports whether err is a request that got no answer from the engine or cluster API.
func unreachable(err error) bool {
	var ue *url.Error
	return errors.As(err, &ue) && !errors.Is(err, context.Canceled)
}

// ErrStopUnconfirmed is returned when an executor may still be running.
var ErrStopUnconfirmed = errors.New("job stop could not be confirmed")

// Driver places executors.
// ImageDigester is a driver that learns a placement's image digest only once the placement runs:
// the Kubernetes driver, whose kubelet pulls the image (#933, D4, AC77). ImageDigest answers ""
// until the digest is known.
type ImageDigester interface {
	ImageDigest(ctx context.Context, p Placement) (string, error)
}

// AcceptGate is implemented by a driver that can hold new jobs back: while Accepting reports false
// the launcher offers no capacity. The in-process driver does while processes an ended job left
// running wait to be stopped (#1426).
type AcceptGate interface {
	Accepting() bool
}

// StopProver is implemented by a driver whose Kill returns without an error, and whose Wait returns
// ErrNotFound, only once nothing of the placement runs any more. Kubernetes answers a stop when it has accepted it, so its driver does not.
type StopProver interface {
	KillProvesEnd()
}

// Driver places executors.
type Driver interface {
	Name() string
	Capabilities() Capabilities
	// Ping reports whether the driver can place now: its socket or API answers.
	Ping(ctx context.Context) error
	Place(ctx context.Context, req Request) (Placement, error)
	// Wait blocks until the placement ends or ctx ends.
	Wait(ctx context.Context, p Placement) (Exit, error)
	// Kill stops a placement; grace is how long the executor gets to report before it is killed.
	Kill(ctx context.Context, p Placement, grace time.Duration) error
	// Remove deletes a placement that has ended, unless it failed on a pool that keeps failures
	// (keep_failed_jobs_for) and was not canceled.
	Remove(ctx context.Context, p Placement) error
	// List returns the placements carrying every label in selector, running or ended.
	List(ctx context.Context, selector map[string]string) ([]Placement, error)
	// Logs returns a placement's own log, the executor's lines.
	Logs(ctx context.Context, p Placement) (io.ReadCloser, error)
}
