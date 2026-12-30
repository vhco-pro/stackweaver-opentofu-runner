// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// ExecutorMountPath is where an injected executor is mounted in a custom image (D4).
const ExecutorMountPath = "/stackweaver"

// Container places each executor in a fresh container through the Docker Engine API, on a Docker
// or a Podman socket (D4). Every job container is hardened: never privileged, all capabilities
// dropped, no-new-privileges, the engine's default seccomp profile, a read-only root filesystem
// with a writable /tmp, no socket and no host path beyond the mounts the launcher names, and a
// non-root user unless the pool allows root (AC71).
type Container struct {
	// Socket is the engine's unix socket.
	Socket string
	// JobImages maps each engine ("tofu", "ansible") to its job image (one-launcher spec, A3): a
	// job naming no image runs its engine's, and a custom run image gets the executor copied out
	// of it.
	JobImages map[string]string
	// ExecutorPath is the executor binary inside the job images, for a request that carries no
	// Command; the driver runs `<ExecutorPath> executor` there and injects a copy of it into any
	// other image.
	ExecutorPath string
	// JobImagePull is when a job's image and the job image its executor is copied from are pulled
	// (RUNNER_JOB_IMAGE_PULL); the zero value pulls only a missing image. The firewall writer's
	// image is pulled only when missing, whatever it says (OD28).
	JobImagePull PullPolicy
	// Hosted says the launcher serves hosted capacity, where the engine is shared by the
	// organizations it serves: a run image is then pulled as RunImagePull says.
	Hosted bool
	// Auth is the launcher's own registry credential (RUNNER_DOCKER_CONFIG): the job images, the
	// job image an executor is copied from and the firewall writer's image are pulled with it, and
	// a job's run image never is (one-launcher spec, A3, OD19).
	Auth RegistryCredentials
	// PullStallTimeout bounds how long a pull may go without progress from the engine before it is
	// given up as a registry that cannot be reached; zero means DefaultPullStallTimeout.
	PullStallTimeout time.Duration
	// Network is the jobs network (EnsureNetwork); empty means the engine's default bridge.
	Network string
	// User overrides the user for every job. With AllowRoot off, it must name a numeric non-root uid.
	User      string
	AllowRoot bool
	// Runtime is the engine runtime for job containers (runsc for gVisor, kata), container.runtime.
	Runtime string
	// KeepFailedFor is the keep window of a job whose pool sets none (RUNNER_KEEP_FAILED_FOR); a
	// job's own window (Request.KeepFailedFor) wins. It keeps a failed job's container this long;
	// Reap removes it afterwards.
	KeepFailedFor time.Duration
	// ExtraHosts are host:ip entries for every job container (host.docker.internal:host-gateway
	// for an API reached through the host).
	ExtraHosts []string
	// HostIdentity is the launcher's host-identity network mode (D5): jobs may reach the node's
	// metadata service, so the jobs network leaves it open and the executor's guard is off.
	HostIdentity bool
	Recovery     ContainerRecovery

	e *engine
	// fw is what EnsureNetwork wrote to the host firewall; nil where it wrote nothing.
	fw *jobsFirewall
	// waitBackoff is the first pause between failed wait calls; zero means a second.
	waitBackoff time.Duration
	// toolchains keeps PruneToolchains away from a placement that uses one.
	toolchains sync.RWMutex
}

func (d *Container) engine() *engine {
	if d.e == nil {
		d.e = newEngine(d.Socket)
	}
	return d.e
}

// jobEnv is a job container's environment before the placement's own variables: the request's,
// the writable temporary home, the placement's report, and the network guard, which makes the
// executor refuse a network where a metadata address is reachable. A host-identity launcher leaves
// the guard out, because there the node's identity is what jobs are meant to reach (D5). The user
// guard makes the executor refuse to run as root, whatever uid the image maps its user to. The
// report carries the limits report and the placement's warnings, each a line the executor writes
// into the job's output before the job starts.
func (d *Container) jobEnv(req Request, applied, warnings []string) []string {
	env := append(append([]string{}, req.Env...), "HOME=/tmp", "TMPDIR=/tmp", "STACKWEAVER_PLACED=1")
	if !d.HostIdentity {
		env = append(env, "STACKWEAVER_NETWORK_GUARD=1")
	}
	// Set either way, so that a value in the image never counts.
	if d.AllowRoot {
		env = append(env, "STACKWEAVER_USER_GUARD=0")
	} else {
		env = append(env, "STACKWEAVER_USER_GUARD=1")
	}
	lines := appendNonEmpty(nil, LimitsReport(req.Resources, applied))
	lines = append(lines, warnings...)
	if len(lines) > 0 {
		// The executor prefixes the report's first line with "Stackweaver: "; the rest get it here.
		env = append(env, EnvLimitsReport+"="+strings.Join(lines, "\nStackweaver: "))
	}
	return env
}

func appendNonEmpty(list []string, s string) []string {
	if s != "" {
		return append(list, s)
	}
	return list
}

// Name is "container".
func (d *Container) Name() string { return NameContainer }

// Capabilities: a container isolates the filesystem and, on the jobs network, the network; limits
// are enforced where the engine can (cgroup v2), and a restarted launcher re-attaches.
func (d *Container) Capabilities() Capabilities {
	return Capabilities{EnforcesLimits: true, IsolatesNetwork: d.Network != "", IsolatesFilesystem: true, SupportsReattach: true, SupportsRuntime: true}
}

// Ping reports whether the engine answers.
func (d *Container) Ping(ctx context.Context) error { return d.engine().ping(ctx) }

// containerName is a job container's name: unique per attempt, so a retry never collides with a
// kept failed container of the attempt before.
func containerName(req Request) string {
	return "sw-job-" + sanitizeName(req.JobID) + "-" + strconv.Itoa(req.Attempt)
}

func sanitizeName(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		}
		return '-'
	}, s)
}

// Place creates and starts the job's container.
func (d *Container) Place(ctx context.Context, req Request) (Placement, error) {
	e := d.engine()
	jobImage, err := d.jobImage(req.Kind)
	if err != nil {
		return Placement{}, err
	}
	image := cmp.Or(req.Image, jobImage)
	ownImage := image == jobImage && !req.RunImage
	// Only an engine's default job image, and below the job image a run image's executor is
	// copied from, may run from the cache when the registry cannot be reached; a run image or an
	// execution environment never does (OD27).
	// The launcher's own credential pulls only the job images; a run image is pulled with its own
	// credential or none (OD19).
	var warnings []string
	auth := req.PullAuth
	if (image == jobImage || req.PlatformImage) && auth == nil {
		auth = d.Auth.For(image)
	}
	var warning string
	if ownImage || req.PlatformImage {
		warning, err = d.ensureImage(ctx, image, d.JobImagePull, auth, true, req.ReportImagePull)
	} else {
		warning, err = d.ensureRunImage(ctx, image, auth, image == jobImage, req.ReportImagePull)
	}
	if err != nil {
		// Without its engine's job image the launcher places no job of that engine. A run image, its
		// registry and its credential are the job's choice, also when it names the same image, so
		// their failure counts only when the engine is gone as well.
		if ownImage || d.Ping(ctx) != nil {
			return Placement{}, &UnavailableError{Err: err}
		}
		reason := runImageRefusal(image, d.Hosted, d.JobImagePull)
		if req.PlatformImage {
			reason = platformImageRefusal(image)
		}
		return Placement{}, &JobError{Public: reason, Err: err}
	}
	warnings = appendNonEmpty(warnings, warning)
	if image != jobImage {
		warning, err := d.ensureImage(ctx, jobImage, d.JobImagePull, d.Auth.For(jobImage), true, req.ReportImagePull)
		if err != nil {
			return Placement{}, &UnavailableError{Err: err}
		}
		warnings = appendNonEmpty(warnings, warning)
	}
	if req.Toolchain != "" {
		if image == jobImage {
			return Placement{}, errors.New("a toolchain is placed beside an image that is not the launcher's job image")
		}
		warning, err := d.ensureImage(ctx, req.Toolchain, d.JobImagePull, d.Auth.For(req.Toolchain), true, req.ReportImagePull)
		if err != nil {
			if d.Ping(ctx) != nil {
				return Placement{}, &UnavailableError{Err: err}
			}
			return Placement{}, &JobError{Public: platformImageRefusal(req.Toolchain), Err: err}
		}
		warnings = appendNonEmpty(warnings, warning)
		// Until the job's container names the toolchain volume, PruneToolchains leaves it.
		d.toolchains.RLock()
		defer d.toolchains.RUnlock()
	}
	user, err := d.jobUser(ctx, image, ownImage)
	if err != nil {
		return Placement{}, unavailableIf(err, engineFailed)
	}
	applied, nano, mem, err := d.limits(ctx, req.Resources)
	if err != nil {
		return Placement{}, unavailableIf(err, engineFailed)
	}

	tmpfs, err := tmpfsOptions(req.Resources.EphemeralStorageLimit)
	if err != nil {
		return Placement{}, err
	}
	if limit := req.Resources.EphemeralStorageLimit; limit != "" {
		applied = append(applied, "ephemeral-storage="+limit)
	}

	labels := maps.Clone(req.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	labels[LabelManaged] = "true"
	if keep := firstPositive(req.KeepFailedFor, d.KeepFailedFor); keep > 0 {
		labels[labelKeepFailedFor] = strconv.Itoa(int(keep.Seconds()))
	}
	pids := int64(4096)
	cfg := containerConfig{
		Image:  image,
		Env:    append(d.jobEnv(req, applied, warnings), d.placementEnv(ctx, image)...),
		Labels: labels,
		User:   user,
		HostConfig: hostConfig{
			Tmpfs:          map[string]string{"/tmp": tmpfs},
			LogConfig:      d.jobLogConfig(ctx),
			NetworkMode:    d.Network,
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			ReadonlyRootfs: true,
			NanoCPUs:       nano,
			Memory:         mem,
			PidsLimit:      &pids,
			Runtime:        firstNonEmpty(req.Runtime, d.Runtime),
			ExtraHosts:     d.ExtraHosts,
		},
	}
	for _, m := range req.Mounts {
		cfg.HostConfig.Mounts = append(cfg.HostConfig.Mounts, mountSpec{Type: "bind", Source: m.Source, Target: m.Target, ReadOnly: m.ReadOnly})
	}
	// The launcher's node-local cache, the job's organization's part only, read-only (decision 19).
	if c := req.Cache; c != nil {
		switch {
		case c.Volume != "" && c.Subpath != "":
			cfg.HostConfig.Mounts = append(cfg.HostConfig.Mounts, mountSpec{Type: "volume", Source: c.Volume, Target: CacheMountPath, ReadOnly: true, VolumeOptions: &volumeOptions{Subpath: c.Subpath}})
			cfg.Env = append(cfg.Env, "STACKWEAVER_CACHE_DIR="+CacheMountPath)
		case c.Dir != "" && !strings.Contains(c.Dir, ":"):
			cfg.HostConfig.Binds = append(cfg.HostConfig.Binds, cacheBind(c.Dir))
			cfg.Env = append(cfg.Env, "STACKWEAVER_CACHE_DIR="+CacheMountPath)
		case c.Dir != "":
			// A path a bind string cannot carry is mounted without the label.
			cfg.HostConfig.Mounts = append(cfg.HostConfig.Mounts, mountSpec{Type: "bind", Source: c.Dir, Target: CacheMountPath, ReadOnly: true})
			cfg.Env = append(cfg.Env, "STACKWEAVER_CACHE_DIR="+CacheMountPath)
		}
	}
	// The executor's volume goes with a placement that fails, wherever it fails.
	placed := false
	defer func() {
		if vol := labels[labelExecutorVolume]; vol != "" && !placed {
			_ = d.engine().removeVolume(context.WithoutCancel(ctx), vol)
		}
	}()
	command := d.executorCommand(req)
	var entry userEntry
	if image == jobImage {
		cfg.Entrypoint = command[:1]
		cfg.Cmd = command[1:]
	} else {
		// A custom image: the executor comes from its engine's job image through a per-job volume,
		// and the entrypoint is always the driver's, never the image's (D4).
		vol, err := d.injectExecutor(ctx, req, jobImage, command[0])
		if err != nil {
			return Placement{}, unavailableIf(err, engineFailed)
		}
		labels[labelExecutorVolume] = vol
		cfg.HostConfig.Mounts = append(cfg.HostConfig.Mounts, mountSpec{Type: "volume", Source: vol, Target: ExecutorMountPath, ReadOnly: true})
		cfg.Entrypoint = []string{ExecutorMountPath + "/stackweaver-executor"}
		cfg.Cmd = command[1:]
		if req.Toolchain != "" {
			toolchain, err := d.fillToolchain(ctx, req, vol)
			if err != nil {
				return Placement{}, unavailableIf(err, engineFailed)
			}
			cfg.HostConfig.Mounts = append(cfg.HostConfig.Mounts, mountSpec{Type: "volume", Source: toolchain, Target: runnercontract.ToolchainMountPath, ReadOnly: true})
			cfg.Env = append(cfg.Env, runnercontract.EnvToolchainDir+"="+runnercontract.ToolchainMountPath)
		}
		written, err := d.writeUserEntry(ctx, req, image, user, vol)
		switch {
		case err != nil && unreachable(err):
			return Placement{}, &UnavailableError{Err: err}
		case err != nil:
			// The job still runs, and is told so in its output.
			cfg.Env = withReportLine(cfg.Env, noUserEntryReport)
		default:
			entry = userEntry{volume: vol, image: written}
		}
	}

	// Last before the job's container, because the pulls and the copy can take minutes.
	if err := d.restoreFirewall(ctx); err != nil {
		return Placement{}, &UnavailableError{Err: err}
	}
	// Reserved after everything that can refuse the placement, because only a container releases it.
	var recoverySlot ContainerRecoverySlot
	if d.Recovery != nil && isContainerMutation(req) {
		recoverySlot, err = d.Recovery.Reserve(ctx, ContainerRecoveryRequest{JobID: req.JobID, Attempt: req.Attempt, Image: image, User: user})
		if err != nil {
			return Placement{}, err
		}
		if err := recoverySlot.apply(&cfg); err != nil {
			return Placement{}, err
		}
	}
	name := containerName(req)
	id, cfg, mounted, err := d.createWithUserEntry(ctx, name, cfg, entry)
	if err != nil {
		return Placement{}, unavailableIf(fmt.Errorf("creating the job container: %w", err), engineFailed)
	}
	if c := req.Cache; c != nil && c.Volume != "" && c.Subpath != "" {
		if id, err = d.confineCacheVolume(ctx, id, name, cfg, c); err != nil {
			return Placement{}, err
		}
	}
	err = e.start(ctx, id)
	if err != nil && mounted && !unreachable(err) {
		// An engine can take the passwd mount when the container is made and refuse it when the
		// container starts. A container that never started is made again without the file.
		if again, ok := d.recreateWithoutUserEntry(ctx, id, name, cfg); ok {
			id, err = again, e.start(ctx, again)
		}
	}
	if err != nil {
		_ = e.remove(context.WithoutCancel(ctx), id)
		err = fmt.Errorf("starting the job container: %w", err)
		// The engine answers 500 for a run image it cannot start as well. Whatever it answered, the
		// container may have run for a moment.
		if unreachable(err) || ownImage && engineFailed(err) {
			return Placement{}, &UnavailableError{Err: err, MayRun: true}
		}
		return Placement{}, err
	}
	placed = true
	if recoverySlot.ID != "" {
		if err := d.Recovery.Attach(ctx, recoverySlot.ID, id, req.Attempt); err != nil {
			// The guarded executor cannot start without the sealed placement
			// record. Retain the original identity for the controller.
			return Placement{ID: id, Labels: labels, Applied: applied}, nil
		}
	}
	return Placement{ID: id, Labels: labels, Applied: applied}, nil
}

// cacheBind binds dir read-only at the cache path with the shared container label: an engine that
// confines its containers with SELinux (rootless Podman, or a Docker daemon with SELinux on) keeps
// a bound directory's host label otherwise, which a job cannot read, and the shared label lets
// every job of the organization read it at once. An engine without SELinux ignores it.
func cacheBind(dir string) string { return dir + ":" + CacheMountPath + ":ro,z" }

// withoutCache is cfg with no cache mount and no STACKWEAVER_CACHE_DIR.
func withoutCache(cfg containerConfig) containerConfig {
	cfg.HostConfig.Mounts = slices.DeleteFunc(slices.Clone(cfg.HostConfig.Mounts), func(m mountSpec) bool { return m.Target == CacheMountPath })
	cfg.HostConfig.Binds = slices.DeleteFunc(slices.Clone(cfg.HostConfig.Binds), func(b string) bool { return strings.Contains(b, ":"+CacheMountPath+":") })
	cfg.Env = slices.DeleteFunc(slices.Clone(cfg.Env), func(kv string) bool { return strings.HasPrefix(kv, "STACKWEAVER_CACHE_DIR=") })
	return cfg
}

// confineCacheVolume makes sure the created container id sees only its organization's part of the
// cache volume, and returns the container to start. An engine that ignored the volume subpath
// would show the job every organization's cache, so such a container is never started. Podman's
// Docker-compatible API takes no subpath: there the organization's directory is bound read-only
// from the local volume's path on the engine's host, and the bind is checked the same way. When
// neither can be trusted, the job gets no cache mount and reads its entries through its blob route.
func (d *Container) confineCacheVolume(ctx context.Context, id, name string, cfg containerConfig, c *CacheMount) (string, error) {
	e := d.engine()
	if st, err := e.inspect(ctx, id); err == nil && st.subpathHonoured(CacheMountPath, c.Subpath) {
		return id, nil
	}
	_ = e.remove(context.WithoutCancel(ctx), id)
	bare := withoutCache(cfg)
	if dir, ok := e.volumeSubdir(ctx, c.Volume, c.Subpath); ok {
		bound := bare
		bound.HostConfig.Binds = append(slices.Clone(bare.HostConfig.Binds), cacheBind(dir))
		bound.Env = append(slices.Clone(bare.Env), "STACKWEAVER_CACHE_DIR="+CacheMountPath)
		id, err := e.create(ctx, name, bound)
		if err != nil {
			return "", fmt.Errorf("creating the job container: %w", err)
		}
		if st, err := e.inspect(ctx, id); err == nil && st.boundReadOnly(CacheMountPath, dir) {
			return id, nil
		}
		_ = e.remove(context.WithoutCancel(ctx), id)
	}
	id, err := e.create(ctx, name, bare)
	if err != nil {
		return "", fmt.Errorf("creating the job container: %w", err)
	}
	return id, nil
}

// placementEnv tells the job's executor the digest of its image and the host it runs on, which it
// reports as the job's placement (D4, AC77). A lookup that fails leaves the member out.
func (d *Container) placementEnv(ctx context.Context, image string) []string {
	e := d.engine()
	var env []string
	if digest, err := e.imageDigest(ctx, image); err == nil && digest != "" {
		env = append(env, "STACKWEAVER_IMAGE_DIGEST="+digest)
	}
	if info, err := e.info(ctx); err == nil && info.Name != "" {
		env = append(env, "STACKWEAVER_NODE_NAME="+info.Name)
	}
	return env
}

// labelKeepFailedFor carries a job container's keep_failed_jobs_for, in seconds, so Remove and Reap
// apply the window of the pool the job came from (AC25).
const labelKeepFailedFor = "sh.stackweaver.keep-failed-for"

// keepFailedFor is the keep window a job container was placed with.
func keepFailedFor(labels map[string]string) time.Duration {
	n, err := strconv.Atoi(labels[labelKeepFailedFor])
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

func firstPositive(ds ...time.Duration) time.Duration {
	for _, d := range ds {
		if d > 0 {
			return d
		}
	}
	return 0
}

// labelExecutorVolume names the per-job volume an injected executor lives in, so Remove deletes it.
const labelExecutorVolume = "sh.stackweaver.executor-volume"

// DefaultPullStallTimeout is how long a pull may go without progress when PullStallTimeout is
// unset.
const DefaultPullStallTimeout = 60 * time.Second

// ensureImage makes image present on the engine under policy: always pulls it, never refuses an
// absent one, and missing (or no policy) pulls only an absent one. With fallback, a pull that
// could not reach the registry runs the copy the engine already holds and returns a warning for
// the job (OD21); a refusal never falls back (OD27).
func (d *Container) ensureImage(ctx context.Context, image string, policy PullPolicy, auth *RegistryAuth, fallback bool, report func(models.ImagePull)) (warning string, err error) {
	e := d.engine()
	switch policy {
	case PullAlways:
	case PullNever:
		if !e.imageExists(ctx, image) {
			return "", fmt.Errorf("the job image %s is not on this engine, and the pull policy is never", image)
		}
		return "", nil
	case PullMissing:
		if e.imageExists(ctx, image) {
			return "", nil
		}
	default:
		if e.imageExists(ctx, image) {
			return "", nil
		}
	}
	var stalled func()
	reported := false
	if report != nil {
		stalled = func() {
			reported = true
			report(models.ImagePull{Image: reportedImage(image), Reason: "no pull progress"})
		}
	}
	err = e.pullBounded(ctx, image, auth, cmp.Or(d.PullStallTimeout, DefaultPullStallTimeout), stalled)
	if err != nil {
		if !fallback || !isTransportPullError(err) || !e.imageExists(ctx, image) {
			return "", pullingImageError(image, err)
		}
		warning = fmt.Sprintf("the registry could not be reached to pull %s; the job runs the copy cached on this host", image)
	}
	// pullBounded joins its notice before returning. Clear it before starting the next pull.
	if reported {
		report(models.ImagePull{})
	}
	return warning, nil
}

// ensureRunImage is ensureImage for a job's run image: with the policy RunImagePull gives, and with
// the copy cached on the host as a fallback only where the launcher's own policy still applies. A
// run image that a hosted launcher must pull never runs from a copy the engine holds.
func (d *Container) ensureRunImage(ctx context.Context, image string, auth *RegistryAuth, isJobImage bool, report func(models.ImagePull)) (warning string, err error) {
	policy := RunImagePull(d.JobImagePull, d.Hosted)
	return d.ensureImage(ctx, image, policy, auth, isJobImage && policy == d.JobImagePull, report)
}

// engineFailed reports whether err is the engine's failure: no answer, or a 5xx.
func engineFailed(err error) bool {
	var ae *APIError
	return unreachable(err) || errors.As(err, &ae) && ae.Code >= http.StatusInternalServerError
}

// jobImage is the job image of an engine.
func (d *Container) jobImage(kind string) (string, error) {
	image := d.JobImages[kind]
	if image == "" {
		return "", fmt.Errorf("this launcher has no job image for the %q engine", kind)
	}
	return image, nil
}

// executorCommand is the executor's command line in a job image: the request's, which the
// launcher sets per engine, else `<ExecutorPath> executor`.
func (d *Container) executorCommand(req Request) []string {
	if len(req.Command) > 0 {
		return req.Command
	}
	return []string{d.ExecutorPath, "executor"}
}

// injectExecutor copies the executor at path out of the job image source into a fresh volume.
func (d *Container) injectExecutor(ctx context.Context, req Request, source, path string) (string, error) {
	e := d.engine()
	copyLabels := map[string]string{LabelManaged: "true", labelRole: roleCopy}
	// A copy whose launcher stopped before removing it stays behind.
	removeStaleOneShots(ctx, e, copyLabels, staleOneShotAge)
	copyLabels[LabelJob] = req.JobID
	vol := containerName(req) + "-executor"
	if err := e.createVolume(ctx, vol, map[string]string{LabelManaged: "true", LabelJob: req.JobID}); err != nil {
		return "", fmt.Errorf("creating the stackweaver-executor volume: %w", err)
	}
	// The copy runs as root because a fresh volume belongs to root; it runs no user code and has
	// no network.
	id, err := e.create(ctx, containerName(req)+"-inject", containerConfig{
		Image:      source,
		Entrypoint: []string{"/bin/sh", "-c"},
		// The directory is for the user entry, which the job's own user writes (writeUserEntry).
		Cmd: []string{fmt.Sprintf("cp %s %s/stackweaver-executor && chmod 0555 %s/stackweaver-executor && mkdir -m 1777 %s/%s",
			path, ExecutorMountPath, ExecutorMountPath, ExecutorMountPath, userEntryDir)},
		User:        "0",
		Labels:      copyLabels,
		Healthcheck: noHealthcheck(),
		HostConfig: hostConfig{
			Mounts:      []mountSpec{{Type: "volume", Source: vol, Target: ExecutorMountPath}},
			NetworkMode: "none",
			CapDrop:     []string{"ALL"},
			SecurityOpt: []string{"no-new-privileges:true"},
		},
	})
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), stepRemoval)
		defer cancel()
		_ = e.removeVolume(cleanup, vol)
		return "", fmt.Errorf("creating the stackweaver-executor copy: %w", err)
	}
	code, err := 0, e.start(ctx, id)
	if err != nil {
		err = fmt.Errorf("starting the stackweaver-executor copy: %w", err)
	} else if code, err = e.wait(ctx, id); err != nil || code != 0 {
		err = fmt.Errorf("copying stackweaver-executor into the job image failed (exit %d): %w", code, err)
	}
	// The container goes first, because the engine keeps a volume that a container still names.
	_ = e.remove(context.WithoutCancel(ctx), id)
	if err != nil {
		_ = e.removeVolume(context.WithoutCancel(ctx), vol)
		return "", err
	}
	return vol, nil
}

// A job in a run image runs as a uid the image may have no passwd entry for: the image's entrypoint,
// where an execution environment adds one, never runs, and the root filesystem is read-only. OpenSSH
// refuses to start for such a uid (#1598). So the executor writes the image's passwd file with the
// job's user in it, from inside the image and as that user, into the executor's volume, and the job
// container gets that file read-only over /etc/passwd.
const (
	userEntryDir  = "user"
	userEntryFile = userEntryDir + "/passwd"
	passwdPath    = "/etc/passwd"
)

// userEntry is the passwd file of one job: the executor volume that holds it, and the ID of the
// image it was written in.
type userEntry struct {
	volume, image string
}

// writeUserEntry runs the executor's user-entry step in image as user, which leaves the passwd file
// for the job in the executor volume vol, and returns the ID of the image the step ran in. The step
// has no network, no capability and a read-only root, and the one program that runs in it is the
// executor: the entrypoint, the command and the working directory are the driver's, and the health
// check the image declares is switched off.
func (d *Container) writeUserEntry(ctx context.Context, req Request, image, user, vol string) (string, error) {
	e := d.engine()
	id, err := e.create(ctx, containerName(req)+"-user", containerConfig{
		Image:       image,
		Entrypoint:  []string{ExecutorMountPath + "/stackweaver-executor"},
		Cmd:         []string{"user-entry", ExecutorMountPath + "/" + userEntryFile},
		User:        user,
		WorkingDir:  "/",
		Healthcheck: noHealthcheck(),
		Labels:      map[string]string{LabelManaged: "true", labelRole: roleCopy, LabelJob: req.JobID},
		HostConfig: hostConfig{
			Mounts:         []mountSpec{{Type: "volume", Source: vol, Target: ExecutorMountPath}},
			NetworkMode:    "none",
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			ReadonlyRootfs: true,
			Runtime:        firstNonEmpty(req.Runtime, d.Runtime),
		},
	})
	if err != nil {
		return "", fmt.Errorf("creating the user entry step: %w", err)
	}
	defer func() { _ = d.removeStep(ctx, id) }()
	if err := e.start(ctx, id); err != nil {
		return "", fmt.Errorf("starting the user entry step: %w", err)
	}
	if code, err := e.wait(ctx, id); err != nil || code != 0 {
		return "", fmt.Errorf("writing the passwd entry of the job's user failed (exit %d): %w", code, err)
	}
	st, err := e.inspect(ctx, id)
	if err != nil || st.Image == "" {
		return "", fmt.Errorf("reading the image of the user entry step: %w", err)
	}
	return st.Image, nil
}

// stepRemoval bounds the removal of a container the driver made and does not keep.
const stepRemoval = 30 * time.Second

// removeStep removes a container the driver made and does not keep, also when ctx has ended, within
// stepRemoval.
func (d *Container) removeStep(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stepRemoval)
	defer cancel()
	return d.engine().remove(ctx, id)
}

// createWithUserEntry creates the job container with the passwd file of entry over /etc/passwd, and
// returns the configuration it was created from and whether the file is mounted. The file is a path
// inside the executor volume, which the engine resolves within that volume: it is never bound from
// a path on the engine's host. An engine that does not take such a mount exactly as asked (Podman's
// Docker-compatible API takes no volume subpath), and a container made from another revision of the
// image than the file was written in, which a tag that moved between the two gives, get the
// container without the file. A container that is not kept is removed before the next is made,
// because both have the same name; when it cannot be removed the placement fails.
func (d *Container) createWithUserEntry(ctx context.Context, name string, cfg containerConfig, entry userEntry) (string, containerConfig, bool, error) {
	e := d.engine()
	if entry.volume != "" {
		withFile := cfg
		withFile.HostConfig.Mounts = append(slices.Clone(cfg.HostConfig.Mounts),
			mountSpec{Type: "volume", Source: entry.volume, Target: passwdPath, ReadOnly: true, VolumeOptions: &volumeOptions{Subpath: userEntryFile}})
		if id, err := e.create(ctx, name, withFile); err == nil {
			st, err := e.inspect(ctx, id)
			if err == nil && st.subpathHonoured(passwdPath, userEntryFile) && st.Image == entry.image {
				return id, withFile, true, nil
			}
			if err := d.removeStep(ctx, id); err != nil {
				return "", cfg, false, fmt.Errorf("removing the job container made with a passwd file the engine did not mount as asked: %w", err)
			}
		}
	}
	if entry.volume != "" {
		cfg.Env = withReportLine(cfg.Env, noUserEntryReport)
	}
	id, err := e.create(ctx, name, cfg)
	return id, cfg, false, err
}

// noUserEntryReport is what a job in a run image is told when it runs without the passwd file the
// launcher writes for its user.
const noUserEntryReport = "this job runs with its image's own /etc/passwd: the file the launcher writes for the job's user could not be written or mounted. A user without an entry in it fails SSH connections, and a home directory it names may not be writable."

// withReportLine is env with line added to the report the executor writes into the job's output
// before the job starts.
func withReportLine(env []string, line string) []string {
	env = slices.Clone(env)
	for i, entry := range env {
		if strings.HasPrefix(entry, EnvLimitsReport+"=") {
			env[i] = entry + "\nStackweaver: " + line
			return env
		}
	}
	return append(env, EnvLimitsReport+"="+line)
}

// recreateWithoutUserEntry replaces the job container id, which failed to start with the passwd
// file mounted, by one without the file, when id never ran: a container that started, however
// briefly, is not started a second time.
func (d *Container) recreateWithoutUserEntry(ctx context.Context, id, name string, cfg containerConfig) (string, bool) {
	e := d.engine()
	st, err := e.inspect(ctx, id)
	if err != nil || st.State.Status != "created" || st.State.Running || st.State.Pid != 0 {
		return "", false
	}
	if err := d.removeStep(ctx, id); err != nil {
		return "", false
	}
	cfg.HostConfig.Mounts = slices.DeleteFunc(slices.Clone(cfg.HostConfig.Mounts), func(m mountSpec) bool { return m.Target == passwdPath })
	cfg.Env = withReportLine(cfg.Env, noUserEntryReport)
	again, err := e.create(ctx, name, cfg)
	if err != nil {
		return "", false
	}
	return again, true
}

// runImageUser is the default uid and gid for a job in a run image.
const runImageUser = "1001:1001"

// NonRootUser is user, "uid" or "uid:group", with its uid in plain decimal, or an error unless that
// uid is a number other than 0. A name proves nothing: the image's own passwd file maps it.
func NonRootUser(user string) (string, error) {
	uid, group, hasGroup := strings.Cut(strings.TrimSpace(user), ":")
	n, err := strconv.ParseUint(uid, 10, 31)
	if err != nil || n == 0 {
		return "", fmt.Errorf("%q is not a numeric non-root user", user)
	}
	out := strconv.FormatUint(n, 10)
	if hasGroup {
		out += ":" + group
	}
	return out, nil
}

// jobUser selects the configured override first. When AllowRoot is off, run images use
// runImageUser and the launcher's own job images must declare a non-root user.
func (d *Container) jobUser(ctx context.Context, image string, ownImage bool) (string, error) {
	if d.User != "" {
		if d.AllowRoot {
			return d.User, nil
		}
		return NonRootUser(d.User)
	}
	if !ownImage && !d.AllowRoot {
		return runImageUser, nil
	}
	var img struct {
		Config struct {
			User string
		}
	}
	if err := d.engine().do(ctx, http.MethodGet, "/images/"+image+"/json", nil, nil, &img); err != nil {
		return "", fmt.Errorf("inspecting the job image %s: %w", image, err)
	}
	u := strings.TrimSpace(img.Config.User)
	if d.AllowRoot {
		return u, nil
	}
	if numeric, err := NonRootUser(u); err == nil {
		return numeric, nil
	}
	name, _, _ := strings.Cut(u, ":")
	if name == "" || name == "root" || !userName.MatchString(name) {
		err := fmt.Errorf("the job image %s runs as root; set a non-root USER in the image or allow root on the pool (refused under strict hosted isolation)", image)
		return "", &JobError{Public: err.Error(), Err: err}
	}
	return u, nil
}

// userName is a user's name in an image's configuration. Anything else that is no plain number, such
// as +0 or 0x0, is refused rather than left to the engine to read as one.
var userName = regexp.MustCompile(`\A[A-Za-z_][A-Za-z0-9_.-]*\$?\z`)

// limits converts the requested resources into engine limits and says which were applied. A limit
// the engine cannot enforce (cgroup v1 rootless) is dropped and named, or refuses the placement when
// the pool requires it (AC24).
func (d *Container) limits(ctx context.Context, r Resources) (applied []string, nanoCPUs, memory int64, err error) {
	if r.CPULimit == "" && r.MemoryLimit == "" {
		return nil, 0, 0, nil
	}
	info, err := d.engine().info(ctx)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("reading the engine's capabilities: %w", err)
	}
	if !info.enforcesLimits() {
		if r.Required {
			return nil, 0, 0, errors.New("enforced limits are required and this engine cannot enforce them (cgroup v2 with delegation is needed)")
		}
		return nil, 0, 0, nil
	}
	if r.CPULimit != "" {
		if nanoCPUs, err = wholeUnits(CPU, r.CPULimit, 1e9); err != nil {
			return nil, 0, 0, err
		}
		applied = append(applied, "cpu="+r.CPULimit)
	}
	if r.MemoryLimit != "" {
		if memory, err = wholeUnits(Memory, r.MemoryLimit, 1); err != nil {
			return nil, 0, 0, err
		}
		applied = append(applied, "memory="+r.MemoryLimit)
	}
	return applied, nanoCPUs, memory, nil
}

// wholeUnits is a pool's or the launcher's own limit of a resource in units of which perOne make one
// core or byte.
func wholeUnits(kind ResourceKind, limit string, perOne int64) (int64, error) {
	v, ok := ParsePool(kind, limit)
	if !ok {
		var err error
		if v, err = ParseSetting(kind, limit); err != nil {
			return 0, fmt.Errorf("reading the job limit %q: %w", limit, err)
		}
	}
	n := new(big.Rat).Mul(v, big.NewRat(perOne, 1))
	whole := new(big.Int).Quo(n.Num(), n.Denom())
	if !whole.IsInt64() {
		return 0, fmt.Errorf("the job limit %q is beyond the 64-bit range", limit)
	}
	return whole.Int64(), nil
}

// tmpfsOptions are the mount options of a job container's /tmp, its only writable directory, which
// holds the job's files in memory. Without a storage limit the kernel allows it half the host's.
func tmpfsOptions(storageLimit string) (string, error) {
	const options = "rw,exec,nosuid,nodev"
	if storageLimit == "" {
		return options, nil
	}
	size, err := wholeUnits(EphemeralStorage, storageLimit, 1)
	if err != nil {
		return "", err
	}
	return options + ",size=" + strconv.FormatInt(size, 10), nil
}

// jobLogConfig bounds a job container's log on an engine that writes json-file logs, which grow
// without end otherwise. The job's output goes to the API, so the log is there for inspection only.
// Any other log driver keeps the engine's settings, as does an engine that does not say.
func (d *Container) jobLogConfig(ctx context.Context) *logConfig {
	info, err := d.engine().info(ctx)
	if err != nil || info.LoggingDriver != "json-file" {
		return nil
	}
	return &logConfig{Type: "json-file", Config: map[string]string{"max-size": "10m", "max-file": "3"}}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// maxWaitBackoff bounds the pause between failed wait calls.
const maxWaitBackoff = 15 * time.Second

// Wait blocks until the container stops. Its call stays open for as long as the job runs, and an
// engine that restarts or drops it says nothing about the container, so only the engine's answer
// about the container or the end of ctx ends the wait.
func (d *Container) Wait(ctx context.Context, p Placement) (Exit, error) {
	for pause := cmp.Or(d.waitBackoff, time.Second); ; pause = min(2*pause, maxWaitBackoff) {
		code, err := d.engine().wait(ctx, p.ID)
		if err == nil {
			var exit Exit
			var ended bool
			if exit, ended, err = d.exitOf(ctx, p.ID, code); ended {
				return exit, nil
			}
		}
		if isNotFound(err) {
			return Exit{}, ErrNotFound
		}
		var refused *APIError
		if ctx.Err() != nil || errors.As(err, &refused) && refused.Code < http.StatusInternalServerError {
			return Exit{}, cmp.Or(err, ctx.Err())
		}
		select {
		case <-ctx.Done():
			return Exit{}, cmp.Or(err, ctx.Err())
		case <-time.After(pause):
		}
	}
}

// exitOf is how a container ended that the engine says is not running, or false when it only had not
// started yet. Its error is that of a look at the container that failed, without which the engine's answer
// does not say whether the container ever ran. A container stays unstarted when its launcher stopped between creating and starting it,
// and the engine answers 0 for it. Its job may be placed again once the engine has removed it as one
// that does not run: that request is refused when a late start came first.
func (d *Container) exitOf(ctx context.Context, id string, code int) (Exit, bool, error) {
	exit := Exit{Code: code}
	st, err := d.engine().inspect(ctx, id)
	switch {
	case isNotFound(err):
		exit.Confirmed = true // removed since it ended
		return exit, true, nil
	case err != nil:
		return Exit{}, false, err
	}
	exit.Confirmed = st.State.Status == "exited" || st.State.Status == "dead"
	switch {
	case st.State.OOMKilled:
		exit.Reason = "OOMKilled"
	case st.State.Status == "created":
		exit = Exit{Code: exitCodeUnreported, Reason: "NotStarted: the launcher stopped before it started the job's container"}
		if st.Config.Labels[LabelRecoveryPlacement] != "" {
			return exit, true, nil // the recovery controller decides about its removal
		}
		if d.engine().removeStopped(ctx, id) != nil {
			return Exit{}, false, nil
		}
		exit.NeverRan, exit.Confirmed = true, true
		if vol := st.Config.Labels[labelExecutorVolume]; vol != "" {
			_ = d.engine().removeVolume(ctx, vol)
		}
	}
	return exit, true, nil
}

// Kill stops the container: SIGTERM, which the executor turns into a cancellation it reports, then
// SIGKILL after grace.
func (d *Container) Kill(ctx context.Context, p Placement, grace time.Duration) error {
	err := d.engine().stop(ctx, p.ID, grace)
	switch {
	case isNotFound(err):
		return nil
	case errors.Is(err, context.DeadlineExceeded):
		// The engine normally has the request and carries it out, but it did not say so in time.
		return fmt.Errorf("%w: %w", ErrStopUnconfirmed, err)
	}
	return err
}

// KillProvesEnd implements StopProver: the engine answers a stop once the container has stopped or is gone.
func (d *Container) KillProvesEnd() {}

// Remove deletes an ended container and its executor volume, except a failed one kept for
// inspection on a pool with keep_failed_jobs_for, which Reap removes later (AC25).
func (d *Container) Remove(ctx context.Context, p Placement) error {
	e := d.engine()
	st, err := e.inspect(ctx, p.ID)
	if isNotFound(err) {
		return nil
	}
	if err != nil && d.Recovery != nil {
		return ErrContainerRecoveryUnavailable
	}
	if err == nil && !p.Canceled && keepFailedFor(st.Config.Labels) > 0 && st.State.ExitCode != 0 {
		return nil
	}
	labels := st.Config.Labels
	if err != nil {
		labels = p.Labels // the engine could not say; the placement still names its volume
	}
	return d.removeContainer(ctx, p.ID, labels)
}

func (d *Container) removeContainer(ctx context.Context, id string, labels map[string]string) error {
	if labels[LabelRecoveryPlacement] != "" {
		if d.Recovery == nil {
			return ErrContainerRecoveryUnavailable
		}
		if err := d.Recovery.CanRemove(ctx, Placement{ID: id, Labels: labels}); err != nil {
			return err
		}
	}
	e := d.engine()
	if err := e.remove(ctx, id); err != nil && !isNotFound(err) {
		return err
	}
	if vol := labels[labelExecutorVolume]; vol != "" {
		if err := e.removeVolume(ctx, vol); err != nil && !isNotFound(err) {
			return fmt.Errorf("removing job volume %s: %w", vol, err)
		}
	}
	return nil
}

// unstartedAfter is how long a container may wait between its creation and its start, which follow each
// other at once in Place.
const unstartedAfter = 5 * time.Minute

// Reap removes ended job containers whose keep_failed_jobs_for has passed, and every ended one when
// the pool keeps none. While a job runs it also restores the jobs network's rules, which a job
// placed before they were lost relies on as well.
func (d *Container) Reap(ctx context.Context, selector map[string]string, leave func(Placement) bool) error {
	e := d.engine()
	sel := maps.Clone(selector)
	if sel == nil {
		sel = map[string]string{}
	}
	sel[LabelManaged] = "true"
	all, err := e.list(ctx, sel)
	if err != nil {
		return err
	}
	var errs []error
	running := false
	for _, c := range all {
		if c.State == "running" || c.State == "restarting" || c.State == "created" && time.Since(time.Unix(c.Created, 0)) < unstartedAfter {
			running = true
			continue
		}
		if leave != nil && leave(Placement{ID: c.ID, Labels: c.Labels}) {
			continue
		}
		var st struct {
			State struct {
				FinishedAt time.Time
			}
		}
		if err := e.do(ctx, http.MethodGet, "/containers/"+c.ID+"/json", nil, nil, &st); err != nil {
			continue
		}
		if time.Since(st.State.FinishedAt) >= keepFailedFor(c.Labels) {
			if err := d.removeContainer(ctx, c.ID, c.Labels); err != nil {
				errs = append(errs, fmt.Errorf("removing container %s: %w", c.ID, err))
			}
		}
	}
	if running {
		if err := d.restoreFirewall(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// List returns the job containers carrying every label in selector.
func (d *Container) List(ctx context.Context, selector map[string]string) ([]Placement, error) {
	found, err := d.engine().list(ctx, selector)
	if err != nil {
		return nil, err
	}
	out := make([]Placement, 0, len(found))
	for _, c := range found {
		if c.Labels[labelRole] != "" {
			continue // a firewall writer or executor copy, not a job
		}
		out = append(out, Placement{ID: c.ID, Labels: c.Labels, Ended: c.State != "running" && c.State != "created" && c.State != "restarting"})
	}
	return out, nil
}

// Logs returns the container's output stream (the engine's multiplexed log format).
func (d *Container) Logs(ctx context.Context, p Placement) (io.ReadCloser, error) {
	return d.engine().logs(ctx, p.ID)
}

// hostConfigFirewall is the firewall writer's host configuration: the host network and NET_ADMIN,
// nothing else.
func hostConfigFirewall() hostConfig {
	return hostConfig{NetworkMode: "host", CapDrop: []string{"ALL"}, CapAdd: []string{"NET_ADMIN", "NET_RAW"}}
}
