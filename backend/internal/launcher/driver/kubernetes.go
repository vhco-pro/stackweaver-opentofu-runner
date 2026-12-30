// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

// Kubernetes places each job in a pod of its own through core/runnerdriver/kubernetes (#933, D4,
// D8, D11): the only Kubernetes placement there is, so an operator places pods the same way. The
// job token goes to a per-job Secret owned by the pod, a per_job_sa binding gets a per-job
// ServiceAccount owned by it too, and deleting the pod removes both.
type Kubernetes struct {
	Client *k8s.Client
	// Namespace is the job namespace.
	Namespace string
	// JobImages maps each engine to its job image (one-launcher spec, A3): a job naming no image
	// runs its engine's, and a run image's executor-copy init container runs it.
	JobImages map[string]string
	// ExecutorPath is the executor binary inside the job images, for a request that carries no
	// Command.
	ExecutorPath string
	// JobImagePull is the job pod's imagePullPolicy (RUNNER_JOB_IMAGE_PULL); the zero value leaves
	// the cluster's default.
	JobImagePull PullPolicy
	// Hosted says the launcher serves hosted capacity, where nodes are shared by the organizations it
	// serves: a run image's containers then get the policy RunImagePull gives.
	Hosted bool
	// Auth is the launcher's own registry credential (RUNNER_DOCKER_CONFIG, the chart's
	// launcher.jobImages.pullSecrets): a job pod pulls its job image with it through a per-job
	// Secret keyed by the job image's repository (one-launcher spec, A3, OD26).
	Auth RegistryCredentials
	// Template is the pod template an operator may own (a ConfigMap, D11).
	Template k8s.Template
	// RuntimeClass is the runtimeClassName every job pod gets unless the request names one.
	RuntimeClass string
	// RunAsUser is the uid and gid every job pod runs as (also its fsGroup). Zero omits those
	// pod overrides: every container image in the pod (including the job image used by the
	// executor-copy init container) must then declare a numeric non-root user for runAsNonRoot,
	// and retained recovery requires a positive uid.
	RunAsUser int64
	// UserAssigned says the cluster assigns each job pod's user, so the pod asks for none.
	UserAssigned bool
	// KeepFailedFor is the keep window of a job whose pool sets none.
	KeepFailedFor time.Duration
	// PollInterval is how often Wait reads the pod; zero means two seconds.
	PollInterval time.Duration
	// PlacementTimeout is how long a job pod may fail to pull an image (ErrImagePull,
	// ImagePullBackOff) before its job fails; zero means DefaultPlacementTimeout.
	PlacementTimeout time.Duration
	recovery         *kubernetesRecovery

	mu sync.Mutex
	// killed tracks accepted deletes so Wait can distinguish a stop from a missing pod.
	killed map[string]bool
}

// DefaultPlacementTimeout is how long a job pod may fail to pull an image when PlacementTimeout is
// unset: long enough to ride out a brief registry outage under always-pull, which the kubelet's
// back-off retries, short enough that an image that cannot be pulled fails its job (OD21).
const DefaultPlacementTimeout = 5 * time.Minute

func (d *Kubernetes) placementTimeout() time.Duration {
	if d.PlacementTimeout > 0 {
		return d.PlacementTimeout
	}
	return DefaultPlacementTimeout
}

// kubePullPolicy maps a pull policy to the pod's imagePullPolicy; the zero value maps to none.
var kubePullPolicy = map[PullPolicy]string{PullAlways: "Always", PullMissing: "IfNotPresent", PullNever: "Never"}

// labelKeys maps the driver's placement labels to the pod's.
var labelKeys = map[string]string{
	LabelPool: k8s.LabelPool, LabelRunner: k8s.LabelRunner, LabelJob: k8s.LabelJob,
	LabelAttempt: k8s.LabelAttempt, LabelKind: k8s.LabelKind, LabelRunType: k8s.LabelRunType,
}

const labelPodKeepFailedFor = "stackweaver.io/keep-failed-for"

// The executor's own exit codes (executor.ExitCode): it reported the job itself.
const (
	exitCodeCompleted = 0
	exitCodeFailed    = 1
	exitCodeStopped   = 3
)

// exitCodeUnreported is the code of a pod that ended without its executor reporting: an init
// container that could not start or failed, an eviction, a pod never released for scheduling. The
// launcher then reports the job failed with the exit's reason.
const exitCodeUnreported = 127

// gateAbandonedAfter is how long a job pod may stay gated before Wait takes it for one a launcher
// stopped placing: Place lifts the gate within its own few writes.
const gateAbandonedAfter = 2 * time.Minute

// unownedSweepAfter is how old an unowned per-job object must be before Reap removes it: older
// than any placement in progress.
const unownedSweepAfter = 5 * time.Minute

// Name is "kubernetes".
func (d *Kubernetes) Name() string { return NameKubernetes }

// Capabilities: a pod is isolated, limited, re-attachable and takes a runtime class.
func (d *Kubernetes) Capabilities() Capabilities {
	return Capabilities{EnforcesLimits: true, IsolatesNetwork: true, IsolatesFilesystem: true, SupportsReattach: true, SupportsRuntime: true}
}

// Ping lists the job namespace's pods, which the launcher's Role allows.
func (d *Kubernetes) Ping(ctx context.Context) error {
	var list k8s.PodList
	return d.Client.List(ctx, k8s.Pods, d.Namespace, map[string]string{k8s.LabelManagedBy: k8s.ManagedByLauncher}, &list)
}

func (d *Kubernetes) podRequest(req Request) k8s.PodRequest {
	env := make([]k8s.EnvVar, 0, len(req.Env))
	for _, kv := range req.Env {
		name, value, _ := strings.Cut(kv, "=")
		if name == runnercontract.EnvJobToken {
			continue // into the job Secret, never the pod spec
		}
		env = append(env, k8s.EnvVar{Name: name, Value: value})
	}
	// A pod enforces every limit it asks for, so the report names them all as enforced (AC24).
	if report := LimitsReport(req.Resources, podLimits(req.Resources)); report != "" {
		env = append(env, k8s.EnvVar{Name: EnvLimitsReport, Value: report})
	}
	labels := map[string]string{}
	for k, v := range req.Labels {
		if pk, ok := labelKeys[k]; ok && k != LabelJob && k != LabelAttempt && k != LabelKind && k != LabelRunType {
			labels[pk] = v
		}
	}
	if keep := firstPositive(req.KeepFailedFor, d.KeepFailedFor); keep > 0 {
		labels[labelPodKeepFailedFor] = strconv.Itoa(int(keep.Seconds()))
	}
	runtime := req.Runtime
	if runtime == "" {
		runtime = d.RuntimeClass
	}
	var identity *k8s.Identity
	if id := req.Identity; id != nil {
		identity = &k8s.Identity{Mechanism: k8s.Mechanism(id.Mechanism), ServiceAccount: id.ServiceAccount, Annotations: id.Annotations, PerJob: id.PerJob}
	}
	executorPath := d.ExecutorPath
	if len(req.Command) > 0 {
		executorPath = req.Command[0]
	}
	// A job's own choice of image, also when it names its engine's job image.
	runImagePullPolicy := ""
	// A preparation's default image is the platform's choice and is pulled as the job image is.
	if !req.PlatformImage && (req.RunImage || (req.Image != "" && req.Image != d.JobImages[req.Kind])) {
		runImagePullPolicy = kubePullPolicy[RunImagePull(d.JobImagePull, d.Hosted)]
	}
	// The official images of a preparation declare root, so the pod names the user that a
	// customer's image gets on the container driver.
	runAsUser := d.RunAsUser
	if req.PlatformImage && runAsUser == 0 && !d.UserAssigned {
		runAsUser = defaultImageUser
	}
	return k8s.PodRequest{
		Toolchain: req.Toolchain,
		Identity:  identity,
		Namespace: d.Namespace, JobID: req.JobID, Attempt: req.Attempt, Kind: req.Kind, RunType: req.RunType,
		Image: req.Image, PlatformImage: d.JobImages[req.Kind], ExecutorPath: executorPath,
		ImagePullPolicy: kubePullPolicy[d.JobImagePull], RunImagePullPolicy: runImagePullPolicy,
		Env: env, Token: req.Token, Labels: labels,
		Resources: k8s.Resources{
			CPURequest: req.Resources.CPURequest, CPULimit: req.Resources.CPULimit,
			MemoryRequest: req.Resources.MemoryRequest, MemoryLimit: req.Resources.MemoryLimit,
			EphemeralStorageRequest: req.Resources.EphemeralStorageRequest, EphemeralStorageLimit: req.Resources.EphemeralStorageLimit,
		},
		RuntimeClass: runtime, RunAsUser: runAsUser, UserAssigned: d.UserAssigned,
	}
}

// Place writes the job's pod and its per-job objects so that no Secret exists without the pod as
// its owner (D8, AC46): a per-job ServiceAccount first, since the API server admits a pod only
// with its ServiceAccount present; then the pod, held from scheduling by a gate; then each Secret,
// once, owned by the pod; then the ServiceAccount's owner; and last the gate lifted, so the kubelet
// never starts the pod before its Secrets exist. A Secret written before its owner would be a
// top-level object Argo CD reports as orphaned and that leaks if the launcher dies between two
// writes. A placement that fails part-way removes what it wrote.
func (d *Kubernetes) Place(ctx context.Context, req Request) (Placement, error) {
	pr := d.podRequest(req)
	// A run image, its registry and its credential are the job's choice.
	ownImage := !req.RunImage && (req.Image == "" || req.Image == d.JobImages[req.Kind])
	refuses := func(err error) bool { return clusterRefuses(err, ownImage) }
	var per *k8s.ServiceAccount
	var written []jobObject
	undo := func() {
		bg := context.WithoutCancel(ctx)
		for i := len(written) - 1; i >= 0; i-- {
			_ = d.Client.Delete(bg, written[i].res, d.Namespace, written[i].name, 0)
		}
	}
	if pr.Identity != nil && pr.Identity.PerJob {
		sa := k8s.RenderJobServiceAccount(pr, k8s.ServiceAccountTemplate{Annotations: pr.Identity.Annotations})
		if err := d.Client.Apply(ctx, k8s.ServiceAccounts, d.Namespace, sa.Name, sa, nil); err != nil {
			return Placement{}, unavailableIf(fmt.Errorf("creating the job's service account: %w", err), refuses)
		}
		written = append(written, struct {
			res  k8s.Resource
			name string
		}{k8s.ServiceAccounts, sa.Name})
		per = &sa
	}
	secret := k8s.RenderJobSecret(pr)
	// The per-job pull Secrets, each written once with the pod as its owner.
	var pulls []k8s.Secret
	if req.PullSecret != "" {
		// The pool's long-lived pull Secret, which the launcher or the operator keeps (D8).
		pr.PullSecrets = append(pr.PullSecrets, req.PullSecret)
	} else if a := req.PullAuth; a != nil {
		pulls = append(pulls, k8s.RenderJobPullSecret(pr, a.Registry, a.Username, a.Password))
	}
	// The launcher's own credential for the platform images: the job image, which the job container
	// or the executor copy runs, and a preparation's default image and toolchain. Each entry is
	// keyed by its repository, so no run image of the job's choice ever matches one (OD26).
	platform := []string{d.JobImages[req.Kind], req.Toolchain}
	if req.PlatformImage {
		platform = append(platform, req.Image)
	}
	if s, ok := d.jobImagePullSecret(pr, platform...); ok {
		pulls = append(pulls, s)
	}
	for _, s := range pulls {
		pr.PullSecrets = append(pr.PullSecrets, s.Name)
	}
	pod, err := d.preparePod(ctx, req, pr)
	if err != nil {
		undo()
		return Placement{}, unavailableIf(fmt.Errorf("qualifying retained storage for the job pod: %w", err), refuses)
	}
	gated := pod
	gated.Spec.SchedulingGates = append(append([]k8s.PodSchedulingGate{}, pod.Spec.SchedulingGates...), k8s.PodSchedulingGate{Name: k8s.SchedulingGateJobObjects})
	var placed k8s.Pod
	if err := d.Client.Apply(ctx, k8s.Pods, d.Namespace, pod.Name, gated, &placed); err != nil {
		undo()
		return Placement{}, unavailableIf(fmt.Errorf("creating the job pod: %w", err), refuses)
	}
	written = append(written, jobObject{k8s.Pods, pod.Name})
	// The per-job objects belong to the pod from their first write: deleting it garbage-collects them.
	k8s.OwnedBy(&secret.ObjectMeta, placed)
	if err := d.Client.Apply(ctx, k8s.Secrets, d.Namespace, secret.Name, secret, nil); err != nil {
		undo()
		return Placement{}, unavailableIf(fmt.Errorf("creating the job secret: %w", err), refuses)
	}
	written = append(written, jobObject{k8s.Secrets, secret.Name})
	for _, pull := range pulls {
		k8s.OwnedBy(&pull.ObjectMeta, placed)
		if err := d.Client.Apply(ctx, k8s.Secrets, d.Namespace, pull.Name, pull, nil); err != nil {
			undo()
			return Placement{}, unavailableIf(fmt.Errorf("creating the job's pull secret: %w", err), unreachable)
		}
		written = append(written, jobObject{k8s.Secrets, pull.Name})
	}
	if per != nil {
		k8s.OwnedBy(&per.ObjectMeta, placed)
		if err := d.Client.Apply(ctx, k8s.ServiceAccounts, d.Namespace, per.Name, per, nil); err != nil {
			undo()
			return Placement{}, unavailableIf(fmt.Errorf("handing the service account to its pod: %w", err), refuses)
		}
	}
	// Lifting the gate: the same apply without it, which drops the gate the launcher owns.
	if err := d.Client.Apply(ctx, k8s.Pods, d.Namespace, pod.Name, pod, &placed); err != nil {
		undo()
		err = fmt.Errorf("releasing the job pod for scheduling: %w", err)
		// A gateway's 5xx, or an earlier try of the same call, may have released the pod already.
		if refuses(err) {
			return Placement{}, &UnavailableError{Err: err, MayRun: true}
		}
		return Placement{}, err
	}
	return Placement{pull: new(pullObservation), podUID: placed.UID, ID: placed.Name, Node: placed.Spec.NodeName, Labels: placementLabels(placed), Applied: podLimits(req.Resources)}, nil
}

// clusterRefuses reports whether err is the cluster refusing every job of this launcher rather than
// one: no answer, a missing namespace, an exhausted quota, or a role or credential without the
// permission. A 5xx counts for the launcher's own image only, because an admission webhook that
// verifies images gives one for a registry it cannot reach. An admission policy's refusal of a pod is
// the job's own failure.
func clusterRefuses(err error, ownImage bool) bool {
	if unreachable(err) || errors.Is(err, k8s.ErrNotFound) {
		return true
	}
	var se *k8s.StatusError
	if !errors.As(err, &se) {
		return false
	}
	switch {
	case se.Code >= http.StatusInternalServerError:
		return ownImage
	case se.Code == http.StatusTooManyRequests, se.Code == http.StatusUnauthorized:
		return true
	case se.Code == http.StatusForbidden:
		return strings.Contains(se.Message, "exceeded quota") || strings.Contains(se.Message, " cannot ") && strings.Contains(se.Message, " resource ")
	}
	return false
}

// defaultImageUser is the uid and gid a preparation's default image runs as where the launcher
// names none, the user of runImageUser.
const defaultImageUser = 1001

// jobImagePullSecret is the per-job Secret that carries the launcher's credential for the
// registries of the platform images it has one for. An identitytoken entry is left out: a
// dockerconfigjson Secret carries a username and password, and the launcher warns about it at start.
func (d *Kubernetes) jobImagePullSecret(pr k8s.PodRequest, images ...string) (k8s.Secret, bool) {
	var credentials []k8s.RepositoryCredential
	for _, image := range images {
		if image == "" {
			continue
		}
		if a := d.Auth.For(image); a != nil && a.Username != "" {
			credentials = append(credentials, k8s.RepositoryCredential{Repository: ImageRepository(image), Username: a.Username, Password: a.Password})
		}
	}
	if len(credentials) == 0 {
		return k8s.Secret{}, false
	}
	return k8s.RenderJobImagePullSecret(pr, credentials...), true
}

// jobObject is one object Place wrote, which a failed placement deletes.
type jobObject struct {
	res  k8s.Resource
	name string
}

// podLimits are the limits a pod's spec carries: every one the request sets, as "cpu=1",
// "memory=1Gi" and "ephemeral-storage=8Gi". How the node enforces them is the cluster's.
func podLimits(r Resources) []string {
	var applied []string
	if r.CPULimit != "" {
		applied = append(applied, "cpu="+r.CPULimit)
	}
	if r.MemoryLimit != "" {
		applied = append(applied, "memory="+r.MemoryLimit)
	}
	if r.EphemeralStorageLimit != "" {
		applied = append(applied, "ephemeral-storage="+r.EphemeralStorageLimit)
	}
	return applied
}

// placementLabels reads a pod's labels back into the driver's keys; the job id is the
// annotation's, unchanged.
func placementLabels(p k8s.Pod) map[string]string {
	out := map[string]string{LabelManaged: "true"}
	for dk, pk := range labelKeys {
		if v, ok := p.Labels[pk]; ok {
			out[dk] = v
		}
	}
	if id := p.Annotations[k8s.AnnotationJobID]; id != "" {
		out[LabelJob] = id
	}
	return out
}

func (d *Kubernetes) pollInterval() time.Duration {
	if d.PollInterval > 0 {
		return d.PollInterval
	}
	return 2 * time.Second
}

// exitOf reads a finished pod's executor exit, or false while it runs. A pod that ends without
// its executor ending (an init container that cannot start or failed, an eviction, a pod a
// launcher stopped placing and never released) ends with exitCodeUnreported and the reason, so
// the launcher reports the job failed rather than waiting for its timeout.
func exitOf(p k8s.Pod, pullTimeout time.Duration) (Exit, bool) {
	pullExpired := pullAge(p) > pullTimeout
	for _, cs := range p.Status.ContainerStatuses {
		if cs.Name == "executor" && cs.State.Terminated != nil {
			reason := ""
			if r := cs.State.Terminated.Reason; r != "" && r != "Completed" && r != "Error" {
				reason = r
			}
			// An eviction kills the process too, and only the pod says that it was one.
			if p.Status.Phase == "Failed" && p.Status.Reason != "" {
				reason = strings.TrimSuffix(p.Status.Reason+": "+p.Status.Message, ": ")
			}
			return Exit{Code: cs.State.Terminated.ExitCode, Reason: reason, Confirmed: true}, true
		}
		if w := cs.State.Waiting; cs.Name == "executor" && w != nil && isStuck(w.Reason, pullExpired) {
			return Exit{Code: exitCodeUnreported, Reason: w.Reason + ": " + w.Message, ImagePull: containerImagePull(p.Spec.Containers, cs)}, true
		}
	}
	for _, cs := range p.Status.InitContainerStatuses {
		if w := cs.State.Waiting; w != nil && isStuck(w.Reason, pullExpired) {
			return Exit{Code: exitCodeUnreported, Reason: fmt.Sprintf("init container %s: %s: %s", cs.Name, w.Reason, w.Message), ImagePull: containerImagePull(p.Spec.InitContainers, cs)}, true
		}
		if t := cs.State.Terminated; t != nil && t.ExitCode != 0 {
			reason := fmt.Sprintf("init container %s ended with exit code %d", cs.Name, t.ExitCode)
			if detail := strings.TrimSpace(strings.Trim(t.Reason+": "+t.Message, ": ")); detail != "" && detail != "Error" {
				reason += " (" + detail + ")"
			}
			return Exit{Code: exitCodeUnreported, Reason: reason}, true
		}
	}
	switch p.Status.Phase {
	case "Succeeded":
		return Exit{Code: 0, Confirmed: true}, true
	case "Failed":
		// The executor did not end on its own: it never reported.
		reason := strings.TrimSpace(strings.Trim(p.Status.Reason+": "+p.Status.Message, ": "))
		if reason == "" {
			reason = "the pod failed before its job ended"
		}
		return Exit{Code: exitCodeUnreported, Reason: reason}, true
	}
	if deadline, err := time.Parse(time.RFC3339, p.DeletionTimestamp); err == nil && time.Since(deadline) > lostNodeAfter && !isApply(p.Labels[k8s.LabelRunType]) {
		return Exit{Code: exitCodeUnreported, Reason: LostNodeReason}, true
	}
	if c := condition(p, "PodScheduled"); p.Spec.NodeName == "" && c.Status == "False" && c.Reason == "Unschedulable" {
		if since, err := time.Parse(time.RFC3339, c.LastTransitionTime); err == nil && time.Since(since) > max(unschedulableAfter, pullTimeout) {
			return Exit{Code: exitCodeUnreported, Reason: c.Reason + ": " + c.Message, NeverRan: true}, true
		}
	}
	if gatedBy(p, k8s.SchedulingGateJobObjects) {
		if created, err := time.Parse(time.RFC3339, p.CreationTimestamp); err == nil && time.Since(created) > gateAbandonedAfter {
			return Exit{Code: exitCodeUnreported, Reason: "the pod was never released for scheduling: its launcher stopped while placing it"}, true
		}
	}
	return Exit{}, false
}

// unschedulableAfter is how long a job pod may wait for a node, at least: a cluster that adds nodes
// needs some minutes. A longer placement timeout extends it.
const unschedulableAfter = 15 * time.Minute

// lostNodeAfter is how long after the end of its grace a deleted pod may still be listed before its
// node counts as lost. A node that works confirms a deletion within its grace. One that is cut off may
// still run the job, so an apply is never given up this way: that would free its workspace for the next
// one. It ends at its timeout.
const lostNodeAfter = 2 * time.Minute

// LostNodeReason is the reason of an exit that nothing confirmed: the job may still run on a node that is
// cut off.
const LostNodeReason = "NodeLost: the pod was deleted and its node never confirmed that it stopped"

func isApply(runType string) bool {
	return runType == "apply" || runType == "apply-destroy"
}

// condition is the pod's condition of a type, empty when it has none.
func condition(p k8s.Pod, kind string) k8s.PodCondition {
	for _, c := range p.Status.Conditions {
		if c.Type == kind {
			return c
		}
	}
	return k8s.PodCondition{}
}

// gatedBy reports whether a pod still carries the named scheduling gate.
func gatedBy(p k8s.Pod, gate string) bool {
	for _, g := range p.Spec.SchedulingGates {
		if g.Name == gate {
			return true
		}
	}
	return false
}

// isStuck is a waiting reason a pod does not recover from by itself. A failed pull is one only once
// pullExpired: the kubelet retries it, and a registry that comes back lets the pod start (OD21).
func isStuck(reason string, pullExpired bool) bool {
	switch reason {
	case "ErrImagePull", "ImagePullBackOff":
		return pullExpired
	case "InvalidImageName", "CreateContainerConfigError", "CreateContainerError":
		return true
	}
	return false
}

// isPulling reports whether a container of the pod waits on a failed pull.
func isPulling(p k8s.Pod) bool {
	for _, cs := range slices.Concat(p.Status.ContainerStatuses, p.Status.InitContainerStatuses) {
		if w := cs.State.Waiting; w != nil && (w.Reason == "ErrImagePull" || w.Reason == "ImagePullBackOff") {
			return true
		}
	}
	return false
}

// pullAge is how long the pod has had to pull its images: since it got its node, or since it was
// created when it does not say.
func pullAge(p k8s.Pod) time.Duration {
	if c := condition(p, "PodScheduled"); c.Status == "True" {
		if since, err := time.Parse(time.RFC3339, c.LastTransitionTime); err == nil {
			return time.Since(since)
		}
	}
	return podAge(p)
}

// podAge is how long ago the pod was created; a pod without a readable creation time counts as
// old, so a pull error on it ends its job as it always did.
func podAge(p k8s.Pod) time.Duration {
	created, err := time.Parse(time.RFC3339, p.CreationTimestamp)
	if err != nil {
		return time.Duration(math.MaxInt64)
	}
	return time.Since(created)
}

// Wait polls the pod until its executor ends.
func (d *Kubernetes) Wait(ctx context.Context, p Placement) (exit Exit, err error) {
	t := time.NewTicker(d.pollInterval())
	defer t.Stop()
	defer func() {
		// A wait that gave up says nothing about the pod, so a later one still has to know of the stop.
		if err == nil || errors.Is(err, ErrNotFound) {
			d.mu.Lock()
			delete(d.killed, p.ID)
			d.mu.Unlock()
		}
	}()
	// unpulled is the end of a pod that never got its image, from when its deletion was asked for.
	var unpulled *Exit
	observed := p.pull
	if observed == nil {
		observed = new(pullObservation)
	}
	for {
		var pod k8s.Pod
		err := d.Client.Get(ctx, k8s.Pods, d.Namespace, p.ID, &pod)
		if err == nil && p.podUID != "" && pod.UID != p.podUID {
			return Exit{}, ErrNotFound
		}
		if errors.Is(err, k8s.ErrNotFound) {
			if d.wasKilled(p.ID) {
				// A delete can remove the API object while a disconnected node still runs the apply.
				return Exit{Code: exitCodeStopped, Confirmed: unpulled == nil && !isApply(p.Labels[LabelRunType])}, nil
			}
			if unpulled != nil {
				unpulled.ImagePull = observed.observe(unpulled.ImagePull)
				return *unpulled, nil
			}
			return Exit{}, ErrNotFound
		}
		if err == nil {
			exit, done := exitOf(pod, d.placementTimeout())
			if !done {
				observed.observe(podImagePull(pod))
			}
			if done && exit.NeverRan {
				// The job may be placed again only once this pod can no longer start. The cluster refuses
				// the delete if the pod got a node since it was read, and it is then read again.
				done = d.Client.DeleteUnchanged(ctx, k8s.Pods, d.Namespace, pod.ObjectMeta) == nil
			}
			if done && exit.Reason == LostNodeReason && d.wasKilled(p.ID) {
				return Exit{Code: exitCodeStopped, Reason: LostNodeReason}, nil
			}
			if done {
				if !isPulling(pod) {
					return exit, nil
				}
				// A pod that never got its image has nothing to inspect, and would keep pulling. The kubelet
				// may still finish the pull and start it, so it counts as ended only when the cluster has let
				// go of it. With no grace that comes before the node confirms, and leaves a few seconds in
				// which the executor could start; the API serves an ended job no data.
				exit.ImagePull = observed.observe(exit.ImagePull)
				unpulled = &exit
				_ = d.deletePod(ctx, p.ID, 0)
			}
		}
		select {
		case <-ctx.Done():
			return Exit{}, ctx.Err()
		case <-t.C:
		}
	}
}

func (d *Kubernetes) wasKilled(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.killed[id]
}

// ImageDigest is the digest of the image the pod's executor runs, from its container status once
// the kubelet has the image: a pulled image's repository digest, or a node-loaded image's id.
func (d *Kubernetes) ImageDigest(ctx context.Context, p Placement) (string, error) {
	digest, _, err := d.ImageStatus(ctx, p)
	return digest, err
}

// ImageStatus reads the same pod status for the digest and a pending pull report.
func (d *Kubernetes) ImageStatus(ctx context.Context, p Placement) (digest string, pull models.ImagePull, err error) {
	var pod k8s.Pod
	if err := d.Client.Get(ctx, k8s.Pods, d.Namespace, p.ID, &pod); err != nil {
		return "", models.ImagePull{}, err
	}
	pull = podImagePull(pod)
	if pull.Reason == "" && pod.Status.Phase == "Pending" &&
		condition(pod, "PodScheduled").Status == "True" &&
		condition(pod, "PodReadyToStartContainers").Status == "True" &&
		pullAge(pod) >= imagePullNoticeDelay {
		pull = pendingPodImage(pod)
	}
	pull = p.pull.observe(pull)
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.Name != "executor" {
			continue
		}
		id := cs.ImageID
		if _, digest, ok := strings.Cut(id, "@"); ok {
			return digest, pull, nil
		}
		if strings.HasPrefix(id, "sha256:") {
			return id, pull, nil
		}
	}
	return "", pull, nil
}

func podImagePull(p k8s.Pod) models.ImagePull {
	for _, status := range p.Status.InitContainerStatuses {
		if pull := containerImagePull(p.Spec.InitContainers, status); pull.Reason != "" {
			return pull
		}
	}
	for _, status := range p.Status.ContainerStatuses {
		if status.Name != "executor" {
			continue
		}
		if pull := containerImagePull(p.Spec.Containers, status); pull.Reason != "" {
			return pull
		}
	}
	return models.ImagePull{}
}

// pendingPodImage reports a neutral wait once the sandbox is ready and the next container has
// no image ID. Before initialization the executor's own waiting status can just be a placeholder.
func pendingPodImage(p k8s.Pod) models.ImagePull {
	if len(p.Spec.InitContainers) != 0 && condition(p, "Initialized").Status != "True" {
		for _, init := range p.Spec.InitContainers {
			i := slices.IndexFunc(p.Status.InitContainerStatuses, func(s k8s.ContainerStatus) bool { return s.Name == init.Name })
			if i < 0 {
				return models.ImagePull{}
			}
			status := p.Status.InitContainerStatuses[i]
			if status.State.Terminated != nil && status.State.Terminated.ExitCode == 0 {
				continue
			}
			return pendingContainerImage(init.Image, status)
		}
		return models.ImagePull{}
	}
	for _, container := range p.Spec.Containers {
		if container.Name == "executor" {
			for _, status := range p.Status.ContainerStatuses {
				if status.Name == container.Name {
					return pendingContainerImage(container.Image, status)
				}
			}
		}
	}
	return models.ImagePull{}
}

func pendingContainerImage(image string, status k8s.ContainerStatus) models.ImagePull {
	if w := status.State.Waiting; status.ImageID == "" && w != nil &&
		(w.Reason == "ContainerCreating" || w.Reason == "PodInitializing") {
		return models.ImagePull{Image: reportedImage(image), Reason: "image not ready"}
	}
	return models.ImagePull{}
}

func containerImagePull(containers []k8s.Container, status k8s.ContainerStatus) models.ImagePull {
	w := status.State.Waiting
	if w == nil || (w.Reason != "ErrImagePull" && w.Reason != "ImagePullBackOff") {
		return models.ImagePull{}
	}
	for _, container := range containers {
		if container.Name == status.Name {
			return imagePullReason(container.Image, errors.New(w.Message))
		}
	}
	return imagePullReason("", errors.New(w.Message))
}

// Kill deletes the pod with grace for the executor to report.
func (d *Kubernetes) Kill(ctx context.Context, p Placement, grace time.Duration) error {
	if p.Ended && isApply(p.Labels[LabelRunType]) {
		var pod k8s.Pod
		if err := d.Client.Get(ctx, k8s.Pods, d.Namespace, p.ID, &pod); err == nil {
			if p.podUID != "" && pod.UID != p.podUID {
				return nil
			}
			// Let Wait read the terminal status before Remove deletes it.
			if exit, done := exitOf(pod, d.placementTimeout()); done && exit.Confirmed {
				return nil
			}
		}
	}
	err := d.Client.Delete(ctx, k8s.Pods, d.Namespace, p.ID, int(grace.Seconds()))
	if errors.Is(err, k8s.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	d.mu.Lock()
	if d.killed == nil {
		d.killed = map[string]bool{}
	}
	d.killed[p.ID] = true
	d.mu.Unlock()
	return nil
}

func (d *Kubernetes) deletePod(ctx context.Context, id string, grace time.Duration) error {
	err := d.Client.Delete(ctx, k8s.Pods, d.Namespace, id, int(grace.Seconds()))
	if errors.Is(err, k8s.ErrNotFound) {
		return nil
	}
	return err
}

// removeGrace is the grace of a pod removed while its executor still runs, the job pod's own.
const removeGrace = 60 * time.Second

// Remove deletes an ended pod (and with it its Secret and ServiceAccount), except a failed one
// kept for inspection, which Reap removes later (AC25).
func (d *Kubernetes) Remove(ctx context.Context, p Placement) error {
	var pod k8s.Pod
	err := d.Client.Get(ctx, k8s.Pods, d.Namespace, p.ID, &pod)
	if errors.Is(err, k8s.ErrNotFound) {
		return nil
	}
	if err != nil {
		// Whether it has ended is not known: with grace it can finish if it still runs.
		return d.deletePod(ctx, p.ID, removeGrace)
	}
	exit, done := exitOf(pod, d.placementTimeout())
	switch {
	case done && !p.Canceled && exit.Code != 0 && keptFor(pod) > 0:
		return d.deleteSecretsOf(ctx, pod, func() ([]k8s.ObjectMeta, error) {
			return d.listMeta(ctx, k8s.Secrets, podSelector(nil))
		})
	case !done && pod.DeletionTimestamp != "":
		return nil // already being deleted with its grace
	case !done:
		return d.deletePod(ctx, p.ID, removeGrace) // a stop that did not reach it
	}
	return d.deletePod(ctx, p.ID, 0)
}

// deleteSecretsOf removes the Secrets of an ended pod that stays for inspection. They hold its job's
// token and pull credentials, which an ended job no longer needs.
func (d *Kubernetes) deleteSecretsOf(ctx context.Context, pod k8s.Pod, secrets func() ([]k8s.ObjectMeta, error)) error {
	if !isTerminal(pod) {
		return nil // its node has not confirmed that it ended
	}
	list, err := secrets()
	if err != nil {
		return err
	}
	var errs []error
	for _, s := range list {
		if slices.ContainsFunc(s.OwnerReferences, func(o k8s.OwnerReference) bool { return o.Kind == "Pod" && o.UID == pod.UID }) {
			if err := d.Client.Delete(ctx, k8s.Secrets, d.Namespace, s.Name, 0); err != nil && !errors.Is(err, k8s.ErrNotFound) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// listMeta is the metadata of the objects of one kind that carry the selector's labels.
func (d *Kubernetes) listMeta(ctx context.Context, res k8s.Resource, selector map[string]string) ([]k8s.ObjectMeta, error) {
	var list struct {
		Items []struct {
			Metadata k8s.ObjectMeta `json:"metadata"`
		} `json:"items"`
	}
	if err := d.Client.List(ctx, res, d.Namespace, selector, &list); err != nil {
		return nil, err
	}
	out := make([]k8s.ObjectMeta, len(list.Items))
	for i, o := range list.Items {
		out[i] = o.Metadata
	}
	return out, nil
}

func keptFor(p k8s.Pod) time.Duration {
	n, err := strconv.Atoi(p.Labels[labelPodKeepFailedFor])
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

// Reap removes this launcher's ended pods whose keep window has passed, and its per-job Secrets
// and ServiceAccounts a placement left without an owner (a launcher that stopped between writing
// one and handing it to its pod), once older than any placement in progress (D8, AC46). A pod
// leave answers for, such as one whose watch reports how it ended, stays.
func (d *Kubernetes) Reap(ctx context.Context, selector map[string]string, leave func(Placement) bool) error {
	var list k8s.PodList
	if err := d.Client.List(ctx, k8s.Pods, d.Namespace, podSelector(selector), &list); err != nil {
		return err
	}
	var errs []error
	// Read once, and only if a pod needs them: every retained pod and the unowned sweep share it.
	secrets := sync.OnceValues(func() ([]k8s.ObjectMeta, error) {
		return d.listMeta(ctx, k8s.Secrets, podSelector(selector))
	})
	for _, pod := range list.Items {
		if leave != nil && leave(Placement{ID: pod.Name, Node: pod.Spec.NodeName, Labels: placementLabels(pod)}) {
			continue
		}
		exit, done := exitOf(pod, d.placementTimeout())
		if !done {
			continue
		}
		finished := finishedAt(pod)
		if exit.Code == 0 || finished.IsZero() || time.Since(finished) >= keptFor(pod) {
			if err := d.deletePod(ctx, pod.Name, 0); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err := d.deleteSecretsOf(ctx, pod, secrets); err != nil {
			errs = append(errs, fmt.Errorf("removing Secrets of pod %s: %w", pod.Name, err))
		}
	}
	for _, res := range []k8s.Resource{k8s.Secrets, k8s.ServiceAccounts} {
		var objs []k8s.ObjectMeta
		var err error
		if res == k8s.Secrets {
			objs, err = secrets()
		} else {
			objs, err = d.listMeta(ctx, res, podSelector(selector))
		}
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		for _, o := range objs {
			created, err := time.Parse(time.RFC3339, o.CreationTimestamp)
			if len(o.OwnerReferences) > 0 || err != nil || time.Since(created) < unownedSweepAfter {
				continue
			}
			if err := d.Client.Delete(ctx, res, d.Namespace, o.Name, 0); err != nil && !errors.Is(err, k8s.ErrNotFound) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// isTerminal reports whether the node has confirmed that the pod ended.
func isTerminal(p k8s.Pod) bool {
	return p.Status.Phase == "Failed" || p.Status.Phase == "Succeeded"
}

func finishedAt(p k8s.Pod) time.Time {
	// An init container can finish while the executor's image is still being pulled.
	terminal := isTerminal(p)
	var finished time.Time
	for _, cs := range slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses) {
		if cs.State.Terminated != nil && (terminal || cs.Name == "executor") {
			if t, err := time.Parse(time.RFC3339, cs.State.Terminated.FinishedAt); err == nil && t.After(finished) {
				finished = t
			}
		}
	}
	return finished
}

// podSelector maps the driver's label selector onto the pod's labels.
func podSelector(selector map[string]string) map[string]string {
	out := map[string]string{k8s.LabelManagedBy: k8s.ManagedByLauncher, k8s.LabelRole: k8s.RoleJob}
	for k, v := range selector {
		if pk, ok := labelKeys[k]; ok && k != LabelJob {
			out[pk] = v
		}
	}
	return out
}

// List returns the job pods carrying every label in selector, running or ended.
func (d *Kubernetes) List(ctx context.Context, selector map[string]string) ([]Placement, error) {
	var list k8s.PodList
	if err := d.Client.List(ctx, k8s.Pods, d.Namespace, podSelector(selector), &list); err != nil {
		return nil, err
	}
	out := make([]Placement, 0, len(list.Items))
	for _, pod := range list.Items {
		if job := selector[LabelJob]; job != "" && pod.Annotations[k8s.AnnotationJobID] != job {
			continue
		}
		exit, ended := exitOf(pod, d.placementTimeout())
		// A pod that is being deleted starts nothing more.
		canStart := ended && !exit.Confirmed && !isTerminal(pod) && pod.DeletionTimestamp == ""
		out = append(out, Placement{ID: pod.Name, podUID: pod.UID, Node: pod.Spec.NodeName, Labels: placementLabels(pod), Ended: ended, CanStart: canStart, pull: new(pullObservation)})
	}
	return out, nil
}

// Logs streams the executor container's log.
func (d *Kubernetes) Logs(ctx context.Context, p Placement) (io.ReadCloser, error) {
	return d.Client.Logs(ctx, d.Namespace, p.ID, "executor")
}

// KubernetesOptions configures the Kubernetes driver from the launcher's environment.
type KubernetesOptions struct {
	// Namespace is the job namespace; empty uses the launcher's own.
	Namespace string
	// JobImages maps each engine to its job image.
	JobImages    map[string]string
	ExecutorPath string
	// JobImagePull is the job pod's imagePullPolicy.
	JobImagePull PullPolicy
	// Hosted says the launcher serves hosted capacity (Kubernetes.Hosted).
	Hosted bool
	// Auth is the launcher's own registry credential, which job pods pull their job image with.
	Auth RegistryCredentials
	// PlacementTimeout is how long a job pod may fail to pull an image before its job fails.
	PlacementTimeout time.Duration
	// TemplateConfigMap names the ConfigMap holding the pod template, if any.
	TemplateConfigMap string
	RuntimeClass      string
	RecoveryFile      string
	// RunAsUser is the uid and gid every job pod runs as (Kubernetes.RunAsUser).
	RunAsUser int64
	// UserAssigned says the cluster assigns each job pod's user (Kubernetes.UserAssigned).
	UserAssigned  bool
	KeepFailedFor time.Duration
	// APIEndpoint is the API's address:port as job pods reach it, opened in the network policy.
	APIEndpoint string
	// AllowEndpoints are further address:port pairs job pods reach inside the cluster's ranges: an
	// air-gapped install's in-cluster mirrors (RUNNER_ALLOW_TCP).
	AllowEndpoints []string
	// ClusterCIDRs are the pod and service ranges no job reaches but for the API and DNS.
	ClusterCIDRs []string
	// HostIdentity is the launcher's host-identity network mode: the metadata ranges stay open.
	HostIdentity bool
	// LeaveNetworkPolicy leaves the job namespace's policies to whoever installed them (the
	// chart renders its own), so the launcher applies none.
	LeaveNetworkPolicy bool
}

// inCluster finds the cluster the launcher runs in; a variable so that a test can stand in for it.
var inCluster = k8s.InCluster

// NewKubernetes builds the driver in the launcher's pod: the in-cluster client, the pod template
// from its ConfigMap, and the job namespace's network policies applied (D5).
func NewKubernetes(ctx context.Context, o KubernetesOptions) (*Kubernetes, error) {
	client, own, err := inCluster()
	if err != nil {
		return nil, err
	}
	ns := o.Namespace
	if ns == "" {
		ns = own
	}
	d := &Kubernetes{
		Client: client, Namespace: ns, JobImages: o.JobImages, ExecutorPath: o.ExecutorPath, JobImagePull: o.JobImagePull, Hosted: o.Hosted, Auth: o.Auth, PlacementTimeout: o.PlacementTimeout,
		RuntimeClass: o.RuntimeClass, RunAsUser: o.RunAsUser, UserAssigned: o.UserAssigned, KeepFailedFor: o.KeepFailedFor,
	}
	if o.RecoveryFile != "" {
		d.recovery, err = loadKubernetesRecovery(o.RecoveryFile, client, ns)
		if err != nil {
			return nil, fmt.Errorf("qualifying retained Kubernetes placement: %w", err)
		}
	}
	if o.TemplateConfigMap != "" {
		var cm k8s.ConfigMap
		if err := client.Get(ctx, k8s.ConfigMaps, ns, o.TemplateConfigMap, &cm); err != nil {
			return nil, fmt.Errorf("reading the pod template %s: %w", o.TemplateConfigMap, err)
		}
		if d.Template, err = k8s.TemplateFromConfigMap(cm); err != nil {
			return nil, err
		}
	}
	cfg := k8s.NetworkConfig{Namespace: ns, ClusterCIDRs: o.ClusterCIDRs, HostIdentity: o.HostIdentity}
	for _, ep := range append([]string{o.APIEndpoint}, o.AllowEndpoints...) {
		if p, ok := endpointPeer(ep); ok {
			cfg.APIPeers = append(cfg.APIPeers, p)
		}
	}
	if o.LeaveNetworkPolicy {
		return d, nil
	}
	for _, pol := range k8s.RenderNetworkPolicies(cfg) {
		var existing k8s.NetworkPolicy
		err := client.Get(ctx, k8s.NetworkPolicies, ns, pol.Name, &existing)
		if err == nil {
			if werr := k8s.CheckWrite(&existing.ObjectMeta); werr != nil {
				// Declared outside Stackweaver (a GitOps-managed policy): used as it is (D8).
				continue
			}
		} else if !errors.Is(err, k8s.ErrNotFound) {
			return nil, fmt.Errorf("reading the job network policy %s: %w", pol.Name, err)
		}
		if err := client.Apply(ctx, k8s.NetworkPolicies, ns, pol.Name, pol, nil); err != nil {
			return nil, fmt.Errorf("applying the job network policy: %w", err)
		}
	}
	return d, nil
}

// Inventory reports the job namespace's long-lived ServiceAccounts and Secrets, and who manages
// each (D8): the per-job objects the driver creates for its pods are left out.
func (d *Kubernetes) Inventory(ctx context.Context) ([]runnercontract.InventoryEntry, error) {
	var out []runnercontract.InventoryEntry
	for _, r := range []struct {
		res  k8s.Resource
		kind string
	}{{k8s.ServiceAccounts, "ServiceAccount"}, {k8s.Secrets, "Secret"}} {
		var list struct {
			Items []struct {
				Metadata k8s.ObjectMeta `json:"metadata"`
			} `json:"items"`
		}
		if err := d.Client.List(ctx, r.res, d.Namespace, nil, &list); err != nil {
			return nil, err
		}
		for _, it := range list.Items {
			if it.Metadata.Labels[k8s.LabelRole] == k8s.RoleJob {
				continue
			}
			e := k8s.InventoryEntry(r.kind, d.Namespace, it.Metadata.Name, &it.Metadata)
			out = append(out, runnercontract.InventoryEntry{
				Kind: e.Kind, Namespace: e.Namespace, Name: e.Name, Present: e.Present, ManagedBy: e.ManagedBy, ExternalManager: e.ExternalManager,
			})
		}
	}
	return out, nil
}

// Ensure creates the identity ServiceAccounts and registry pull Secrets the pool needs, each only
// while Stackweaver alone manages its name: the pre-write check runs again here, so a stale report
// never causes a write to an object another manager took over (D8).
func (d *Kubernetes) Ensure(ctx context.Context, objs []runnercontract.EnsureObject) error {
	var errs []error
	for _, o := range objs {
		var res k8s.Resource
		var obj any
		var meta *k8s.ObjectMeta
		switch o.Kind {
		case "ServiceAccount":
			sa := k8s.RenderBindingServiceAccount(d.Namespace, o.Name, o.PoolID, o.Annotations)
			res, obj, meta = k8s.ServiceAccounts, &sa, &sa.ObjectMeta
		case "Secret":
			secret := k8s.RenderPullSecret(d.Namespace, o.Name, o.PoolID, k8s.DockerConfigJSON(o.Registry, o.Username, o.Password))
			res, obj, meta = k8s.Secrets, &secret, &secret.ObjectMeta
		default:
			continue
		}
		var existing struct {
			Metadata k8s.ObjectMeta `json:"metadata"`
		}
		err := d.Client.Get(ctx, res, d.Namespace, o.Name, &existing)
		switch {
		case errors.Is(err, k8s.ErrNotFound):
			// A create, not an apply: an object another manager creates after the read is refused
			// as AlreadyExists rather than taken over, and the next report sees that manager and
			// refuses the clash (D8). The launcher's later writes apply under the same field
			// manager and take the created fields over as their own.
			if err := d.Client.Create(ctx, res, d.Namespace, o.Name, obj, nil); err != nil && !isConflict(err) {
				errs = append(errs, err)
			}
			continue
		case err == nil:
			if werr := k8s.CheckWrite(&existing.Metadata); werr != nil {
				continue
			}
			// The write is conditional on the object as it was read: if another manager took it
			// over in between, the API server refuses the apply instead of letting the launcher
			// force the fields back, and the next report sees the new manager (D8).
			meta.ResourceVersion = existing.Metadata.ResourceVersion
		default:
			errs = append(errs, err)
			continue
		}
		if err := d.Client.Apply(ctx, res, d.Namespace, o.Name, obj, nil); err != nil && !isConflict(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// isConflict reports a 409 from the API server: an object created or changed by someone else
// since the launcher read it, which the next report decides on.
func isConflict(err error) bool {
	var se *k8s.StatusError
	return errors.As(err, &se) && se.Code == http.StatusConflict
}

// endpointPeer is the network policy peer of an address:port.
func endpointPeer(ep string) (k8s.Peer, bool) {
	host, port, err := net.SplitHostPort(ep)
	if err != nil || host == "" {
		return k8s.Peer{}, false
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return k8s.Peer{}, false
	}
	cidr := host + "/32"
	if strings.Contains(host, ":") {
		cidr = host + "/128"
	}
	return k8s.Peer{CIDR: cidr, Port: n}, true
}

type kubernetesRecovery struct {
	pool      k8s.RetainedPool
	inventory []k8s.RetainedCSIIdentity
	attestor  k8s.CSIEncryptionTrust
	policy    k8s.RecoveryPodPolicy
}

type RetainedPodIdentity = k8s.RetainedPodIdentity

// RetainedPodObserver is the node supervisor's read-only Kubernetes view.
type RetainedPodObserver interface {
	ObserveRetainedPod(context.Context, runnercontract.CSIVolumeIdentity, runnercontract.CSIPodBinding, runnercontract.CSIEncryptionTrust) (RetainedPodIdentity, error)
	VerifyIsolation(context.Context, RetainedPodIdentity, k8s.CSIPodAttestor) error
}

func NewRetainedPodObserver(server string, transport *http.Client, token func() (string, error)) RetainedPodObserver {
	return &k8s.Client{Server: server, HTTP: transport, Token: token}
}

func VerifyRetainedPodIsolation(ctx context.Context, observer RetainedPodObserver, pod RetainedPodIdentity, verify func(context.Context, RetainedPodIdentity) error) error {
	return observer.VerifyIsolation(ctx, pod, retainedPodIsolationVerifier(verify))
}

type retainedPodIsolationVerifier func(context.Context, RetainedPodIdentity) error

func (f retainedPodIsolationVerifier) VerifyRetainedPodIsolation(ctx context.Context, pod RetainedPodIdentity) error {
	if f == nil {
		return k8s.ErrUnqualifiedRecovery
	}
	return f(ctx, pod)
}

type RetainedAllocation = k8s.RetainedAllocation

type RetainedVolumePool struct {
	ledger k8s.RetainedPool
}

func NewRetainedVolumePool(server string, transport *http.Client, token func() (string, error), namespace, name, uid string) RetainedVolumePool {
	return RetainedVolumePool{ledger: k8s.RetainedPool{
		Client: &k8s.Client{Server: server, HTTP: transport, Token: token}, Namespace: namespace, Name: name, UID: uid,
	}}
}

func (p RetainedVolumePool) Reserve(ctx context.Context, run string, attempt int, inventory []runnercontract.CSIVolumeIdentity, trust runnercontract.CSIEncryptionTrust) (RetainedAllocation, error) {
	return p.ledger.Reserve(ctx, run, attempt, inventory, trust)
}

func (p RetainedVolumePool) Allocation(ctx context.Context, run string, attempt int) (RetainedAllocation, error) {
	return p.ledger.Allocation(ctx, run, attempt)
}

func (p RetainedVolumePool) Release(ctx context.Context, allocation RetainedAllocation, verify func(context.Context, RetainedAllocation) error) error {
	return p.ledger.Release(ctx, allocation, retainedDisposalVerifier(verify))
}

type retainedDisposalVerifier func(context.Context, RetainedAllocation) error

func (f retainedDisposalVerifier) VerifyRetainedDisposal(ctx context.Context, allocation RetainedAllocation) error {
	if f == nil {
		return k8s.ErrUnqualifiedRecovery
	}
	return f(ctx, allocation)
}

type kubernetesRecoveryConfig struct {
	LedgerNamespace  string                            `json:"ledger_namespace"`
	LedgerName       string                            `json:"ledger_name"`
	LedgerUID        string                            `json:"ledger_uid"`
	Volumes          []k8s.RetainedCSIIdentity         `json:"volumes"`
	StorageAuthority ed25519.PublicKey                 `json:"storage_authority"`
	EncryptionProofs []k8s.SignedCSIEncryptionEvidence `json:"encryption_proofs"`
	AppArmorProfile  string                            `json:"apparmor_profile"`
	RuntimeClass     string                            `json:"runtime_class"`
	NodeLabels       map[string]string                 `json:"node_labels"`
}

func loadKubernetesRecovery(path string, client *k8s.Client, namespace string) (*kubernetesRecovery, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, k8s.ErrUnqualifiedRecovery
	}
	in, err := os.Open(path) //nolint:gosec // the installer mounts this operator-owned declaration read-only
	if err != nil {
		return nil, err
	}
	defer func() { _ = in.Close() }()
	var config kubernetesRecoveryConfig
	decoder := json.NewDecoder(io.LimitReader(in, 256<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, k8s.ErrUnqualifiedRecovery
	}
	if config.RuntimeClass == "" || config.AppArmorProfile == "" || len(config.NodeLabels) == 0 ||
		config.LedgerNamespace == namespace || config.LedgerNamespace == "" || config.LedgerUID == "" || config.LedgerName == "" ||
		len(config.StorageAuthority) != ed25519.PublicKeySize || len(config.Volumes) == 0 {
		return nil, k8s.ErrUnqualifiedRecovery
	}
	for _, v := range config.Volumes {
		if v.Namespace != namespace {
			return nil, k8s.ErrUnqualifiedRecovery
		}
	}
	return &kubernetesRecovery{
		pool:      k8s.RetainedPool{Client: client, Namespace: config.LedgerNamespace, Name: config.LedgerName, UID: config.LedgerUID},
		inventory: config.Volumes,
		attestor:  k8s.CSIEncryptionTrust{Key: config.StorageAuthority, Proofs: config.EncryptionProofs},
		policy:    k8s.RecoveryPodPolicy{AppArmorProfile: config.AppArmorProfile, RuntimeClass: config.RuntimeClass, NodeLabels: config.NodeLabels},
	}, nil
}

func (d *Kubernetes) preparePod(ctx context.Context, req Request, pr k8s.PodRequest) (k8s.Pod, error) {
	if d.recovery == nil || !isContainerMutation(req) {
		return k8s.RenderPod(pr, d.Template), nil
	}
	recovery := d.recovery
	if !pinnedOCIImage(pr.PlatformImage) || pr.UserAssigned || pr.RunAsUser <= 0 ||
		(pr.Image != "" && pr.Image != pr.PlatformImage) ||
		(pr.RuntimeClass != "" && pr.RuntimeClass != recovery.policy.RuntimeClass) {
		return k8s.Pod{}, k8s.ErrUnqualifiedRecovery
	}
	for key, value := range recovery.policy.NodeLabels {
		if selected, exists := d.Template.NodeSelector[key]; exists && selected != value {
			return k8s.Pod{}, k8s.ErrUnqualifiedRecovery
		}
	}
	reservation, err := recovery.pool.Reserve(ctx, req.JobID, req.Attempt, recovery.inventory, recovery.attestor)
	if err != nil {
		return k8s.Pod{}, err
	}
	policy := recovery.policy
	policy.Volume = reservation.Volume
	pr.Env = append(pr.Env, k8s.EnvVar{Name: "STACKWEAVER_OCI_RECOVERY_FILE", Value: "/run/stackweaver-recovery/control/placement.json"})
	return d.Client.PrepareRecoveryPod(ctx, pr, d.Template, policy, recovery.attestor)
}
