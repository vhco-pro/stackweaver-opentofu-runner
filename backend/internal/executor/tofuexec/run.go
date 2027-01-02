// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package tofuexec is the OpenTofu executor (#933, D2): it runs one phase of one run, plan or apply,
// from the artifacts the API serves it, and reports the result. The same code runs in the
// launcher's process for the in-process driver and in a container or pod for every other driver.
package tofuexec

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
	"github.com/michielvha/stackweaver/backend/internal/executor/identity"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/logparser"
	"github.com/michielvha/stackweaver/core/tofu"
	"github.com/zclconf/go-cty/cty"
)

// Job is the phase of a run the executor runs.
type Job struct {
	ID string
	// RunType is the offer's run type: plan, plan-only, plan-destroy, apply or apply-destroy.
	RunType string
	lock    *providerLockCheck
	cache   *cacheUse
	// mask hides the run's sensitive values in what the executor reports; nil hides nothing.
	mask *outputmask.Mask
	// stopAt is when the executor stops the apply itself; zero leaves that to the launcher and the API.
	stopAt time.Time
}

// Options tune an execution; the zero value is what production uses.
type Options struct {
	// Console receives a copy of the engine's output; nil means the process's stdout and stderr.
	Console io.Writer
	// StatusInterval is how often the job's status is polled for a stop; zero means two seconds.
	StatusInterval time.Duration
	// CacheDir is the launcher's read-only copy of the organization's cache; empty for none.
	CacheDir             string
	CacheRemoteExhausted bool
	// MutationSupervisor owns a qualified retained execution scope for guarded applies and destroys.
	MutationSupervisor MutationSupervisor
}

// Result is the outcome of a phase.
type Result struct {
	// Status is what was reported: completed, failed or canceled.
	Status   string
	ExitCode int
	Output   string
	Err      error
	// Manifest is what a completed run installed beyond its cache descriptor.
	Manifest           *runnercontract.CacheManifest
	privateDiagnostics []byte
	mutationProgress   *runnercontract.SignedMutationProgress
	// stateLost says that a state the apply left was neither stored nor kept, or that OpenTofu was killed, so
	// its state can miss what it did last.
	stateLost bool
	warning   string // a line for the job's log, from a supervisor that has no client
}

// stopGrace is how long OpenTofu has to end after its interrupt before it is killed. A variable so tests
// need not wait for it.
var stopGrace = runnercontract.EngineStopGrace

// ownLimitSlack is how long after the run timeout an executor stops an apply itself. Its launcher does so at
// the timeout and reports it; the executor acts only when no launcher did. repository.LostApplyGrace counts on it. A variable so tests can shorten it.
var ownLimitSlack = 30 * time.Second

// errKilled is the end of an OpenTofu that a signal ended: one that ignored its interrupt, or that the system
// killed. It wrote down nothing of the resources it was creating at that moment.
var errKilled = errors.New("OpenTofu was killed before it had finished, so a resource it was creating can be missing from the state. Compare this log with your infrastructure before the next run")

func endedBySignal(state *os.ProcessState) bool {
	if state == nil {
		return false
	}
	status, ok := state.Sys().(syscall.WaitStatus)
	return ok && status.Signaled()
}

var errTimeLimit = errors.New("the apply reached its run timeout and was stopped")

// Execute runs one phase of an OpenTofu run end to end: it fetches the artifacts, runs the engine
// and reports the completion, and returns what it reported.
func Execute(ctx context.Context, c *executor.Client, job Job, opts Options) Result {
	var arts runnercontract.TofuArtifacts
	_, isPlan, _ := phaseArgs(job.RunType, "", "", nil)
	guarded := !isPlan && opts.MutationSupervisor != nil
	var err error
	if guarded {
		err = c.MutationArtifacts(ctx, job.ID, &arts)
	} else {
		err = c.Artifacts(ctx, job.ID, &arts, func() int { return arts.ContractVersion })
	}
	if err != nil {
		_, _, phase := phaseArgs(job.RunType, "", "", nil)
		if errors.Is(err, runnercontract.ErrUnknownVersion) {
			c.ReportRefusal(ctx, job.ID, phase, err)
		} else {
			writeLogLine(ctx, c, job, phase, failureLog(c, phase, "", fmt.Errorf("downloading the run's inputs: %w", err)), io.Discard)
		}
		res := Result{Status: "failed", ExitCode: 1, Err: err, Output: fmt.Sprintf("Failed to download artifacts: %v", err)}
		complete(ctx, c, job, res, "", false, nil)
		return res
	}
	if arts.TimeLimitSeconds > 0 {
		job.stopAt = time.Now().Add(time.Duration(arts.TimeLimitSeconds)*time.Second + ownLimitSlack)
	}
	job.mask = newRunMask(&arts)
	job.lock = &providerLockCheck{assignment: arts.ProviderLock, log: func(line string) {
		_, _, phase := phaseArgs(job.RunType, "", "", nil)
		writeLogLine(ctx, c, job, phase, line+"\n", io.Discard)
	}}
	if job.lock.readonly() {
		for _, name := range []string{"TF_CLI_CONFIG_FILE", "TF_PLUGIN_CACHE_DIR", "TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE"} {
			if os.Getenv(name) != "" {
				job.lock.log("Read-only provider lock mode ignores the launcher setting " + name + ".")
			}
		}
	}
	if guarded || arts.MutationClaim != nil {
		if job.lock.readonly() && arts.Cache != nil {
			job.cache = newCacheUse(c, opts.CacheDir, arts.Cache, "", opts.CacheRemoteExhausted, job.mask)
		}
		res := runPreparedMutation(ctx, c, job, &arts, opts.MutationSupervisor)
		complete(ctx, c, job, res, "", false, nil)
		return res
	}
	arts.PlanOnly = arts.PlanOnly || job.RunType == "plan-only"
	res, planJSON := run(ctx, c, job, &arts, opts)
	var generated *map[string]string
	if isPlan && !arts.PlanOnly && res.Status == "completed" {
		if arts.GeneratedTFCEnvironment == nil {
			arts.GeneratedTFCEnvironment = map[string]string{}
		}
		generated = &arts.GeneratedTFCEnvironment
	}
	complete(ctx, c, job, res, planJSON, arts.PlanOptions != nil && arts.PlanOptions.RefreshOnly, generated)
	return res
}

// complete reports a phase's result, with the plan's resource counts after a successful plan.
func complete(ctx context.Context, c *executor.Client, job Job, res Result, planJSON string, refreshOnly bool, generated *map[string]string) {
	req := runnercontract.JobCompleteRequest{Status: res.Status, ExitCode: res.ExitCode, Output: job.mask.WrappedLines(res.Output), StateLost: res.stateLost, GeneratedTFCEnvironment: generated}
	if job.lock != nil {
		req.ProviderLock = job.lock.observation
	}
	if res.Status == "completed" {
		req.CacheManifest = res.Manifest
	}
	if res.Status == "failed" {
		msg := res.Output
		if res.Err != nil {
			msg = fmt.Sprintf("Execution failed: %v", res.Err)
			if res.Output != "" {
				msg += "\n\nOutput:\n" + res.Output
			}
		}
		req.ErrorMessage = job.mask.WrappedLines(msg)
	}
	if planJSON != "" && res.Status == "completed" {
		meta := parsePlanJSON(planJSON, refreshOnly)
		req.ResourceAdditions = meta.Additions
		req.ResourceChanges = meta.Changes
		req.ResourceDestructions = meta.Destructions
		req.OutputChanges = meta.OutputChanges
		req.HasChanges = meta.HasChanges
		req.PlanJSON = planJSON
	}
	if err := c.Deliver(ctx, job.ID, req); err != nil {
		logger.Warnf("Failed to report the completion of job %s: %v", job.ID, err)
	}
}

// run executes the phase. It watches the job's status and stops the engine when the API says the
// job is over for this executor.
func run(ctx context.Context, c *executor.Client, job Job, arts *runnercontract.TofuArtifacts, opts Options) (res Result, plan string) {
	if job.lock == nil {
		job.lock = &providerLockCheck{assignment: arts.ProviderLock}
	}
	if job.mask == nil {
		job.mask = newRunMask(arts)
	}
	stdout, stderr := io.Writer(os.Stdout), io.Writer(os.Stderr)
	if opts.Console != nil {
		stdout, stderr = opts.Console, opts.Console
	}
	_, _, logPhase := phaseArgs(job.RunType, "", "", nil)
	// reported is for a failure the phase log already shows; failed also writes it there, because the
	// log is all a command line shows of a remote run.
	reported := func(output string, err error) (Result, string) {
		return Result{Status: "failed", ExitCode: 1, Output: output, Err: err}, ""
	}
	failed := func(output string, err error) (Result, string) {
		writeLogLine(ctx, c, job, logPhase, failureLog(c, logPhase, "", job.lock.unreported(err)), stdout)
		return reported(output, err)
	}
	workDir, err := os.MkdirTemp("", "terraform-job-"+job.ID)
	if err != nil {
		return failed("", fmt.Errorf("creating the work directory: %w", err))
	}
	defer func() { _ = os.RemoveAll(workDir) }()
	// Every credential the run materialises (tfvars, identity tokens, the CLI configuration, the CA
	// bundle, the saved plan) goes into one secret directory outside the working tree, shredded on
	// every exit path (AC25).
	secrets, err := executor.NewSecretDir("")
	if err != nil {
		return failed("", err)
	}
	defer func() { _ = secrets.Shred() }()
	planPath := secrets.Path(savedPlanFile)

	if err := materializeSource(ctx, c, job, arts, workDir); err != nil {
		return failed("", err)
	}
	// The organization's cache: fetched entries land beside the work directory, never in it, so
	// nothing of the cache reaches the run's state or a saved plan.
	scratch, err := os.MkdirTemp("", "terraform-cache-"+job.ID)
	if err != nil {
		return failed("", fmt.Errorf("creating the cache directory: %w", err))
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	cache := newCacheUse(c, opts.CacheDir, arts.Cache, scratch, opts.CacheRemoteExhausted, job.mask)
	cache.placeProviders(ctx)

	terraformDir := workDir
	if arts.WorkingDirectory != "" && arts.WorkingDirectory != "." && arts.WorkingDirectory != "/" {
		terraformDir = filepath.Join(workDir, strings.TrimPrefix(arts.WorkingDirectory, "/"))
		// AUD-074: reject a working directory that escapes the per-job temp dir (e.g. "../../etc").
		if terraformDir != workDir && !strings.HasPrefix(terraformDir, workDir+string(os.PathSeparator)) {
			return failed("", fmt.Errorf("invalid working directory (escapes job root): %s", arts.WorkingDirectory))
		}
	}
	if err := validateWorkspaceEngineEnvironment(arts.EnvironmentVars); err != nil {
		return failed("", err)
	}
	var ignored []string
	dataDir, err := prepareManagedTofuDirectory(workDir, terraformDir, &ignored)
	if err != nil {
		return failed("", err)
	}

	// The run's own variables, then what the executor adds: the per-run identities materialised into
	// files, the deployment's mirror block and the job's registry tokens.
	vars, vault, err := runVars(ctx, arts, secrets, cache)
	if err != nil {
		return failed("", err)
	}
	defer vault.Close() //nolint:contextcheck // the revocation outlives a canceled run

	home, removeHome, err := executor.JobHome("")
	if err != nil {
		return failed("", err)
	}
	defer removeHome()
	if home != "" {
		vars["HOME"] = home
	}

	runEnv := tofu.RunEnv
	if job.lock.readonly() {
		runEnv = tofu.ReadonlyRunEnv
	}
	engineEnv := func() []string {
		return append(runEnv(vars), "TF_DATA_DIR="+dataDir, "TF_WORKSPACE=default", "TF_IN_AUTOMATION=1")
	}
	// Init resolves module sources from the configuration before apply reads the saved plan.
	initEnv := engineEnv()
	tfEnv := initEnv
	maskEnvironment(job.mask, initEnv)

	// Of the workspace's variables, a saved-plan apply takes the ephemeral ones alone. The others come
	// from the plan (plannedVariables).
	_, isPlan, _ := phaseArgs(job.RunType, "", "", nil)
	inputs := arts
	if !isPlan && (len(arts.Variables) != 0 || len(arts.GeneratedTFCEnvironment) != 0) {
		names, err := ephemeralVariables(terraformDir)
		if err != nil {
			return failed("", err)
		}
		if len(arts.GeneratedTFCEnvironment) != 0 {
			generated, err := applyTFCEnvironment(terraformDir, arts.GeneratedTFCEnvironment, names)
			if err != nil {
				return failed("", err)
			}
			for key := range arts.GeneratedTFCEnvironment {
				_, keep := generated[key]
				_, configured := arts.EnvironmentVars[key]
				if !keep && !configured {
					delete(vars, key)
				}
			}
			tfEnv = engineEnv()
		}
		inputs = &runnercontract.TofuArtifacts{
			Variables: map[string]string{}, VariablesHCL: arts.VariablesHCL, RunVariableKeys: arts.RunVariableKeys,
		}
		for _, name := range names {
			if value, ok := arts.Variables[name]; ok {
				inputs.Variables[name] = value
			}
		}
	}
	varFile, err := writeTFVars(secrets, inputs)
	if err != nil {
		return failed("", err)
	}
	if err := restoreState(ctx, c, arts, terraformDir); err != nil {
		return failed("", fmt.Errorf("restoring the workspace state: %w", err))
	}

	releases := ""
	if arts.Mirror != nil {
		releases = arts.Mirror.TofuReleasesURL
		// The executor's own download of the engine trusts the mirror block's CA, as the engine and
		// the run's tools do through SSL_CERT_FILE: an air-gapped mirror behind the install's CA.
		if arts.Mirror.CACertificates != "" {
			if err := tofu.SetExtraRootCAs([]byte(arts.Mirror.CACertificates)); err != nil {
				logger.Warnf("The mirror block's CA bundle is unusable: %v", err)
			}
		}
	}
	args, isPlan, logPhase := phaseArgs(job.RunType, planPath, varFile, arts.PlanOptions)

	// Report the engine source or the reason resolution failed before init.
	tfBinary, source, err := cache.tofuBinary(ctx, arts.TofuVersion, releases)
	engine := engineReport(arts.TofuVersion, source, err)
	opening := engine
	if logPhase == "apply" {
		if err != nil {
			opening = c.ApplyLogHeader("") + engine
		} else {
			opening = c.ApplyLogHeader(engine)
		}
	}
	writeLogLine(ctx, c, job, logPhase, opening, stdout)
	if isPlan {
		for _, typ := range ignored {
			writeLogLine(ctx, c, job, logPhase, fmt.Sprintf("Ignoring backend %q: state for this run is stored in the workspace.\n", typ), stdout)
		}
	}
	if warning := vault.Warning(); warning != "" {
		writeLogLine(ctx, c, job, logPhase, vaultWarningLine(warning), stdout)
	}
	if err != nil {
		return reported("", errors.New(strings.TrimSuffix(engine, "\n")))
	}
	// The apply phase applies the plan phase's saved plan as it is (AC6): never a second plan,
	// which would apply something nobody reviewed. OpenTofu refuses a saved plan the state moved
	// past, and that refusal is the run's failure. The plan is fetched before init so init installs
	// the providers the plan selected, under the dependency lock file the plan recorded.
	if !isPlan {
		if arts.Plan == nil {
			return failed("", errors.New("the run has no saved plan from its plan phase to apply; start a new run to plan it"))
		}
		if arts.Plan.StateInput != nil && (arts.StateInput == nil || *arts.Plan.StateInput != *arts.StateInput) {
			return failed("", errors.New("the assigned state differs from the saved plan input"))
		}
		dlCtx, cancelDL := context.WithTimeout(ctx, 10*time.Minute)
		var err error
		if arts.Plan.SHA256 != "" {
			ref := runnercontract.BlobRef{Path: arts.Plan.Path, SizeBytes: arts.Plan.SizeBytes, SHA256: arts.Plan.SHA256}
			err = c.DownloadVerified(dlCtx, ref, "\""+ref.SHA256+"\"", planPath, maxSavedPlanBytes)
		} else {
			err = c.Download(dlCtx, arts.Plan.Path, planPath, maxSavedPlanBytes)
		}
		cancelDL()
		if err != nil {
			return failed("", fmt.Errorf("downloading the saved plan: %w", err))
		}
		if !job.lock.readonly() {
			restorePlanLockFile(planPath, terraformDir)
		}
	}

	var savedPlan string
	if !isPlan {
		savedPlan = planPath
	}
	if err := job.lock.before(terraformDir, savedPlan); err != nil {
		return failed("", err)
	}
	self, err := os.Executable()
	if err != nil {
		return failed("", fmt.Errorf("locating the launcher binary for git credentials: %w", err))
	}
	// init fetches the module sources; private git:: modules get the credential the organization
	// granted the workspace, through the broker, which closes before plan or apply starts (#1384).
	logLine := func(line string) { writeLogLine(ctx, c, job, logPhase, line+"\n", stdout) }
	out, err := initWithGitCredentials(ctx, maskedCredentials{jobGitCredentials{c: c, jobID: job.ID}, job.mask}, secrets.Dir(), self, initEnv, logLine,
		func(env []string, started func(pid int)) ([]byte, error) {
			initArgs := []string{"init", "-no-color", "-input=false", "-reconfigure"}
			if job.lock.readonly() {
				initArgs = append(initArgs, "-lockfile=readonly")
			}
			initCmd := executor.AuxiliaryCommand(ctx, tfBinary, initArgs...)
			initCmd.Dir = terraformDir
			// The run's environment never carries the executor's own (its job token, whatever the
			// host holds): tofu.RunEnv admits only what OpenTofu needs and what the operator passes
			// through, and the broker adds only its socket and Git settings.
			initCmd.Env = env
			// The broker answers only this init's descendants, from the moment it has started.
			return executor.CombinedOutputStarted(ctx, initCmd, started)
		})
	if err := job.lock.after(terraformDir, dataDir, cache, err); err != nil {
		writeLogLine(ctx, c, job, logPhase, failureLog(c, logPhase, string(out), job.lock.unreported(err)), stdout)
		return reported(string(out), fmt.Errorf("initializing OpenTofu: %w", err))
	}
	if err := verifyInitializedBackend(dataDir); err != nil {
		return failed("", err)
	}
	engineSHA, err := selectedEngineDigest(tfBinary)
	if err != nil {
		return failed("", err)
	}
	invocation := managedInvocationFingerprint(arts.TofuVersion)
	if !isPlan && (arts.Plan.StateInput != nil || arts.Plan.InvocationSHA256 != "") && arts.Plan.InvocationSHA256 != invocation {
		return failed("", errors.New("the saved plan's engine or backend binding differs from this job; start a new plan"))
	}
	cache.reportProviders(terraformDir)

	var planned []logparser.PlannedResource
	if !isPlan {
		planJSON, err := extractPlanJSON(ctx, tfBinary, terraformDir, tfEnv, planPath)
		if err != nil {
			logger.Warnf("Reading the saved plan before its apply: %s", job.mask.WrappedLines(err.Error()))
		} else {
			planned = plannedResources(planJSON)
			file, err := writePlannedVariables(secrets, arts.TofuVersion, []byte(planJSON))
			if err != nil {
				return failed("", err)
			}
			args = withPlannedVariables(args, file)
		}
	}

	if err := verifyPlanningStateFile(arts.StateInput, terraformDir); err != nil {
		return failed("", err)
	}
	if err := verifyInitializedBackend(dataDir); err != nil {
		return failed("", err)
	}
	currentEngineSHA, err := selectedEngineDigest(tfBinary)
	if err != nil {
		return failed("", err)
	}
	if currentEngineSHA != engineSHA {
		return failed("", errors.New("the OpenTofu executable changed before the operation could start"))
	}
	if !isPlan && arts.Plan.SHA256 != "" {
		if err := verifyArtifactDigest(planPath, arts.Plan.SHA256, maxSavedPlanBytes); err != nil {
			return failed("", fmt.Errorf("verifying the saved plan before apply: %w", err))
		}
	}

	runCtx, cancelRun := context.WithCancelCause(ctx)
	defer cancelRun(nil)
	interval := opts.StatusInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	go c.WatchCancellation(runCtx, job.ID, interval, cancelRun)
	if !isPlan && !job.stopAt.IsZero() {
		defer time.AfterFunc(time.Until(job.stopAt), func() { cancelRun(errTimeLimit) }).Stop()
	}

	cmd := executor.AuxiliaryCommand(runCtx, tfBinary, args...)
	cmd.Dir = terraformDir
	cmd.Env = tfEnv
	// TFE-compatible: SIGINT on cancel, so OpenTofu saves state for resources it already changed.
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return cmd.Process.Signal(syscall.SIGINT)
		}
		return nil
	}
	cmd.WaitDelay = stopGrace

	fullOutput := executor.NewTail(executor.MaxReportedOutput)
	// API cancellation stops the engine. Log delivery uses the placement's grace.
	streamer := newStreamWriter(ctx, c, job.ID, logPhase, planned)
	output := newEngineOutput(job.mask, streamer, fullOutput, stdout, stderr)
	cmd.Stdout, cmd.Stderr = output.stdout, output.stderr
	// The log opens with what the organization's cache supplied (AC33).
	if line := cache.summary(); line != "" {
		_, _ = cmd.Stdout.Write([]byte(line))
	}

	var restored restoredState
	if !isPlan {
		restored = readRestoredState(terraformDir)
	}
	runErr := executor.Run(runCtx, cmd)
	output.flush()

	// Fix the command's outcome before delivering state and logs. A stop during that delivery
	// cannot interrupt an apply that already succeeded.
	cause := context.Cause(runCtx)
	stopped := runErr != nil && (errors.Is(cause, executor.ErrJobStopped) || ctx.Err() != nil)
	var interrupted chan bool
	if stopped {
		// Check the reason while state and logs are being delivered, within the same kill grace.
		interrupted = make(chan bool, 1)
		go func() { interrupted <- c.Interrupted(ctx, job.ID, cause) }()
	}

	// However an apply ended, the state it left is the only record of what it changed: a failed or
	// stopped one has often created resources already. It is stored before the outcome is decided: an
	// apply without a stored state never completed. Start the upload while the log sender is running
	// so it can use the time left before a forced stop.
	var stateErr error
	if !isPlan {
		logState := func(line string) {
			line = job.mask.WrappedLines(line)
			_, _ = io.WriteString(stdout, line)
			streamer.writeDiagnostic(line)
		}
		killed := endedBySignal(cmd.ProcessState)
		var lost bool
		lost, stateErr = saveState(ctx, c, job.ID, terraformDir, restored, runErr == nil, !killed, logState)
		if killed {
			lost, stateErr = true, errors.Join(errKilled, stateErr)
		}
		if stateErr != nil {
			logState("Stackweaver: " + stateErr.Error() + "\n")
		}
		defer func() { res.stateLost = lost }()
	}
	streamer.close()

	if stopped {
		if <-interrupted {
			return reported(fullOutput.String(), executor.ErrInterrupted)
		}
		return Result{Status: "canceled", ExitCode: 1, Output: fullOutput.String(), Err: runErr}, ""
	}

	if runErr != nil && errors.Is(cause, errTimeLimit) {
		return reported(fullOutput.String(), errors.Join(errTimeLimit, stateErr))
	}

	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			return failed(fullOutput.String(), errors.Join(runErr, stateErr))
		}
		exitCode = exitErr.ExitCode()
	}

	var planJSON string
	if isPlan && exitCode == 0 {
		var err error
		if planJSON, err = extractPlanJSON(ctx, tfBinary, terraformDir, tfEnv, planPath); err != nil {
			// Without its details the API would record a plan with no changes (#1456).
			return failed(fullOutput.String(), err)
		}
		// The saved plan waits in the API for the apply phase; a plan-only run is never applied.
		if !arts.PlanOnly {
			if err := verifyInitializedBackend(dataDir); err != nil {
				return failed(fullOutput.String(), err)
			}
			// The installed modules go first: the plan's upload names their digest and finalizes
			// with them, for guarded apply to restore (#1384).
			modulesSHA, err := uploadPlanModules(ctx, c, dataDir, job.ID, logLine)
			if err != nil {
				return failed(fullOutput.String(), err)
			}
			if err := uploadPlan(ctx, c, planPath, job.ID, invocation, engineSHA, modulesSHA); err != nil {
				return failed(fullOutput.String(), err)
			}
		}
	}
	if stateErr != nil {
		return reported(fullOutput.String(), stateErr)
	}
	status := "completed"
	if exitCode != 0 {
		status = "failed"
	}
	return Result{Status: status, ExitCode: exitCode, Output: fullOutput.String(), Manifest: cache.report()}, planJSON
}

// phaseArgs maps an offer's run type to the OpenTofu command. Destroy runs follow the same
// two-phase flow as plan-and-apply: the plan phase saves its plan, the apply phase applies it.
func phaseArgs(runType, planPath, varFile string, options *runnercontract.TofuPlanOptions) (args []string, isPlan bool, logPhase string) {
	plan := func(extra ...string) []string {
		a := append([]string{"plan"}, extra...)
		if options != nil {
			for _, target := range options.TargetAddrs {
				a = append(a, "-target="+target)
			}
			for _, replacement := range options.ReplaceAddrs {
				a = append(a, "-replace="+replacement)
			}
			if options.RefreshOnly {
				a = append(a, "-refresh-only")
			}
			if options.SkipRefresh {
				a = append(a, "-refresh=false")
			}
		}
		a = append(a, "-no-color", "-input=false", "-out="+planPath)
		if varFile != "" {
			a = append(a, "-var-file="+varFile)
		}
		return a
	}
	switch runType {
	case "plan-destroy":
		return plan("-destroy"), true, "plan"
	case "apply", "apply-destroy":
		args := []string{"apply", "-no-color", "-input=false"}
		if varFile != "" {
			args = append(args, "-var-file="+varFile)
		}
		return append(args, planPath), false, "apply"
	default: // plan, plan-only
		return plan(), true, "plan"
	}
}

// materializeSource places the configuration in workDir: the tarball (inline or as a blob), or a
// clone for an agent that predates snapshots.
func materializeSource(ctx context.Context, c *executor.Client, job Job, arts *runnercontract.TofuArtifacts, workDir string) error {
	switch {
	case arts.ConfigTarballBlob != nil:
		data, err := c.Blob(ctx, *arts.ConfigTarballBlob)
		if err != nil {
			return err
		}
		if err := ExtractTarGz(data, workDir); err != nil {
			return fmt.Errorf("extracting the configuration tarball: %w", err)
		}
	case arts.ConfigTarball != "":
		data, err := base64.StdEncoding.DecodeString(arts.ConfigTarball)
		if err != nil {
			return fmt.Errorf("decoding the configuration tarball: %w", err)
		}
		if err := ExtractTarGz(data, workDir); err != nil {
			return fmt.Errorf("extracting the configuration tarball: %w", err)
		}
	default:
		// The executor never clones (#933, decision 18): a VCS-backed run starts from the
		// configuration version a configuration_snapshot work item captured.
		logger.Warnf("No configuration for job %s", job.ID)
	}
	return nil
}

// writeTFVars writes the run's variables into the secret directory and returns the file the engine
// reads with -var-file, or "" when the run has none. AUD-022: HCL-typed variables are written
// unquoted. Every other variable is a string and is written as an HCL string literal with HCL's own
// escaping: a quoted HCL string is a template, in which ${ and %{ start a sequence, and it knows
// fewer escapes than Go does. So the template markers of a stored value reach the engine as text.
//
// It is the text the engine reads, not the stored bytes: an HCL string is Unicode in composed form,
// so a decomposed character arrives composed, and a byte sequence that is not UTF-8 arrives as the
// replacement character.
func writeTFVars(secrets *executor.SecretDir, arts *runnercontract.TofuArtifacts) (string, error) {
	if len(arts.Variables) == 0 {
		return "", nil
	}
	hcl := make(map[string]bool, len(arts.VariablesHCL))
	for _, key := range arts.VariablesHCL {
		hcl[key] = true
	}
	var b bytes.Buffer
	for _, key := range slices.Sorted(maps.Keys(arts.Variables)) {
		// A key and an HCL value are written as they are, so each is checked here as well: a stored
		// one can be older than the API's check of new ones. The run fails rather than run without
		// a variable its author set. A refused key is not shown, in whole or in part: it may be a
		// value typed into the wrong field, and the run's readers need not be the variable's.
		if err := tofu.CheckVariableName(key); err != nil {
			return "", fmt.Errorf("a Terraform variable of this run cannot be passed to the engine: %w; rename it in the workspace or the variable set that holds it", err)
		}
		value := arts.Variables[key]
		b.WriteString(key + " = ")
		if hcl[key] {
			if slices.Contains(arts.RunVariableKeys, key) {
				if err := tofu.CheckRunExpression(value); err != nil {
					return "", fmt.Errorf("checking the HCL expression for run variable %s: %w", key, err)
				}
			} else if err := tofu.CheckExpression(value); err != nil {
				return "", fmt.Errorf("the value of Terraform variable %s is marked HCL: %w; correct the value, or unmark it to pass it as text", key, err)
			}
			// In parentheses a line break is space, as it is to the check above, so an
			// expression that spans lines stays one value.
			b.WriteString("(" + value + "\n)")
		} else {
			b.Write(hclwrite.TokensForValue(cty.StringVal(value)).Bytes())
		}
		b.WriteByte('\n')
	}
	return secrets.Write("stackweaver.tfvars", b.Bytes())
}

// restoreState writes the workspace's latest state into dir, inline or from a blob.
func restoreState(ctx context.Context, c *executor.Client, arts *runnercontract.TofuArtifacts, dir string) error {
	var data []byte
	switch {
	case arts.StateBlob != nil:
		b, err := c.Blob(ctx, *arts.StateBlob)
		if err != nil {
			return err
		}
		data = b
	case arts.StateJSON != "":
		b, err := base64.StdEncoding.DecodeString(arts.StateJSON)
		if err != nil {
			return fmt.Errorf("decoding the state: %w", err)
		}
		data = b
	default:
		if arts.StateInput != nil && arts.StateInput.VersionID != "" {
			return errors.New("the state assigned to this attempt was not delivered")
		}
		return nil
	}
	if len(data) == 0 {
		return errors.New("workspace state is empty")
	}
	return os.WriteFile(filepath.Join(dir, "terraform.tfstate"), data, 0o600)
}

func verifyPlanningStateFile(input *runnercontract.PlanStateDescriptor, dir string) error {
	if input == nil {
		return nil
	}
	path := filepath.Join(dir, "terraform.tfstate")
	if input.VersionID == "" {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errors.New("a state file appeared in an attempt planned without state")
	}
	const maxRecoveryStateBytes = 512 << 20
	if err := verifyArtifactDigest(path, input.SHA256, maxRecoveryStateBytes); err != nil {
		return fmt.Errorf("verifying the restored state before execution: %w", err)
	}
	return nil
}

func verifyArtifactDigest(path, expected string, limit int64) error {
	file, err := os.Open(path) //nolint:gosec // G304: the plan or state file is inside the run work directory
	if err != nil {
		return fmt.Errorf("opening the bound artifact: %w", err)
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(file, limit+1))
	if err != nil {
		return fmt.Errorf("hashing the bound artifact: %w", err)
	}
	if size == 0 || size > limit || hex.EncodeToString(hash.Sum(nil)) != expected {
		return errors.New("the local artifact differs from the assigned bytes")
	}
	return nil
}

// extractPlanJSON reads the saved plan back with `tofu show -json`. Its error never holds what the
// command wrote to stdout, which can be part of a plan with sensitive values.
func extractPlanJSON(ctx context.Context, tfBinary, dir string, env []string, planPath string) (string, error) {
	show := executor.AuxiliaryCommand(ctx, tfBinary, "show", "-json", planPath)
	show.Dir = dir
	show.Env = env
	var stderr bytes.Buffer
	show.Stderr = &stderr
	out, err := executor.Output(ctx, show)
	if err != nil {
		return "", fmt.Errorf("reading the saved plan with tofu show: %s: %w", strings.TrimSpace(stderr.String()), err)
	}
	if !json.Valid(out) {
		return "", errors.New("reading the saved plan with tofu show: its output is not valid JSON")
	}
	return string(out), nil
}

// maxStateBytes bounds a state the executor reads; the API refuses larger uploads. maxKeptBytes bounds
// a state file it has kept instead, which it never reads into memory: the API's limit for those.
// Variables so that a test can lower them.
var (
	maxStateBytes int64 = 512 << 20
	maxKeptBytes  int64 = 1 << 30
)

// errStateTooLarge is a state file over maxStateBytes.
var errStateTooLarge = errors.New("the state is too large")

// openStateFile opens a state file in a run's directory and returns its size, or no file when it is
// missing or empty. OpenTofu creates the file empty when it locks the state, before it writes any.
//
// What ran there may have left anything under the name. The normal state may be a relative link inside
// the directory; a link out of it, or one with an absolute target, is refused. The emergency file is
// OpenTofu's own and never a link, so one is refused: it could name an older state. Only a regular file
// is opened for reading, because a pipe could block forever.
func openStateFile(dir, name string) (file *os.File, size int64, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = root.Close() }()
	if named, err := root.Lstat(name); err == nil && name == managedEmergencyFile && !named.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%s is not a regular file", name)
	}
	file, err = root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	info, err := file.Stat()
	switch {
	case err != nil:
		err = fmt.Errorf("examining %s: %w", name, err)
	case !info.Mode().IsRegular():
		err = fmt.Errorf("%s is not a regular file", name)
	case info.Size() > 0:
		return file, info.Size(), nil
	}
	_ = file.Close()
	return nil, 0, err
}

// readStateFile reads a state file in a run's directory, or returns nil when it is missing or empty. Its
// size is checked before it is read into memory.
func readStateFile(dir, name string) ([]byte, error) {
	file, size, err := openStateFile(dir, name)
	if file == nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	tooLarge := fmt.Errorf("%w: %s is larger than %d bytes", errStateTooLarge, name, maxStateBytes)
	if size > maxStateBytes {
		return nil, tooLarge
	}
	data, err := io.ReadAll(io.LimitReader(file, maxStateBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", name, err)
	}
	if int64(len(data)) > maxStateBytes {
		return nil, tooLarge
	}
	return data, nil
}

// otherStateFiles opens what an apply left beside candidate, the state it can store, or beside nothing:
// files that are too large to become current, cut off, or do not continue the state the apply started
// from. They too can be the only record of what the apply did. A file that holds the restored state or
// candidate is left out. unusable says what is wrong with them. all is false when one cannot be kept: it is
// no regular file, cannot be read or is too large. The caller closes the files.
func otherStateFiles(dir string, restored restoredState, candidate []byte, unusable error) (files []executor.StateFile, all bool) {
	all = true
	for _, name := range []string{managedStateFile, managedEmergencyFile} {
		file, size, err := openStateFile(dir, name)
		if file == nil {
			all = all && err == nil // what is no regular file is not opened
			continue
		}
		f := executor.StateFile{File: file, Size: size, Err: unusable}
		sum := sha256.New()
		if size > maxKeptBytes { // before it is read: a sparse file can be of any size
			err = errStateTooLarge
		} else {
			_, err = io.Copy(sum, io.NewSectionReader(file, 0, size))
		}
		sum.Sum(f.SHA256[:0])
		unchanged := name == managedStateFile && restored.known && restored.stateHeader != nil && restored.digest == hex.EncodeToString(f.SHA256[:])
		if err != nil || unchanged || candidate != nil && f.SHA256 == sha256.Sum256(candidate) {
			_ = file.Close()
			all = all && err == nil
			continue
		}
		f.Reason = keptFileReason(dir, name)
		files = append(files, f)
	}
	return files, all
}

// keptFileReason is the code a state file is kept with, by what keeps it from becoming current.
func keptFileReason(dir, name string) string {
	data, err := readStateFile(dir, name)
	if errors.Is(err, errStateTooLarge) {
		return runnercontract.ErrorCodeStatePublicationSize
	}
	if _, incomplete := describeState(data, name); err != nil || incomplete != nil {
		return runnercontract.ErrorCodeStateInvalid
	}
	return runnercontract.ErrorCodeStateSuperseded
}

// stateHeader is what tells one state from another. serial is -1 when the state names none that can be
// compared, and lineage is empty when it names none.
type stateHeader struct {
	digest  string
	serial  int64
	lineage string
}

// describeState reads the header of a state, or returns nil for no data. Its error says that data is not
// one complete JSON document, as when the file was cut off.
func describeState(data []byte, name string) (*stateHeader, error) {
	if len(data) == 0 {
		return nil, nil //nolint:nilnil // no state is an ordinary answer
	}
	sum := sha256.Sum256(data)
	header := &stateHeader{digest: hex.EncodeToString(sum[:]), serial: -1}
	var state struct {
		Serial  json.RawMessage `json:"serial"`
		Lineage json.RawMessage `json:"lineage"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return header, fmt.Errorf("%s is not a complete state: %w", name, err)
	}
	var serial int64
	if len(state.Serial) > 0 && string(state.Serial) != "null" && json.Unmarshal(state.Serial, &serial) == nil {
		header.serial = serial
	}
	_ = json.Unmarshal(state.Lineage, &header.lineage) // one that is not text cannot be compared
	return header, nil
}

// restoredState is the state an apply started from, nil for none. known is false when it could not be
// read, and then nothing the apply leaves counts as unchanged.
type restoredState struct {
	*stateHeader
	known bool
}

func readRestoredState(dir string) restoredState {
	data, err := readStateFile(dir, managedStateFile)
	if err != nil {
		logger.Warnf("Reading the restored state: %v", err)
		return restoredState{}
	}
	header, err := describeState(data, managedStateFile)
	if err != nil {
		logger.Warnf("Reading the restored state: %v", err)
	}
	return restoredState{stateHeader: header, known: true}
}

// unchanged reports whether left is the state the apply started from, or there is none before and after.
func (r restoredState) unchanged(left *stateHeader) bool {
	if !r.known || r.stateHeader == nil || left == nil {
		return r.known && r.stateHeader == nil && left == nil
	}
	return r.digest == left.digest
}

// continuedBy reports whether an emergency state can follow the restored one.
func (r restoredState) continuedBy(left *stateHeader) bool {
	return r.stateHeader == nil || (r.lineage == "" || r.lineage == left.lineage) && left.serial >= r.serial
}

// errNoState is an apply that left nothing where a state has to be. OpenTofu writes a state even for
// an empty configuration.
var errNoState = errors.New("the engine left no state")

// leftState returns the state an apply left in dir, or nil when it changed nothing: it failed and left
// the state it started from, or none.
//
// A successful apply left its state in the normal file, which is stored as it is: whether it is a valid
// state is for the API to say.
//
// When OpenTofu cannot save its state, the apply fails, the new state is in the emergency file and the
// normal one is as it was. A configuration that contains an emergency file is refused before the run,
// so one found here was written during the apply. After a failed or stopped apply the newest complete
// file is stored: the emergency file can be cut off, as on a full disk, or older than a normal state the
// apply did save. Serials of two lineages do not compare, so there the normal state wins.
//
// The files are examined one at a time and only the chosen one is kept, because a state can be large.
// With a state, an error describes the file that could not be used.
func leftState(dir string, restored restoredState, succeeded bool) ([]byte, error) {
	data, normalErr := readStateFile(dir, managedStateFile)
	if succeeded && len(data) > 0 {
		return data, nil
	}
	normal, err := describeState(data, managedStateFile)
	unchanged := normalErr == nil && restored.unchanged(normal)
	if err != nil && !unchanged {
		normal, normalErr = nil, err
	}
	data, emergencyErr := readStateFile(dir, managedEmergencyFile)
	emergency, err := describeState(data, managedEmergencyFile)
	switch {
	case err != nil:
		emergency, emergencyErr = nil, err
	case emergency != nil && emergency.serial < 0:
		// OpenTofu always writes a serial, so this is not its state.
		emergency, emergencyErr = nil, fmt.Errorf("%s names no serial", managedEmergencyFile)
	case emergency != nil && !restored.continuedBy(emergency):
		emergency, emergencyErr = nil, fmt.Errorf("%s does not continue the state this apply started from", managedEmergencyFile)
	}
	err = errors.Join(normalErr, emergencyErr)
	switch {
	case emergency != nil && (normal == nil || unchanged || emergency.lineage == normal.lineage && emergency.serial >= normal.serial):
		return data, err
	case !succeeded && unchanged, normal == nil && err != nil:
		return nil, err
	case normal == nil:
		return nil, errNoState
	}
	data, readErr := readStateFile(dir, managedStateFile)
	if readErr != nil {
		return nil, errors.Join(err, readErr)
	}
	if again, _ := describeState(data, managedStateFile); again == nil || again.digest != normal.digest {
		return nil, errors.Join(err, fmt.Errorf("%s changed while it was read", managedStateFile))
	}
	return data, err
}

// saveState delivers everything an apply left as its state, and holds on to it until the API has stored
// it, has kept it, refuses both or the job is stopped. The state that can become current goes first. The
// last delivery is marked final only when nothing the engine left is missing and whole says that the engine
// ended by itself, because the API then takes the state as all that this apply did. lost reports that
// something the engine left is missing. The error is written for the person
// reading the run.
func saveState(ctx context.Context, c *executor.Client, jobID, dir string, restored restoredState, succeeded, whole bool, logLine func(string)) (lost bool, err error) {
	data, unusable := leftState(dir, restored, succeeded)
	if data == nil && unusable == nil {
		return false, nil
	}
	all := true
	var kept *executor.StateKeptError
	if data != nil {
		err = c.SaveState(ctx, jobID, data, whole && unusable == nil, func(err error) {
			logLine(fmt.Sprintf("Stackweaver: storing the state failed and is being retried until this run is stopped: %v\n", err))
		})
		switch {
		case errors.As(err, &kept):
			err = keptStateError(kept)
		case err != nil:
			all = false
			err = fmt.Errorf("the state could not be stored or kept, so the workspace can still have the state from before this apply. "+
				"The only copy was %s or %s in the executor's work directory %s, which goes when the executor exits. "+
				"Compare this log with your infrastructure before the next run: %w", managedStateFile, managedEmergencyFile, dir, err)
		}
	}
	if unusable == nil {
		return !all, err
	}
	// Only now, because reading a large file takes time that the state above must not wait for.
	files, opened := otherStateFiles(dir, restored, data, unusable)
	defer func() {
		for _, f := range files {
			_ = f.File.Close()
		}
	}()
	if data != nil && opened && len(files) == 0 {
		return !all, err
	}
	all = all && opened

	keepErr := c.KeepStateFiles(ctx, jobID, files, whole && all)
	allKept := all && (keepErr == nil || errors.As(keepErr, &kept))
	if keepErr == nil || allKept {
		keepErr = unusable
	}
	if data != nil {
		logger.Warnf("Job %s left a state file that could not be used: %v", jobID, unusable)
		other := fmt.Errorf("the engine also left a state file that could not be used and could not be kept. "+
			"Compare this log with your infrastructure before the next run: %w", keepErr)
		if allKept {
			other = fmt.Errorf("the engine also left a state file that could not be used (%w). Stackweaver kept it: someone with full access to the workspace's state "+
				"can download it from the workspace's States tab. Compare this log with your infrastructure before the next run", unusable)
		}
		return !allKept, errors.Join(err, other)
	}
	switch {
	case allKept && kept != nil:
		return false, keptStateError(kept)
	case allKept && len(files) > 0:
		return false, nil // the API had stored it already
	}
	return true, fmt.Errorf("the state could not be stored, so the workspace can still have the state from before this apply. "+
		"Compare this log with your infrastructure before the next run: %w", keepErr)
}

func keptStateError(kept *executor.StateKeptError) error {
	return fmt.Errorf("the state this apply left was not made the workspace's current state (%s), so the workspace does not show what this apply did. "+
		"Stackweaver kept the state: someone with full access to the workspace's state can download it from the workspace's States tab and bring it back. "+
		"Compare this log with your infrastructure before the next run", kept.Reason)
}

// writeLogLine copies executor output, masked, to the console and the run's phase log.
func writeLogLine(ctx context.Context, c *executor.Client, job Job, phase, line string, console io.Writer) {
	line = job.mask.WrappedLines(line)
	_, _ = io.WriteString(console, line)
	sendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := c.Output(sendCtx, job.ID, runnercontract.JobOutputRequest{Output: line, Stream: phase}); err != nil {
		logger.Warnf("Failed to send job output: %v", err)
	}
}

// failureLog is what the phase log says of a failure: the command's output, then err, unless err is
// only the exit status of a command whose output says why.
func failureLog(c *executor.Client, phase, output string, err error) string {
	log := ""
	if phase == "apply" {
		log = c.ApplyLogHeader("")
	}
	if output != "" {
		log += strings.TrimSuffix(output, "\n") + "\n"
	}
	var exit *exec.ExitError
	if output == "" || !errors.As(err, &exit) {
		log += fmt.Sprintf("\nError: %v\n", err)
	}
	return log
}

// savedPlanFile is the saved plan's name in the run's secret directory.
const savedPlanFile = "tfplan"

// maxSavedPlanBytes bounds a saved plan download; the API refuses larger uploads.
const maxSavedPlanBytes = 256 << 20

// uploadPlan hands the plan phase's saved plan to the API for the apply phase. A plan that cannot
// be stored fails the phase: the apply would otherwise have nothing to apply.
func uploadPlan(ctx context.Context, c *executor.Client, planPath, jobID, invocation, engineSHA, modulesSHA string) error {
	data, err := os.ReadFile(planPath) //nolint:gosec // G304: inside the job's own secret dir
	if err != nil {
		return fmt.Errorf("reading the saved plan: %w", err)
	}
	upCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), executor.ArtifactUploadTimeout)
	defer cancel()
	if err := c.UploadBoundPlanWithModules(upCtx, jobID, data, invocation, engineSHA, modulesSHA); err != nil {
		return fmt.Errorf("uploading the saved plan: %w", err)
	}
	return nil
}

// plannedResources are the saved plan's resource changes, read with `tofu show -json`, which an
// apply's phase state starts from.
// restorePlanLockFile writes the dependency lock file a saved plan recorded into the working
// directory, so the apply phase's init selects exactly the provider packages the plan phase did.
// Without it a provider the cache supplied in one phase and the registry in the other leaves lock
// files with different hash sets, which OpenTofu refuses as an inconsistent dependency lock file.
// A plan that is no zip, or holds no lock file, leaves the configuration's.
func restorePlanLockFile(planPath, terraformDir string) {
	zr, err := zip.OpenReader(planPath)
	if err != nil {
		return
	}
	defer func() { _ = zr.Close() }()
	for _, f := range zr.File {
		if f.Name != cachedesc.LockFileName {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return
		}
		data, err := io.ReadAll(io.LimitReader(rc, 1<<20))
		_ = rc.Close()
		if err != nil {
			return
		}
		if err := os.WriteFile(filepath.Join(terraformDir, cachedesc.LockFileName), data, 0o600); err != nil {
			logger.Warnf("Restoring the saved plan's dependency lock file: %v", err)
		}
		return
	}
}

func plannedResources(planJSON string) []logparser.PlannedResource {
	var plan map[string]any
	if err := json.Unmarshal([]byte(planJSON), &plan); err != nil {
		return nil
	}
	return logparser.ExtractPlannedResourcesFromPlanOutput(plan)
}

// runVars is the environment the run's tofu processes get beyond what tofu.RunEnv inherits: the
// run's own variables, its per-run identities materialised into files in the working directory,
// the deployment's mirror block and the job's registry tokens. A run variable wins over the mirror
// block and over the job's token for the platform's own registry: that token reads the registry only,
// and OpenTofu has one credential per host, so a run that reads another workspace's state from the
// platform names its own. An identity that cannot be materialised fails the run, because a run
// without it would act as whatever identity the machine has. The caller closes the Vault session once
// the run's processes have ended.
func runVars(ctx context.Context, arts *runnercontract.TofuArtifacts, secrets *executor.SecretDir, cache *cacheUse) (map[string]string, *identity.VaultSession, error) {
	vars := map[string]string{}
	mirror, err := executor.MirrorEnv(arts.Mirror, secrets.Dir())
	if err != nil {
		return nil, nil, err
	}
	maps.Copy(vars, mirror)
	networkMirror := ""
	if arts.Mirror != nil {
		networkMirror = arts.Mirror.ProviderNetworkMirror
	}
	cfg := providerInstallation(networkMirror, cache.mirror, cache.include)
	cache.source = "registry"
	if networkMirror != "" {
		cache.source = "mirror"
	}
	if cfg == "" && arts.ProviderLock != nil && arts.ProviderLock.Mode == "readonly" {
		cfg = "provider_installation {\n  direct {}\n}\n"
	}
	if cfg == "" && os.Getenv("TF_CLI_CONFIG_FILE") != "" {
		cache.source = "unknown"
	}
	if cfg != "" {
		path, err := secrets.Write("stackweaver.tofurc", []byte(cfg))
		if err != nil {
			return nil, nil, fmt.Errorf("writing the CLI configuration: %w", err)
		}
		if inherited := os.Getenv("TF_CLI_CONFIG_FILE"); inherited != "" && (arts.ProviderLock == nil || arts.ProviderLock.Mode != "readonly") {
			logger.Warnf("The run's provider installation replaces the runner's TF_CLI_CONFIG_FILE %s for this run", inherited)
		}
		vars["TF_CLI_CONFIG_FILE"] = path
	}
	maps.Copy(vars, arts.GeneratedTFCEnvironment)
	maps.Copy(vars, arts.EnvironmentVars)
	if err := identity.MaterializeAWSWebIdentityToken(vars, secrets.Dir()); err != nil {
		return nil, nil, fmt.Errorf("writing the AWS web identity token: %w", err)
	}
	if err := identity.MaterializeAzureFederatedToken(vars, secrets.Dir()); err != nil {
		return nil, nil, err
	}
	if err := identity.MaterializeGCPWorkloadIdentity(vars, secrets.Dir()); err != nil {
		return nil, nil, fmt.Errorf("writing the GCP workload identity configuration: %w", err)
	}
	vault, err := identity.MaterializeVaultToken(ctx, vars, secrets.Dir())
	if err != nil {
		return nil, nil, fmt.Errorf("logging in to Vault with the run's identity: %w", err)
	}
	defer vault.CloseOnPanic() //nolint:contextcheck // the revocation outlives a canceled run
	if arts.Registry != nil {
		for _, h := range arts.Registry.Hosts {
			if h.Host != "" && h.Token != "" && !setsHostToken(arts.EnvironmentVars, h.Host) {
				vars[runnercontract.TofuTokenEnvName(h.Host)] = h.Token
			}
		}
	}
	return vars, vault, nil
}

// setsHostToken reports whether vars holds a token for host under any variable name OpenTofu reads as
// that host's: after TF_TOKEN_, a double underscore or a hyphen is a hyphen, a single underscore is a
// period, and case does not count.
func setsHostToken(vars map[string]string, host string) bool {
	decode := strings.NewReplacer("__", "-", "_", ".")
	for name, value := range vars {
		encoded, ok := strings.CutPrefix(name, "TF_TOKEN_")
		if ok && value != "" && strings.EqualFold(decode.Replace(encoded), host) {
			return true
		}
	}
	return false
}

// vaultWarningLine is the log line of a run that goes on without a Vault token.
func vaultWarningLine(warning string) string {
	return warning + " To make this an error, set the environment variable TFC_VAULT_PROVIDER_AUTH=true on the workspace.\n"
}
