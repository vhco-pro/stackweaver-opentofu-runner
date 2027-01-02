// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package ansibleexec is the Ansible executor (#933, D2): it runs one Ansible job from the
// artifacts the API serves it, streams the play's output and events, and reports the result. The
// same code runs in the launcher's process for the in-process driver and inside a container or
// pod, as the ansible-runner binary's `executor` subcommand, for every other driver.
package ansibleexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/identity"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// Job is the Ansible job the executor runs.
type Job struct {
	ID string
}

// Options tune an execution; the zero value is what production uses.
type Options struct {
	// CacheDir is the launcher's read-only copy of the organization's cache; empty for none.
	CacheDir             string
	CacheRemoteExhausted bool
	// WorkRoot is where the job's work directory is made; empty means the system temp directory.
	WorkRoot string
	// StatusInterval is how often the job's status is polled for a stop; zero means two seconds.
	StatusInterval time.Duration
}

// Result is the outcome of a job.
type Result struct {
	// Status is what was reported: completed, failed or canceled.
	Status       string
	ErrorMessage string
	// TimedOut is true for a job whose play was stopped by the executor's own timer.
	TimedOut bool
	// Manifest is what a completed job installed beyond its cache descriptor.
	Manifest *runnercontract.CacheManifest
	// Artifacts is what the play published for the run, and ArtifactsDropped the size of a
	// publication that was refused. A job whose play did not end by itself has neither.
	Artifacts        json.RawMessage
	ArtifactsDropped int
	// Recap is the play's last recap line, "" when it wrote none.
	Recap string
}

// maxPlaybookSnapshotBytes matches the API cap on a compressed playbook archive.
const maxPlaybookSnapshotBytes = runnercontract.MaxPlaybookSnapshotBytes

// Execute runs one Ansible job end to end: it fetches the artifacts, runs the play and reports the
// completion, and returns what it reported.
func Execute(ctx context.Context, c *executor.Client, job Job, opts Options) Result {
	c.RequireVerifiedPlaybookSnapshots()
	var arts runnercontract.AnsibleArtifacts
	var res Result
	mask := &outputmask.Mask{}
	if err := c.Artifacts(ctx, job.ID, &arts, func() int { return arts.ContractVersion }); err != nil {
		if errors.Is(err, runnercontract.ErrUnknownVersion) {
			c.ReportRefusal(ctx, job.ID, "stderr", err)
		}
		res = Result{Status: "failed", ErrorMessage: "Failed to download job artifacts: " + err.Error()}
	} else {
		mask = newJobMask(&arts)
		res = run(ctx, c, job, &arts, mask, opts)
	}
	res.ErrorMessage = mask.Lines(res.ErrorMessage)
	req := runnercontract.JobCompleteRequest{Status: res.Status, ErrorMessage: res.ErrorMessage, TimedOut: res.TimedOut, Artifacts: res.Artifacts, ArtifactsDropped: res.ArtifactsDropped, Recap: res.Recap}
	if res.TimedOut {
		req.TimeoutPhase = runnercontract.TimeoutPhasePlay
	}
	if res.Status == "completed" {
		req.CacheManifest = res.Manifest
	}
	if err := c.Deliver(ctx, job.ID, req); err != nil {
		logger.Warnf("Failed to report the completion of job %s: %v", job.ID, err)
	}
	return res
}

// run executes the job. It watches the job's status and stops whichever step is running, a
// snapshot download or a Galaxy install as much as the play, when the API says the job is over for
// this executor.
func run(ctx context.Context, c *executor.Client, job Job, arts *runnercontract.AnsibleArtifacts, mask *outputmask.Mask, opts Options) (ended Result) {
	failed := func(msg string) Result { return Result{Status: "failed", ErrorMessage: msg} }

	root := opts.WorkRoot
	if root == "" {
		root = os.TempDir()
	}
	// The job's work tree and its secrets, beside each other. What an earlier attempt left on this host,
	// because its launcher was killed, is discarded and not reused.
	jobDir := filepath.Join(root, "ansible-job-"+job.ID)
	_ = os.RemoveAll(jobDir)
	workDir := filepath.Join(jobDir, "work")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return failed("Failed to create work directory: " + err.Error())
	}
	defer func() { _ = os.RemoveAll(jobDir) }()
	// Every credential the job materialises (the inventory with injected credentials, vault and SSH
	// key files, extra vars, the become password, ansible.cfg, cloud identity files, the CA bundle) goes into
	// one secret directory outside the working tree, which is shredded when this function returns
	// (AC25). That is best effort: see SecretDir. Its name is short, because SSH puts the sockets of its
	// connections in it, whose paths have at most 107 characters.
	secrets, err := executor.SecretDirAt(filepath.Join(jobDir, "secrets"))
	if err != nil {
		return failed("Failed to create the secret directory: " + err.Error())
	}
	defer func() { shredSecrets(ctx, secrets, apiSink{client: c, jobID: job.ID, mask: mask}, &ended) }()

	interval := opts.StatusInterval
	if interval == 0 {
		interval = 2 * time.Second
	}
	jobCtx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	go c.WatchCancellation(jobCtx, job.ID, interval, stop)
	stopped := func() bool { return jobCtx.Err() != nil }
	endStopped := func() Result {
		if c.Interrupted(ctx, job.ID, context.Cause(jobCtx)) {
			return failed(executor.ErrInterrupted.Error())
		}
		return Result{Status: "canceled"}
	}
	events := apiSink{client: c, jobID: job.ID, mask: mask}

	// The deployment's mirrors, proxy and CA, for the clone, the Galaxy install and the play alike.
	mirrorEnv, err := executor.MirrorEnv(arts.Mirror, secrets.Dir())
	if err != nil {
		return failed("Failed to apply the deployment's mirror settings: " + err.Error())
	}
	toolEnv := make([]string, 0, len(mirrorEnv)+2)
	for k, v := range mirrorEnv {
		toolEnv = append(toolEnv, k+"="+v)
	}

	home, removeHome, err := executor.JobHome(root)
	if err != nil {
		return failed("Failed to create the job's home directory: " + err.Error())
	}
	defer removeHome()
	var homeEnv []string
	if home != "" {
		homeEnv = []string{"HOME=" + home, "ANSIBLE_HOME=" + filepath.Join(home, ".ansible")}
		toolEnv = append(toolEnv, homeEnv...)
	}

	// Prepare the exact capture assigned by the control plane.
	repoDir := workDir
	checkoutDir := filepath.Join(workDir, "repo")
	switch {
	case arts.PlaybookSource != nil:
		if !arts.PlaybookSource.HasSnapshot() {
			return failed(runnercontract.PlaybookSnapshotRerun)
		}
		source := arts.PlaybookSource
		if source.Commit == "" || source.SHA256 == "" || source.Validator == "" {
			return failed(runnercontract.PlaybookSnapshotRerun)
		}
		logger.Infof("Running the playbook snapshot (mode %s, commit %s)", source.Mode, source.Commit)
		snapshotPath := filepath.Join(workDir, "snapshot.tar.gz")
		dlCtx, cancelDL := context.WithTimeout(jobCtx, 10*time.Minute)
		path := "/api/v2/runner/jobs/" + job.ID + "/playbook-snapshot"
		err := c.DownloadVerified(dlCtx, runnercontract.BlobRef{Path: path, SizeBytes: source.SizeBytes, SHA256: source.SHA256}, source.Validator, snapshotPath, maxPlaybookSnapshotBytes)
		cancelDL()
		if err != nil {
			if stopped() {
				return endStopped()
			}
			var statusError *executor.StatusError
			if errors.Is(err, executor.ErrDownloadContentChanged) || errors.As(err, &statusError) && statusError.Code == http.StatusPreconditionFailed {
				return failed(runnercontract.PlaybookSnapshotRerun)
			}
			return failed("Failed to download playbook snapshot: " + err.Error())
		}
		if err := extractFile(snapshotPath, checkoutDir); err != nil {
			return failed("Failed to extract playbook snapshot: " + err.Error())
		}
		repoDir = checkoutDir
		banner := PlaybookSourceMessage(source.Commit, source.CapturedAt)
		if source.Mode == runnercontract.PlaybookSourceFresh {
			banner = FreshSourceMessage(source.Commit, source.CapturedAt)
		}
		EmitEvent(jobCtx, events, PlaybookSourceEvent(banner))
	case arts.VCS != nil:
		return failed(runnercontract.PlaybookSnapshotRerun)
	default:
		// The executor never clones (#933, decision 18): a VCS-backed playbook runs from its
		// snapshot, and only an ad hoc job carries its playbook inline.
		logger.Warnf("Job %s carries no playbook snapshot - its playbook files are not available", job.ID)
	}

	// The key is unlocked before any tool runs, so a passphrase that does not open it ends the job here.
	var sshKeyPath string
	if cred := arts.Credential; cred != nil && cred.SSHKey == "" && cred.SSHKeyPassphrase != "" {
		return failed("The credential holds a key passphrase but no SSH key. Add the key to the credential, or remove the passphrase from it")
	}
	if arts.Credential != nil && arts.Credential.SSHKey != "" {
		sshKeyPath = secrets.Path("ssh_key")
		unlocked, err := writeSSHKey(sshKeyPath, arts.Credential.SSHKey, arts.Credential.SSHKeyPassphrase)
		if err != nil {
			return failed(err.Error())
		}
		mask.Add(unlocked)
		// ssh offers the certificate of a key that it finds beside the key under this name.
		if certificate := arts.Credential.SSHCertificate; certificate != "" {
			if err := os.WriteFile(secrets.Path("ssh_key-cert.pub"), []byte(certificate+"\n"), 0o600); err != nil {
				return failed("Failed to write the SSH key's certificate: " + err.Error())
			}
		}
	}

	// Ad hoc jobs ship the generated transient playbook as content instead of a repository; it is
	// written into the work directory, which is repoDir when no repository was prepared.
	if arts.PlaybookContent != "" {
		contentName := "adhoc.yml"
		if arts.PlaybookPath != "" {
			if contentName, err = executor.RepositoryPath(arts.PlaybookPath); err != nil {
				return failed("Failed to write playbook content: " + err.Error())
			}
		}
		if err := os.WriteFile(filepath.Join(workDir, filepath.FromSlash(contentName)), []byte(arts.PlaybookContent), 0o600); err != nil {
			return failed("Failed to write playbook content: " + err.Error())
		}
	}

	playbookPath, msg := resolvePlaybook(arts, repoDir)
	if msg != "" {
		return failed(msg)
	}

	playbookDir := filepath.Dir(playbookPath)

	imageContent, err := checkImageCollections(jobCtx, arts, workDir, repoDir, homeEnv)
	if stopped() {
		return endStopped()
	}
	if err != nil {
		EmitEvent(jobCtx, events, imageCollectionFailedEvent(err))
		return failed(err.Error())
	}

	// The Galaxy install reads the same ansible.cfg as the play.
	cfg, err := selectPlayCfg(arts, repoDir, playbookDir, secrets.Path("ansible.cfg"))
	if err != nil {
		logger.Errorf("Preparing the ansible.cfg of job %s: %v", job.ID, err)
		return failed("Failed to prepare the job's ansible.cfg.")
	}
	EmitEvent(jobCtx, events, ansibleCfgEvent(cfg.message(repoDir == checkoutDir)))
	stages, err := newStageEnv(append(toolEnv, "ANSIBLE_CONFIG="+cfg.path), secrets.Dir())
	if err != nil {
		logger.Errorf("Preparing the output callback of job %s: %v", job.ID, err)
		return failed("Failed to prepare the job's output callback.")
	}
	fileSettings, err := probeCfg(jobCtx, repoDir, secrets.Path("probe"), stages.with())
	if stopped() {
		return endStopped()
	}
	if errors.Is(err, errCfgUnreadable) {
		return failed(cfg.unreadable())
	}
	if err != nil {
		return failed("Failed to read the job's ansible.cfg: " + err.Error())
	}
	callback := arts.JobConfig != nil && arts.JobConfig.ProvisioningCallback
	if msg := overrideMessage(fileSettings, hostKeyCheckingForced(), callback); msg != "" {
		EmitEvent(jobCtx, events, ansibleCfgEvent(msg))
	}
	if ev, ok := credentialDefaultsEvent(arts.Credential); ok {
		EmitEvent(jobCtx, events, ev)
	}
	servers := selectGalaxyServers(arts, galaxyServerList(ansibleCfgCandidates(cfg.path, repoDir, "")))
	if servers.defaultList != "" {
		stages.tool = append(stages.tool, galaxyServerListVar+"="+servers.defaultList)
	}

	// The repository's Galaxy requirements, if it has any. A failed install fails the job, as AWX's
	// project update does: the play would run without its content, or with another version of it.
	galaxyCache := &GalaxyCache{Reader: executor.NewCache(c, opts.CacheDir, opts.CacheRemoteExhausted)}
	if arts.Cache != nil {
		galaxyCache.Entries = arts.Cache.Entries
	}
	galaxyEnv := stages.with()
	mask.AddEnv(galaxyEnv)
	passed, withheld := passedGalaxyServers(galaxyEnv, servers.authEnv)
	// The deployment's and stored servers come last, so that theirs hold.
	servers.authEnv = append(passed, servers.authEnv...)
	mask.AddEnv(servers.authEnv)
	var serversNote string
	if len(servers.stored) > 0 {
		serversNote = "Galaxy servers from the " + cfg.level + "'s stored file: " + strings.Join(servers.stored, ", ") + "\n"
	}
	for _, name := range withheld {
		serversNote += "The launcher's credential for the Galaxy server " + name + " is not used: pass ANSIBLE_GALAXY_SERVER_" + name + "_URL through the launcher too\n"
	}
	galaxyCollections, galaxyRoles, galaxyErr := InstallGalaxyRequirements(jobCtx, events, GalaxyInstall{
		JobDir:      workDir,
		RepoDir:     repoDir,
		PlaybookDir: playbookDir,
		Env:         galaxyEnv,
		AuthEnv:     servers.authEnv,
		Refused:     servers.conflict,
		ServersNote: serversNote,
		Cache:       galaxyCache,
		Image:       imageContent,
		Mask:        mask,
	})
	if stopped() {
		return endStopped()
	}
	if galaxyErr != nil {
		return failed("Failed to install the Galaxy requirements: " + galaxyErr.Error())
	}
	if galaxyCollections, err = imageContent.link(workDir, galaxyCollections); err != nil {
		return failed("Failed to use the job image's collections: " + err.Error())
	}
	for _, ev := range imageContent.events() {
		EmitEvent(jobCtx, events, ev)
	}

	// The inventory is written as .json so Ansible parses it as JSON.
	inventoryPath := secrets.Path("inventory.json")
	if arts.InventoryContent != "" {
		if err := os.WriteFile(inventoryPath, []byte(arts.InventoryContent), 0o600); err != nil {
			return failed("Failed to write inventory: " + err.Error())
		}
	}
	logCredentialShape(arts)

	var extraVarsPath string
	if len(arts.ExtraVars) > 0 {
		extraVarsPath = secrets.Path("extra_vars.json")
		varsJSON, err := json.Marshal(arts.ExtraVars)
		if err != nil {
			return failed("Failed to marshal extra vars: " + err.Error())
		}
		if err := os.WriteFile(extraVarsPath, varsJSON, 0o600); err != nil {
			return failed("Failed to write extra vars: " + err.Error())
		}
	}

	args := []string{"-i", inventoryPath}
	configArgs, msg := jobConfigArgs(arts.JobConfig)
	if msg != "" {
		return failed(msg)
	}
	args = append(args, configArgs...)
	if extraVarsPath != "" {
		args = append(args, "-e", "@"+extraVarsPath)
	}

	// Vault credentials: one file per vault, labelled with --vault-id. The label and its option are one
	// argument, so a label that starts with a dash is not read as an option. A single unlabelled vault
	// keeps the historical environment variable.
	var unlabeledVaultFile string
	for i, vault := range arts.Vaults {
		vaultFile := secrets.Path(fmt.Sprintf("vault_pass_%d", i))
		if err := os.WriteFile(vaultFile, []byte(vault.Password), 0o600); err != nil {
			return failed("Failed to write vault password file: " + err.Error())
		}
		if vault.VaultID != "" {
			args = append(args, "--vault-id="+vault.VaultID+"@"+vaultFile)
		} else {
			unlabeledVaultFile = vaultFile
		}
	}

	becomeArgs, err := becomeDefaultArgs(arts.Credential, secrets)
	if err != nil {
		return failed("Failed to prepare the credential's become settings: " + err.Error())
	}
	args = append(args, becomeArgs...)
	if sshKeyPath != "" {
		args = append(args, "--private-key", sshKeyPath)
	}
	args = append(args, loginUserArgs(arts, fileSettings)...)
	password := connectionPassword(arts.Credential)
	if password != "" {
		args = append(args, "--connection-password-file", "-")
	}
	args = append(args, playbookPath)

	env, vault, msg := playEnv(jobCtx, arts, stages, unlabeledVaultFile, fileSettings)
	defer vault.Close() //nolint:contextcheck // the revocation outlives a canceled job
	// The environment now holds what the job's identity was exchanged for, a Vault token for one. It
	// is masked before anything is said about it, a failure or a warning included.
	mask.AddEnv(env)
	if msg != "" {
		return failed(msg)
	}
	if arts.AzureIdentity != "" {
		EmitEvent(jobCtx, events, Event{Event: "workload_identity", Task: "Azure identity", Stdout: "The job signs in to Azure as " + arts.AzureIdentity + ".\n"})
	}
	if warning := vault.Warning(); warning != "" {
		EmitEvent(jobCtx, events, Event{Event: "workload_identity", Task: "Workload identity", Stdout: warning + "\n"})
	}
	switch {
	case galaxyRoles != "": // the install staged the repository's requirements
		env = WithJobSearchPaths(env, repoDir, playbookDir, galaxyCollections, galaxyRoles)
	case galaxyCollections != "": // the job has only links to its image's collections
		env = withJobCollectionsPath(env, repoDir, playbookDir, galaxyCollections)
	}

	artifactsPath := secrets.Path("artifacts.json")
	env = append(withoutVars(env, []string{artifactsFileVar}), artifactsFileVar+"="+artifactsPath)

	custom, err := injectCustomCredentials(jobCtx, arts.CustomCredentials, args, env, secrets, homeEnv, mask)
	if stopped() {
		return endStopped()
	}
	if err != nil {
		return failed("Failed to prepare the job's credentials: " + err.Error())
	}
	env = append(ansible.WithoutPodAzureToken(env, custom.env), custom.env...)
	// Before the playbook, and after the job's own variables: a credential's value wins over one typed at launch.
	args = slices.Insert(args, len(args)-1, custom.args...)

	logger.Infof("Running: ansible-playbook %v (workdir: %s)", args, repoDir)
	localTempNote := localTempNotice(env, ansibleCfgCandidates(envLookup(env, "ANSIBLE_CONFIG"), repoDir, envLookup(env, "HOME")))

	// The launcher's timer is the job's clock. This one, of the same length from the start of the play,
	// guards the play under a launcher that restarted and began its timer again.
	runCtx, cancelRun := jobCtx, context.CancelFunc(func() {})
	if arts.JobConfig != nil && arts.JobConfig.TimeoutSeconds > 0 {
		runCtx, cancelRun = context.WithTimeout(jobCtx, time.Duration(arts.JobConfig.TimeoutSeconds)*time.Second)
	}
	defer cancelRun()

	cmd := executor.AuxiliaryCommand(runCtx, "ansible-playbook", args...)
	// The play runs from the repository root, as AWX runs it. Ansible still resolves what belongs to
	// the playbook (roles/, group_vars/, files/) from the playbook's own directory.
	cmd.Dir = repoDir
	cmd.Env = env
	if password != "" {
		// Ansible reads it to the end before it loads anything of the repository. No file holds it, and a
		// file would lose the spaces around it. The line end is for an ansible.cfg that turns the prompt on.
		cmd.Stdin = strings.NewReader(password + "\n")
	}
	stderr := executor.NewTail(executor.MaxReportedOutput)
	stdoutW := &streamWriter{client: c, jobID: job.ID, stream: "stdout", mask: mask}
	defer func() { ended.Recap = stdoutW.lastRecap() }()
	stderrW := &streamWriter{client: c, jobID: job.ID, stream: "stderr", mask: mask, tail: stderr}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	if localTempNote != "" {
		_, _ = io.WriteString(stdoutW, localTempNote+"\n")
	}

	// Whether the limit stopped the play is settled when the play ends: delivering its last output can
	// outlast the limit.
	playStopped, err := executor.RunStopped(runCtx, cmd)
	stdoutW.flush()
	stderrW.flush()
	if stopped() {
		return endStopped()
	}
	if stdoutW.reportedMissingSSHPass() && !cmd.ProcessState.Success() {
		_, _ = io.WriteString(stdoutW, sshpassRemedy+"\n")
		stdoutW.flush()
	}
	if playStopped && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res := failed(fmt.Sprintf("job timeout exceeded (%ds): ansible-playbook was killed", arts.JobConfig.TimeoutSeconds))
		res.TimedOut = true
		return res
	}
	artifacts, dropped := collectArtifacts(artifactsPath, stdoutW.artifactsResult(), mask)
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState.Success() {
		logger.Warnf("Job %s: the play succeeded, but the end of its output did not reach the API within the time limit", job.ID)
		err = nil
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res := failed(exitFailure(exitErr.ExitCode(), stderr.String()))
			res.Artifacts, res.ArtifactsDropped = artifacts, dropped
			return res
		}
		return failed(err.Error())
	}
	res := Result{Status: "completed", Artifacts: artifacts, ArtifactsDropped: dropped}
	if len(galaxyCache.Manifest) > 0 {
		res.Manifest = &runnercontract.CacheManifest{Entries: galaxyCache.Manifest}
	}
	return res
}

// shredSecrets removes the secret directory of a job that ended. A failure is logged, and told in the job's
// output and its final message. It does not change how the job ended.
func shredSecrets(ctx context.Context, secrets *executor.SecretDir, events EventSink, ended *Result) {
	err := secrets.Shred()
	if err == nil {
		return
	}
	logger.Errorf("Removing the job's secret directory: %v", err)
	message := "The files with the job's secrets could not all be removed from the executor: see the launcher's log for " + secrets.Dir() + "."
	// The job's context may have ended with the job.
	EmitEvent(context.WithoutCancel(ctx), events, Event{Event: "secret_cleanup_failed", Task: "Secret files", Stderr: message + "\n"})
	ended.ErrorMessage = strings.TrimPrefix(ended.ErrorMessage+"\n"+message, "\n")
}

// setsVariable reports whether the job's own variables or one of its custom credentials set the environment
// variable name, so that a default of the platform gives way to it.
func setsVariable(arts *runnercontract.AnsibleArtifacts, name string) bool {
	if _, set := arts.EnvironmentVars[name]; set {
		return true
	}
	return slices.ContainsFunc(arts.CustomCredentials, func(c runnercontract.CustomCredential) bool {
		_, set := c.Injectors.Env[name]
		return set
	})
}

// playEnv is the environment ansible-playbook runs with: that of every stage, with the job's own
// variables, which are its credential's port, its cloud identity materialised into files and its
// vault, and the SSH settings its ansible.cfg leaves to the platform. A cloud
// identity that cannot be materialised fails the job, because a play without it would run its
// cloud tasks as whatever identity the machine has. The caller closes the Vault session once the play
// has ended, also after a failure, whose message is the last result.
func playEnv(ctx context.Context, arts *runnercontract.AnsibleArtifacts, stages stageEnv, unlabeledVaultFile string, file cfgSettings) ([]string, *identity.VaultSession, string) {
	secretDir := stages.secretDir
	var env []string
	env = append(env, portDefaultEnv(arts.Credential)...)

	// The per-run identities arrive as tokens; the files the cloud SDKs read are written into the
	// secret directory, which is shredded when the job returns.
	cloud := make(map[string]string, len(arts.EnvironmentVars))
	for k, v := range arts.EnvironmentVars {
		cloud[k] = v
	}
	if err := identity.MaterializeAWSWebIdentityToken(cloud, secretDir); err != nil {
		return nil, nil, "Failed to write the AWS web identity token: " + err.Error()
	}
	if err := identity.MaterializeAzureFederatedToken(cloud, secretDir); err != nil {
		return nil, nil, "Failed to write the Azure federated token: " + err.Error()
	}
	if err := identity.MaterializeGCPWorkloadIdentity(cloud, secretDir); err != nil {
		return nil, nil, "Failed to write the GCP workload identity configuration: " + err.Error()
	}
	vault, err := identity.MaterializeVaultToken(ctx, cloud, secretDir)
	if err != nil {
		return nil, nil, "Failed to log in to Vault with the job's identity: " + err.Error()
	}
	defer vault.CloseOnPanic() //nolint:contextcheck // the revocation outlives a canceled job
	for k, v := range cloud {
		env = append(env, k+"="+v)
	}
	if unlabeledVaultFile != "" {
		env = append(env, "ANSIBLE_VAULT_PASSWORD_FILE="+unlabeledVaultFile)
	}
	// GCP service-account credentials are file-based: the key goes into the secret directory and
	// the variables are the shared helper's, the same the queue runner sets.
	if arts.GCPServiceAccount != "" {
		gcpEnv, err := ansible.GCPCredentialEnv(secretDir, arts.GCPServiceAccount)
		if err != nil {
			return nil, vault, "Failed to write GCP credentials: " + err.Error()
		}
		for k, v := range gcpEnv {
			env = append(env, k+"="+v)
		}
		if !setsVariable(arts, ansible.GCPProjectVar) {
			if project := ansible.GCPCredentialProject(arts.GCPServiceAccount); project != "" {
				env = append(env, ansible.GCPProjectVar+"="+project)
			}
		}
	}
	env = stages.with(env...)
	callback := arts.JobConfig != nil && arts.JobConfig.ProvisioningCallback
	env = append(env, sshEnv(file, hostKeyCheckingForced(), callback, filepath.Join(secretDir, "cp"))...)
	// A job's Kerberos tickets stay in its own secret directory, never in the shared /tmp and never in
	// a cache of the launcher or the image. PSRP reads this cache, and so does a play that runs kinit;
	// the ticket the winrm connection gets for itself goes into a temporary cache of its own.
	kerberosCache := filepath.Join(secretDir, "krb5cc")
	if err := os.MkdirAll(kerberosCache, 0o700); err != nil {
		return nil, vault, "Failed to create the Kerberos ticket cache: " + err.Error()
	}
	env = append(env, "KRB5CCNAME=DIR:"+kerberosCache)
	env = append(env, noPrompts...)
	// Last, so no inherited, tool or credential variable can change it.
	return append(env, inventoryReading...), vault, ""
}

// resolvePlaybook is the absolute path of the job's playbook inside repoDir, or a message saying why
// there is none.
func resolvePlaybook(arts *runnercontract.AnsibleArtifacts, repoDir string) (string, string) {
	playbookPath := arts.PlaybookPath
	if playbookPath == "" {
		playbookPath = "site.yml"
	}
	rel, err := executor.RepositoryPath(playbookPath)
	if err != nil {
		return "", "The playbook cannot run: " + err.Error()
	}
	playbookPath = filepath.Join(repoDir, filepath.FromSlash(rel))
	if _, err := os.Stat(playbookPath); os.IsNotExist(err) {
		if arts.PlaybookSource.HasSnapshot() {
			return "", fmt.Sprintf("Playbook file not found at %s - check that the playbook path is correct relative to the repository root", playbookPath)
		}
		return "", fmt.Sprintf("Playbook file not found at %s - the playbook has no snapshot: sync it, then launch the job again", playbookPath)
	}
	return playbookPath, ""
}

// jobConfigArgs are the ansible-playbook flags for a job's launch options. A job type it does not
// know answers a failure message instead: running such a job as a plain play could change hosts the
// job only meant to check.
func jobConfigArgs(cfg *runnercontract.AnsibleJobConfig) ([]string, string) {
	if cfg == nil {
		return nil, ""
	}
	var args []string
	switch cfg.JobType {
	case "", runnercontract.AnsibleJobTypeRun, runnercontract.AnsibleJobTypeAdHoc:
	case runnercontract.AnsibleJobTypeCheck, runnercontract.AnsibleJobTypeAdHocCheck:
		args = append(args, "--check")
	case runnercontract.AnsibleJobTypeSyntax:
		args = append(args, "--syntax-check")
	default:
		return nil, fmt.Sprintf("The job type %q is not one this executor can run; update the launcher and its Ansible job image, then launch the job again", cfg.JobType)
	}
	// Ansible accepts host aliases and tags starting with a dash. Attach each value so the
	// argument parser treats it as part of the selector.
	if cfg.Limit != "" {
		args = append(args, "--limit="+cfg.Limit)
	}
	if cfg.Tags != "" {
		args = append(args, "--tags="+cfg.Tags)
	}
	if cfg.SkipTags != "" {
		args = append(args, "--skip-tags="+cfg.SkipTags)
	}
	for range cfg.Verbosity {
		args = append(args, "-v")
	}
	if cfg.Forks > 0 {
		args = append(args, "-f", fmt.Sprintf("%d", cfg.Forks))
	}
	if cfg.BecomeEnabled {
		args = append(args, "-b")
	}
	if cfg.DiffMode {
		args = append(args, "-D")
	}
	return args, ""
}

// logCredentialShape logs which parts of the job's inventory and credential are present, never
// their values, so an operator can tell a missing password from a wrong one.
func logCredentialShape(arts *runnercontract.AnsibleArtifacts) {
	if arts.InventoryContent != "" {
		logger.Infof("Inventory: %d bytes, has ansible_user=%v, has ansible_password=%v", len(arts.InventoryContent),
			strings.Contains(arts.InventoryContent, `"ansible_user"`), strings.Contains(arts.InventoryContent, `"ansible_password"`))
	}
	if cred := arts.Credential; cred != nil {
		logger.Infof("Credential: type=%s, username=%v, password=%v, ssh_key=%v", cred.Type, cred.Username != "", cred.Password != "", cred.SSHKey != "")
	} else {
		logger.Infof("Credential: none")
	}
	if len(arts.ExtraVars) > 0 {
		keys := make([]string, 0, len(arts.ExtraVars))
		for k := range arts.ExtraVars {
			keys = append(keys, k)
		}
		logger.Infof("Extra vars keys: %v (any ansible_* here overrides inventory)", keys)
	}
}

// galaxyServerList is the Galaxy server_list of the ansible.cfg Ansible will read for the job, the
// first of candidates that exists, or nil when it names none.
func galaxyServerList(candidates []string) []string {
	for _, candidate := range candidates {
		f, err := os.Open(candidate) //nolint:gosec // G304: candidates are ansible.cfg locations of the job
		if err != nil {
			continue
		}
		value := readIniValue(f, "galaxy", []string{"server_list"})
		_ = f.Close()
		var names []string
		for name := range strings.SplitSeq(value, ",") {
			if name = strings.Trim(strings.TrimSpace(name), `"'`); name != "" {
				names = append(names, name)
			}
		}
		return names
	}
	return nil
}

// extractFile unpacks a downloaded playbook snapshot into targetDir.
func extractFile(path, targetDir string) error {
	f, err := os.Open(path) //nolint:gosec // G304: path is inside the job's own work directory
	if err != nil {
		return fmt.Errorf("opening snapshot file: %w", err)
	}
	defer func() { _ = f.Close() }()
	return executor.ExtractPlaybookSnapshot(f, targetDir)
}

// streamWriter streams the play's output to the API one line at a time. A line is sent even after
// the job is stopped, so the output shows where the play was when it ended.
type streamWriter struct {
	client *executor.Client
	jobID  string
	stream string
	// mask hides the job's secret values, on whole lines, so that a value split over two writes or
	// cut from the tail is not missed.
	mask *outputmask.Mask
	// tail, when set, keeps the end of what was sent. It is set for stderr.
	tail *executor.Tail
	// rests is what may follow of a secret value the last line of stderr ended in.
	rests []string

	mu    sync.Mutex
	lines executor.LineSplitter
	// artifacts is what the output callback said last about a publication of the play.
	artifacts string
	// recap is the last recap line of the output, as it was sent.
	recap string
	// sshpassMissing is true once the output callback said that a task failed for want of sshpass.
	sshpassMissing bool
}

func (w *streamWriter) artifactsResult() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.artifacts
}

func (w *streamWriter) lastRecap() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.recap
}

func (w *streamWriter) reportedMissingSSHPass() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sshpassMissing
}

func (w *streamWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.splitter().Write(p)
}

// flush sends a last line that has no newline.
func (w *streamWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.splitter().Flush()
}

func (w *streamWriter) splitter() *executor.LineSplitter {
	w.lines.Line = w.send
	return &w.lines
}

func (w *streamWriter) send(line string) {
	if w.tail == nil {
		if result, told := artifactsResult(line); told {
			w.artifacts = result
			return
		}
		if toldSSHPassMissing(line) {
			w.sshpassMissing = true
			return
		}
		line = w.mask.Line(line)
		if isRecap(line) {
			w.recap = line
		}
	} else {
		line, w.rests = w.mask.StderrLine(line, w.rests)
		_, _ = w.tail.Write([]byte(line))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := w.client.Output(ctx, w.jobID, runnercontract.JobOutputRequest{Output: line, Stream: w.stream}); err != nil {
		logger.Debugf("Failed to stream output of job %s: %v", w.jobID, err)
	}
}

// isRecap reports whether a line is the output callback's event with the totals of the hosts.
func isRecap(line string) bool {
	if !strings.HasPrefix(line, "{") || !strings.Contains(line, "v2_playbook_on_stats") {
		return false
	}
	var event struct {
		Event string `json:"_event"`
	}
	return json.Unmarshal([]byte(line), &event) == nil && event.Event == "v2_playbook_on_stats"
}

// exitFailure is the failure of an ansible-playbook that exited non-zero: its exit code, then what
// it wrote to stderr when it wrote anything.
func exitFailure(code int, stderr string) string {
	msg := fmt.Sprintf("Exit code %d", code)
	if s := strings.TrimSpace(stderr); s != "" {
		msg += ": " + s
	}
	return msg
}
