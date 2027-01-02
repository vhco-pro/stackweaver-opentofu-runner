// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Command launcher is stackweaver-launcher: a launcher that registers with an agent pool (or as a
// hosted launcher), holds one heartbeat and places an executor for each OpenTofu run, Ansible job
// and sync it claims (#933, D3; one-launcher spec, A1), and the `executor` subcommand that runs one
// of them with a job token in a container or pod (D1, D2). It holds no database, object storage,
// Redis or platform secret.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/ansibleexec"
	"github.com/michielvha/stackweaver/backend/internal/executor/gitbroker"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/backend/internal/executor/syncexec"
	"github.com/michielvha/stackweaver/backend/internal/executor/tofuexec"
	"github.com/michielvha/stackweaver/backend/internal/launcher"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/security/runenv"
)

// version is the release this binary reports at registration, stamped at build time with
// -ldflags "-X main.version=<release>".
var version string

const (
	installedRecoveryEnv = "STACKWEAVER_LINUX_RECOVERY_FILE"
	recoverySocketEnv    = "STACKWEAVER_LINUX_RECOVERY_SOCKET"
	ociRecoveryEnv       = "STACKWEAVER_OCI_RECOVERY_FILE"
)

type recoveryExecutor interface {
	launcher.MutationRecoveryRuntime
	Execute(context.Context, driver.Invocation, executor.PreflightNotices) (int, error)
}

type ociSupervisor interface {
	tofuexec.MutationSupervisor
	launcher.MutationRecoveryRuntime
}

var (
	installedMutationExecutor recoveryExecutor
	ociMutationSupervisor     tofuexec.MutationSupervisor
)

func main() {
	// `stackweaver-launcher user-entry FILE [HOME]` writes the image's passwd file with this user in
	// it, for a mount over /etc/passwd: of a job in a run image (#1598), and of a launcher that runs
	// its jobs in its own process as a user its platform assigned. It runs inside a run image, so it
	// comes before everything that reads the environment, and takes its arguments or nothing: a call
	// without them must never go on to start a launcher.
	if len(os.Args) > 1 && os.Args[1] == "user-entry" {
		file, home, err := userEntryArgs(os.Args[2:])
		if err != nil {
			logger.Errorf("user-entry: %v", err)
			os.Exit(2)
		}
		if err := executor.WriteUserEntry("/etc/passwd", file, home); err != nil {
			logger.Errorf("user-entry: %v", err)
			os.Exit(1)
		}
		return
	}
	// Run inside a toolchain image before a preparation, as the user entry above is: it copies the
	// image's Node.js into the directory the job reads it from.
	if len(os.Args) > 1 && os.Args[1] == "toolchain" {
		if len(os.Args) != 3 {
			logger.Errorf("toolchain: one destination directory is wanted")
			os.Exit(2)
		}
		if err := executor.CopyToolchain("/", os.Args[2]); err != nil {
			logger.Errorf("toolchain: %v", err)
			os.Exit(1)
		}
		return
	}
	// Started by git as a sync's askpass helper (#933, D2): answer one prompt and exit, before
	// anything else runs.
	if syncexec.IsAskpass() {
		os.Exit(syncexec.AskpassMain(os.Args[1:]))
	}
	// Started by git during tofu init as its credential helper or SSH command (#1384): ask the
	// executor's broker for one repository's credential and exit.
	if len(os.Args) > 1 && os.Getenv(gitbroker.EnvSocket) != "" {
		switch os.Args[1] {
		case "git-credential":
			os.Exit(gitbroker.CredentialMain(os.Args[2:], os.Stdin, os.Stdout))
		case "git-ssh":
			os.Exit(gitbroker.SSHMain(os.Args[2:]))
		}
	}
	logger.Init(os.Getenv("LOG_LEVEL"))

	if len(os.Args) > 1 && os.Args[1] == "recovery-source-gate" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		err := runRecoverySourceGate(ctx, os.Args[2:])
		stop()
		if err != nil {
			logger.Errorf("recovery source gate: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "recovery-fingerprint" {
		if err := writeRecoveryFingerprint(os.Args[2:], os.Stdout); err != nil {
			logger.Errorf("recovery fingerprint: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "recovery-catalog" || os.Args[1] == "recovery-copy") {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		err := runRecoveryCatalog(ctx, os.Args[1:], os.Getenv("STACKWEAVER_RECOVERY_CATALOG_FILE"))
		stop()
		if err != nil {
			logger.Errorf("recovery catalog: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "recovery-csi-isolate" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := reportInstalledCSIIsolation(ctx, os.Getenv("STACKWEAVER_CSI_RECOVERY_NODE_FILE"), os.Args[2:], os.Stdout)
		cancel()
		if err != nil {
			logger.Errorf("CSI recovery isolation: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "recovery-csi-release" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := releaseInstalledCSIPlacement(ctx, os.Getenv("STACKWEAVER_CSI_RECOVERY_NODE_FILE"), os.Args[2:])
		cancel()
		if err != nil {
			logger.Errorf("CSI recovery release: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "recovery-csi-prepare" {
		if len(os.Args) != 3 {
			logger.Error("usage: recovery-csi-prepare POD")
			os.Exit(1)
		}
		ctx, finish := context.WithTimeout(context.Background(), 45*time.Second)
		err := sealInstalledCSIPlacement(ctx, os.Getenv("STACKWEAVER_CSI_RECOVERY_NODE_FILE"), os.Args[2])
		finish()
		if err != nil {
			logger.Errorf("Kubernetes recovery placement: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "recovery-aux-exec" {
		if err := retention.ExecOCIAuxiliary(os.Args[2:]); err != nil {
			logger.Errorf("recovery auxiliary workload: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "recovery-scope-entry" {
		if err := retention.EnterOCIScope(os.Args[2:]); err != nil {
			logger.Errorf("recovery scope entry: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "recovery-container-controller" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		err := runContainerRecoveryController(ctx, os.Getenv("STACKWEAVER_CONTAINER_RECOVERY_HOST_FILE"))
		stop()
		if err != nil {
			logger.Errorf("container recovery controller: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "recovery-policy-check" {
		if err := measureInstalledRecovery(os.Getenv(installedRecoveryEnv)); err != nil {
			logger.Errorf("recovery supervisor policy: %v", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "recovery-supervisor" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		err := serveInstalledRecovery(ctx, os.Getenv(installedRecoveryEnv))
		stop()
		if err != nil {
			logger.Errorf("recovery supervisor: %v", err)
			os.Exit(1)
		}
		return
	}

	// A job runs as this process's user; without this it could read the launcher's token from its
	// /proc environ (#936).
	if err := runenv.DenySameUserInspection(); err != nil {
		logger.Fatalf("Refusing to start: %v", err)
	}
	bridgeAzureTenant(os.Getenv, os.Setenv)

	// `stackweaver-launcher executor` runs exactly one job with a job token (#933, D1): what a
	// launcher's container and Kubernetes drivers start.
	if len(os.Args) > 1 && os.Args[1] == "executor" {
		os.Exit(runExecutor())
	}
	// `stackweaver-launcher healthcheck` is the container healthcheck: the launcher's /readyz,
	// with nothing but this binary in the image (AC75).
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(launcher.Healthcheck(context.Background(), os.Getenv))
	}

	os.Exit(runConfiguredLauncher())
}

func runConfiguredLauncher() int {
	recovery, err := connectInstalledRecovery(os.Getenv(recoverySocketEnv))
	if err != nil {
		logger.Errorf("launcher: %v", err)
		return 1
	}
	installedMutationExecutor = recovery
	var runtime launcher.MutationRecoveryRuntime = recovery
	if path := os.Getenv(ociRecoveryEnv); path != "" {
		if recovery != nil {
			logger.Error("Choose one installed recovery supervisor for this launcher")
			return 1
		}
		supervisor, closeStore, err := waitForOCIRecovery(context.Background(), path)
		if err != nil {
			logger.Errorf("launcher: %v", err)
			return 1
		}
		defer closeStore()
		ociMutationSupervisor, runtime = supervisor, supervisor
	}
	return launcher.Main(launcher.Binary{
		Executors:       map[string]driver.ExecutorFunc{launcher.EngineTofu: execute, launcher.EngineAnsible: execute},
		Version:         launcherVersion(),
		Release:         version,
		HasUserEntry:    executor.HasOwnUserEntry,
		RecoveryRuntime: runtime,
	})
}

// launcherVersion is the release this binary reports at registration: the stamped version, else
// STACKWEAVER_VERSION, else "dev" for a local build.
func launcherVersion() string {
	if version != "" {
		return version
	}
	if v := os.Getenv("STACKWEAVER_VERSION"); v != "" {
		return v
	}
	return "dev"
}

// bridgeAzureTenant is the Azure Workload Identity compatibility shim: the AKS webhook injects
// AZURE_TENANT_ID, and the image-bundled azure.azcollection >= 3.20.0 reads it natively
// (ansible-collections/azure#2274), but a playbook repo's own galaxy requirements can pin an older
// collection, which is installed per job and shadows the bundled one via ANSIBLE_COLLECTIONS_PATH.
// It aliases the tenant once at startup so those jobs keep working; an explicit AZURE_TENANT
// always wins, and without AZURE_TENANT_ID it does nothing.
func bridgeAzureTenant(getenv func(string) string, setenv func(string, string) error) {
	if getenv("AZURE_TENANT") != "" {
		return
	}
	if tid := getenv("AZURE_TENANT_ID"); tid != "" {
		_ = setenv("AZURE_TENANT", tid)
		logger.Info("Bridged AZURE_TENANT_ID -> AZURE_TENANT for Azure Workload Identity")
	}
}

// runExecutor runs the `executor` subcommand: one job, from the invocation a driver set.
func runExecutor() int {
	inv, err := executor.InvocationFromEnv()
	if err != nil {
		// Without an invocation there is no job to report on: the launcher reports it.
		logger.Errorf("executor: %v", err)
		return executor.ExitUnreported
	}
	// SIGTERM from a driver stopping the placement cancels the job, which the executor reports.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if path := os.Getenv(ociRecoveryEnv); path != "" && (inv.RunType == "apply" || inv.RunType == "apply-destroy") {
		return executeOCI(ctx, inv, path)
	}
	return execute(ctx, driver.Invocation{ServerURL: inv.ServerURL, JobID: inv.JobID, Token: inv.Token, RunType: inv.RunType, RunnerID: inv.RunnerID, CacheDir: inv.CacheDir, CacheRemoteExhausted: inv.CacheRemoteExhausted})
}

func executeOCI(ctx context.Context, inv executor.Invocation, path string) int {
	supervisor, closeStore, err := waitForOCIRecovery(ctx, path)
	if err != nil {
		logger.Errorf("OCI recovery supervisor: %v", err)
		return executor.ExitUnreported
	}
	defer closeStore()
	ociMutationSupervisor = supervisor
	return execute(ctx, driver.Invocation{
		ServerURL: inv.ServerURL, JobID: inv.JobID, Token: inv.Token, RunType: inv.RunType, RunnerID: inv.RunnerID,
		CacheDir: inv.CacheDir, CacheRemoteExhausted: inv.CacheRemoteExhausted,
	})
}

func waitForOCIRecovery(ctx context.Context, path string) (ociSupervisor, func(), error) {
	window, stop := context.WithTimeout(ctx, executor.ControlRetryBudget)
	defer stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		supervisor, closeStore, err := loadOCIRecovery(window, path)
		if !errors.Is(err, os.ErrNotExist) {
			return supervisor, closeStore, err
		}
		select {
		case <-window.Done():
			return nil, nil, window.Err()
		case <-ticker.C:
		}
	}
}

// jobExecutor runs one job of its kind and returns the status it reported.
type jobExecutor func(ctx context.Context, client *executor.Client, inv driver.Invocation) string

// executors runs each kind of job: a sync work item in the sync executor, an OpenTofu run in the
// OpenTofu executor, an Ansible job in the Ansible executor.
var executors = map[executor.Kind]jobExecutor{
	executor.KindSync: func(ctx context.Context, client *executor.Client, inv driver.Invocation) string {
		return syncexec.Execute(ctx, client, inv.JobID, syncexec.Options{}).Status
	},
	executor.KindTofu: func(ctx context.Context, client *executor.Client, inv driver.Invocation) string {
		return tofuexec.Execute(ctx, client, tofuexec.Job{ID: inv.JobID, RunType: inv.RunType}, tofuexec.Options{
			CacheDir: inv.CacheDir, CacheRemoteExhausted: inv.CacheRemoteExhausted, MutationSupervisor: ociMutationSupervisor,
		}).Status
	},
	executor.KindAnsible: func(ctx context.Context, client *executor.Client, inv driver.Invocation) string {
		return ansibleexec.Execute(ctx, client, ansibleexec.Job{ID: inv.JobID}, ansibleexec.Options{CacheDir: inv.CacheDir, CacheRemoteExhausted: inv.CacheRemoteExhausted}).Status
	},
}

// execute runs one job, in this process (the in-process driver) or as the `executor` subcommand,
// in the executor its invocation names, after the preflight on that job's stream.
func execute(ctx context.Context, inv driver.Invocation) int {
	client := executor.NewClient(inv.ServerURL, inv.Token, inv.RunnerID)
	client.SetPlacement(inv.Placement)
	client.SetLimitsReport(inv.LimitsReport)
	stream := executor.PreflightStream(inv.JobID, inv.RunType)
	if installedMutationExecutor != nil && (inv.RunType == "apply" || inv.RunType == "apply-destroy") {
		if !client.CheckPreflight(ctx, inv.JobID, stream) {
			return client.ExitCode("failed")
		}
		code, err := installedMutationExecutor.Execute(ctx, inv, client.PreflightNotices())
		if err != nil {
			logger.Warnf("Recovery supervisor response unavailable for job %s: %v", inv.JobID, err)
			return executor.ExitUnreported
		}
		return code
	}
	if !client.Preflight(ctx, inv.JobID, stream) {
		return client.ExitCode("failed")
	}
	return client.ExitCode(executors[executor.KindOf(inv.JobID, inv.RunType)](ctx, client, inv))
}

// userEntryArgs reads the arguments of user-entry: the file to write, and the home of the record,
// which is a placed job's unless it is named. A launcher that runs its jobs in its own process names
// one they cannot write: OpenSSH takes its configuration from there and not from HOME, so in a home
// they can write one job would leave its configuration to the next.
func userEntryArgs(args []string) (file, home string, err error) {
	if len(args) < 1 || len(args) > 2 || args[0] == "" {
		return "", "", errors.New("usage: user-entry FILE [HOME]")
	}
	home = executor.PlacedHome
	if len(args) == 2 {
		home = args[1]
	}
	if !filepath.IsAbs(home) || strings.ContainsAny(home, ":\r\n") {
		return "", "", fmt.Errorf("the home %q is not an absolute path a passwd record can hold", home)
	}
	return args[0], home, nil
}
