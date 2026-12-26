// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// GalaxyInstall locates one job's Galaxy install.
type GalaxyInstall struct {
	// JobDir is the job's private workspace; the install is staged under it.
	JobDir string
	// RepoDir is the root of the prepared playbook repository, where ansible-galaxy runs.
	RepoDir string
	// PlaybookDir is the directory the job's playbook is in. Its requirements files are used when
	// the repository root has none; empty means the root.
	PlaybookDir string
	// Env is extra environment for the ansible-galaxy commands, added to what
	// ansible.InheritedEnv admits of the runner's environment. The executor uses it to point
	// ansible-galaxy at the job's ansible.cfg, which is where a private Galaxy server is
	// configured, and at the deployment's mirror block.
	Env []string
	// Cache is the job's organization's verified cache; nil for none.
	Cache *GalaxyCache
	// ResolveRef resolves a git source's branch or tag to the commit it names now, so the source
	// is cached and reused by that commit (#933, D7). Nil runs git ls-remote.
	ResolveRef func(ctx context.Context, repo, ref string) (string, error)
	// Image is what the job takes from its image instead of from the requirements; nil for nothing.
	Image *imageCollections
	// Mask hides the job's secret values in what the executor logs of ansible-galaxy; nil hides none.
	Mask *outputmask.Mask
}

// GalaxyCache is a job's use of its organization's cache (#933, D7): the collections, roles and
// git sources its descriptor names, read verified, and what the install added beyond them.
type GalaxyCache struct {
	Reader  *executor.Cache
	Entries []runnercontract.CacheEntryRef
	// Manifest receives what the install put in place that the cache did not supply, which the
	// job reports with its completion for the launcher's populator to verify and promote.
	Manifest []runnercontract.CacheEntry
}

// galaxyInstallTimeout bounds the Galaxy install of one job, on both runner paths. A
// requirement that never resolves (a git source on a host that drops packets, a hub
// that stalls) would otherwise hold a job, and on a self-hosted agent its only slot,
// indefinitely. A variable so tests can shorten it.
var galaxyInstallTimeout = 15 * time.Minute

// galaxyKillGrace is how long a stopped ansible-galaxy gets to release its output pipes.
// Its children (git, for one) inherit them, and without a bound the wait for the output
// would last as long as the slowest child.
const galaxyKillGrace = 5 * time.Second

// galaxyStopReason explains, for the job output, why ctx ended an install early.
func galaxyStopReason(ctx context.Context) string {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Sprintf("ansible-galaxy did not finish within %s and was stopped.\n", galaxyInstallTimeout)
	case ctx.Err() != nil:
		return "ansible-galaxy was stopped because the job was cancelled.\n"
	default:
		return ""
	}
}

// galaxyCommand builds one ansible-galaxy invocation for the install.
func (in GalaxyInstall) galaxyCommand(ctx context.Context, args ...string) *exec.Cmd {
	cmd := executor.AuxiliaryCommand(ctx, "ansible-galaxy", args...)
	cmd.Dir = in.RepoDir
	cmd.WaitDelay = galaxyKillGrace
	// Always set: a nil Env would hand ansible-galaxy, and the requirements it resolves, the
	// runner's whole environment.
	cmd.Env = append(ansible.InheritedEnv(), in.Env...)
	return cmd
}

// requirementsFile is one requirements file a job installs.
type requirementsFile struct {
	// name is its path in the repository, path the file itself.
	name, path string
	// roleList is whether it is the older bare list of roles.
	roleList bool
	// roles is whether it names any roles.
	roles bool
	// filter is whether it names collections the job takes from its image.
	filter bool
}

// requirements returns the requirements files the job installs, in order, and what they name
// together, without the collections the job takes from its image. It looks where the job's cache
// descriptor looks (cachedesc.InstalledRequirements). A file that declares nothing is left out:
// ansible-galaxy refuses one. So is a file that names nothing but the image's collections; onlyImage
// is whether there was one.
func (in GalaxyInstall) requirements() (files []requirementsFile, all cachedesc.Requirements, onlyImage bool) {
	playbook := ""
	if rel, err := filepath.Rel(in.RepoDir, in.PlaybookDir); err == nil && in.PlaybookDir != "" {
		playbook = filepath.ToSlash(filepath.Join(rel, "playbook.yml"))
	}
	path := func(name string) string { return filepath.Join(in.RepoDir, filepath.FromSlash(name)) }
	names := cachedesc.InstalledRequirements(playbook, func(name string) bool {
		info, err := os.Stat(path(name))
		return err == nil && info.Mode().IsRegular()
	})
	for _, name := range names {
		// One that does not parse still goes to ansible-galaxy, whose error is the one to report.
		reqs, left, err := readRequirements(path(name), in.Image.names())
		if len(left) > 0 {
			in.Image.skip(left)
			if reqs.Empty {
				logger.Infof("The Galaxy requirements file %s names only collections of the job image", name)
				onlyImage = true
				continue
			}
		}
		if err == nil && reqs.Empty {
			logger.Infof("The Galaxy requirements file %s declares nothing", name)
			continue
		}
		files = append(files, requirementsFile{name: name, path: path(name), roleList: reqs.RoleList, roles: len(reqs.Roles) > 0, filter: len(left) > 0})
		all.Collections = append(all.Collections, reqs.Collections...)
		all.Roles = append(all.Roles, reqs.Roles...)
	}
	return files, all, onlyImage
}

// InstallGalaxyRequirements installs the collections and roles that the playbook repository's
// requirements files name.
//
// Collections and roles are staged inside the per-job workspace, which is private to the job
// and works under a read-only root filesystem. What the job's organization's verified cache holds
// is installed from it first, verified, and the requirements then install the rest from their
// sources; nothing the job installs is written back anywhere (#933, D7: only the launcher's
// populator promotes an entry, and only once it verified it against the source).
//
// It returns the staged collections and roles directories when the repository's
// requirements installed, and empty strings otherwise: a repository without a
// requirements file stages nothing (and that is not an error), and a failed install
// returns the error, whose diagnostics are in the job output. A non-empty collections directory is
// therefore how a caller knows there is a staged install to put on the job's search paths. Requirements
// that name nothing but collections of the job's image stage both directories empty, so that the job's
// search paths are the ones it has without the setting.
func InstallGalaxyRequirements(ctx context.Context, sink EventSink, in GalaxyInstall) (collectionsDir, rolesDir string, err error) {
	files, reqs, onlyImage := in.requirements()
	if len(files) == 0 && !onlyImage {
		return "", "", nil
	}

	stageCollections := filepath.Join(in.JobDir, "galaxy", "collections")
	stageRoles := filepath.Join(in.JobDir, "galaxy", "roles")
	for _, dir := range []string{stageCollections, stageRoles} {
		if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil { //nolint:gosec // workspace directories need 0o755 for compatibility
			return "", "", fmt.Errorf("creating the Galaxy staging dir: %w", mkErr)
		}
	}
	if len(files) == 0 {
		return stageCollections, stageRoles, nil
	}
	var names []string
	for _, f := range files {
		names = append(names, f.name)
	}
	logger.Infof("Found Galaxy requirements: %s", strings.Join(names, ", "))

	// Events are recorded on a context that outlives the install: the one that says the
	// install was stopped has to be written after the context that stopped it has ended.
	eventCtx := context.WithoutCancel(ctx)
	ctx, cancel := context.WithTimeout(ctx, galaxyInstallTimeout)
	defer cancel()

	commits := in.gitCommits(ctx, reqs)
	seeded := in.seedFromCache(ctx, files, reqs, commits, stageCollections, stageRoles)
	defer func() {
		for _, path := range seeded.rewritten {
			_ = os.Remove(path)
		}
	}()
	if summary := seeded.summary(); summary != "" {
		EmitEvent(eventCtx, sink, Event{
			Event:  "galaxy_cache_seeded",
			Task:   "Galaxy cache reused",
			Stdout: "Installed " + summary + " from the organization's verified cache\n",
		})
	}

	EmitEvent(eventCtx, sink, Event{
		Event:  "galaxy_install",
		Task:   "Installing Galaxy Requirements",
		Stdout: fmt.Sprintf("Installing collections/roles from %s\n", strings.Join(names, ", ")),
	})

	var outputs []string
	install := func(kind string, f requirementsFile, stage string) error {
		requirements := f.path
		if rewritten := seeded.rewritten[f.path]; rewritten != "" {
			requirements = rewritten
		}
		if f.filter {
			filtered, err := in.filtered(f, requirements)
			if err != nil {
				return err
			}
			defer func() { _ = os.Remove(filtered) }()
			requirements = filtered
		}
		output, err := executor.CombinedOutput(ctx, in.galaxyCommand(ctx, kind, "install", "-r", requirements, "-p", stage))
		if err != nil {
			stop := galaxyStopReason(ctx)
			EmitEvent(eventCtx, sink, Event{
				Event:  "galaxy_install_failed",
				Task:   "Galaxy Installation Failed",
				Stderr: string(output) + stop,
				Failed: true,
			})
			logger.Warnf("ansible-galaxy %s install of %s failed: %v: %s", kind, f.name, err, in.Mask.Lines(string(output)))
			if stop != "" {
				err = errors.New(strings.TrimSuffix(stop, ".\n"))
			}
			return fmt.Errorf("running ansible-galaxy %s install of %s: %w", kind, f.name, err)
		}
		if len(output) > 0 {
			outputs = append(outputs, string(output))
		}
		return nil
	}
	for _, f := range files {
		// Every file goes to both installs. AWX installs only roles from roles/ and only collections
		// from collections/, but a job here has always taken both kinds from either.
		//
		// The collection install refuses the older format, a bare list of roles. It gets any mapping,
		// because one may name its collections in a way reqs does not show, such as a YAML merge. The
		// role install accepts a file without roles.
		if !f.roleList {
			if err := install("collection", f, stageCollections); err != nil {
				return "", "", err
			}
		}
		if err := install("role", f, stageRoles); err != nil {
			return "", "", err
		}
	}

	EmitEvent(eventCtx, sink, Event{
		Event:  "galaxy_install_complete",
		Task:   "Galaxy Requirements Installed",
		Stdout: strings.Join(outputs, "\n"),
	})

	if in.Cache != nil {
		in.Cache.Manifest = append(in.Cache.Manifest, installedBeyond(stageCollections, stageRoles, reqs, commits, seeded)...)
	}
	logger.Infof("Galaxy requirements installed successfully")
	return stageCollections, stageRoles, nil
}
