// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
	// Env is the environment of the install's commands, which stageEnv builds: the job's ansible.cfg
	// and the deployment's mirror block among them. Nil stands for what ansible.InheritedEnv admits of
	// the runner's environment, never for the whole of it.
	Env []string
	// AuthEnv is the environment of the ansible-galaxy commands alone, after Env: the Galaxy servers
	// that come with a credential. No other command of the install gets it, whether the executor
	// starts it, as a Git lookup, or ansible-galaxy does (prepareGalaxyAuth).
	AuthEnv []string
	// guardEnv loads the origin checks only in the Galaxy installer.
	guardEnv []string
	// Refused is why the job's Galaxy servers cannot be used; nil when they can. It fails an install,
	// and a job without requirements does not notice it.
	Refused error
	// ServersNote is what the job's output says of the servers before an install; empty for nothing.
	ServersNote string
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

// galaxyServers is what the Galaxy install of one job is told of its servers.
type galaxyServers struct {
	// defaultList is the deployment's server list, for a job for which nothing else names one.
	defaultList string
	// authEnv holds the servers' credentials with the settings that decide where each is sent.
	authEnv []string
	// stored names the stored servers the install can use, in the order of the list it uses.
	stored []string
	// conflict is set when two of the servers cannot be used in one job.
	conflict error
}

const galaxyServerListVar = "ANSIBLE_GALAXY_SERVER_LIST"

//go:embed galaxy_origin.py
var galaxyOriginGuard []byte

// selectGalaxyServers decides which servers a job's install uses. repositoryList is the list its
// repository's ansible.cfg names. That one wins and selects by name, so a stored server it leaves out
// is not used; then the stored list, then the deployment's. Of two servers whose names differ only in
// case, the stored one replaces the deployment's, because Ansible reads both from the same variables.
// A credential goes to the install only for a server of the list.
func selectGalaxyServers(arts *runnercontract.AnsibleArtifacts, repositoryList []string) galaxyServers {
	var out galaxyServers
	stored, mirror := arts.StoredGalaxy, arts.Mirror
	if stored == nil {
		stored = &runnercontract.StoredGalaxy{}
	}
	if mirror == nil {
		mirror = &runnercontract.Mirror{}
	}
	list := repositoryList
	if len(list) == 0 {
		list = stored.ServerList
	}
	if len(list) > 0 {
		// Also for the repository's own list, so that the servers checked here are the ones used.
		out.authEnv = append(out.authEnv, galaxyServerListVar+"="+strings.Join(list, ","))
	} else if out.defaultList = executor.GalaxyServerList(mirror); out.defaultList != "" {
		list = strings.Split(out.defaultList, ",")
	}

	named := func(servers []runnercontract.GalaxyServer, name string) int {
		return slices.IndexFunc(servers, func(s runnercontract.GalaxyServer) bool { return strings.EqualFold(s.Name, name) })
	}
	var active []string
	for i, name := range list {
		if slices.ContainsFunc(list[:i], func(earlier string) bool { return strings.EqualFold(earlier, name) }) {
			continue
		}
		active = append(active, name)
		if i := named(stored.Servers, name); i >= 0 {
			out.stored = append(out.stored, stored.Servers[i].Name)
			out.authEnv = append(out.authEnv, executor.StoredGalaxyServerEnv(stored.Servers[i])...)
		} else if i := named(mirror.GalaxyServers, name); i >= 0 {
			out.authEnv = append(out.authEnv, executor.GalaxyTokenEnv(&runnercontract.Mirror{GalaxyServers: mirror.GalaxyServers[i : i+1]})...)
		}
	}
	out.conflict = sharedServerVar(active, out.authEnv, mirror)
	return out
}

// passedGalaxyServers holds a Galaxy credential that the launcher passes through to the operator's own
// settings. env is the install's environment without the job's repository, and covered holds the
// variables of the deployment's and stored servers, which decide their own. The repository's
// ansible.cfg supplies whatever a variable leaves unset, so every setting of such a server is set
// from env. A credential with no URL there is emptied and its server named in withheld: the
// repository would choose where it goes.
func passedGalaxyServers(env, covered []string) (vars, withheld []string) {
	const prefix = "ANSIBLE_GALAXY_SERVER_"
	var names []string
	for _, kv := range env {
		variable, value, _ := strings.Cut(kv, "=")
		rest, ok := strings.CutPrefix(variable, prefix)
		if !ok || value == "" {
			continue
		}
		for _, suffix := range []string{"_TOKEN", "_USERNAME", "_PASSWORD", "_CLIENT_SECRET"} {
			if name, ok := strings.CutSuffix(rest, suffix); ok && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	for _, name := range names {
		of := func(option string) string { return envLookup(env, prefix+name+"_"+option) }
		if slices.ContainsFunc(covered, func(kv string) bool { return strings.HasPrefix(kv, prefix+name+"_URL=") }) {
			continue
		}
		if of("URL") == "" {
			for _, option := range []string{"TOKEN", "USERNAME", "PASSWORD", "CLIENT_SECRET"} {
				vars = append(vars, prefix+name+"_"+option+"=")
			}
			withheld = append(withheld, name)
			continue
		}
		validate := of("VALIDATE_CERTS")
		if validate == "" {
			validate = "true"
		}
		for _, variable := range executor.GalaxyServerVars(name) {
			value := envLookup(env, variable)
			if variable == prefix+name+"_VALIDATE_CERTS" {
				value = validate
			}
			vars = append(vars, variable+"="+value)
		}
	}
	// A token file is the credential of the default server, which the repository can name too.
	if envLookup(env, "ANSIBLE_GALAXY_TOKEN_PATH") != "" {
		server := envLookup(env, "ANSIBLE_GALAXY_SERVER")
		if server == "" {
			server = "https://galaxy.ansible.com"
		}
		vars = append(vars, "ANSIBLE_GALAXY_SERVER="+server)
	}
	return vars, withheld
}

// sharedServerVar refuses two active servers of which Ansible would read a setting from one variable
// that the job sets: what one of them is given would be the other's address too.
func sharedServerVar(active, authEnv []string, mirror *runnercontract.Mirror) error {
	set := map[string]bool{}
	for _, kv := range authEnv {
		name, _, _ := strings.Cut(kv, "=")
		set[name] = true
	}
	for _, server := range mirror.GalaxyServers {
		set[executor.GalaxyServerVars(server.Name)[0]] = true // MirrorEnv sets the URL of each
	}
	owner := map[string]string{}
	for _, name := range active {
		for _, variable := range executor.GalaxyServerVars(name) {
			if other, taken := owner[variable]; taken && set[variable] {
				return fmt.Errorf("the servers %s and %s cannot be used in one job, because Ansible reads a setting of each from %s; rename one of them", other, name, variable)
			}
			owner[variable] = name
		}
	}
	return nil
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

// galaxyGitTransports sets the Git transports a requirements source may select.
const galaxyGitTransports = "GIT_ALLOW_PROTOCOL=file:git:http:https:ssh"

// galaxyCommand builds one ansible-galaxy invocation for the install.
func (in GalaxyInstall) galaxyCommand(ctx context.Context, args ...string) *exec.Cmd {
	// Ansible keeps the answers of a Galaxy server in a directory the job's ansible.cfg can name, so
	// what is in it is the repository's to write, and an answer decides where the next request goes. An
	// install that carries a credential does not read it. The organization's own cache is another one,
	// whose entries are verified. Only collections have the option.
	if len(in.AuthEnv) > 0 && args[0] == "collection" {
		args = append(slices.Clone(args), "--no-cache")
	}
	cmd := executor.AuxiliaryCommand(ctx, "ansible-galaxy", args...)
	cmd.Dir = in.RepoDir
	cmd.WaitDelay = galaxyKillGrace
	cmd.Env = slices.Concat(in.env(), in.AuthEnv, in.guardEnv, []string{galaxyGitTransports})
	return cmd
}

// env is the install's base environment, including any launcher passthrough.
func (in GalaxyInstall) env() []string {
	if in.Env == nil {
		return ansible.InheritedEnv()
	}
	return in.Env
}

// noMercurial stands in for hg in an install that is given Galaxy servers.
const noMercurial = `#!/bin/sh
echo "Mercurial sources are not installed in a job that is given Galaxy servers. Use a Git source." >&2
exit 1
`

// prepareGalaxyAuth installs the per-job origin guard, the wrapper that keeps credentials from the Git
// that ansible-galaxy starts, and the one that stands in for Mercurial.
func (in GalaxyInstall) prepareGalaxyAuth(dir string) (GalaxyInstall, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return in, fmt.Errorf("creating the Galaxy authentication directory: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sitecustomize.py"), galaxyOriginGuard, 0o600); err != nil {
		return in, fmt.Errorf("writing Galaxy credential origin checks: %w", err)
	}
	// Ansible validates this integer at startup. If Python skips sitecustomize, the invalid
	// value stops the CLI before it can make a request. The guard restores the original setting.
	const timeout = "ANSIBLE_GALAXY_SERVER_TIMEOUT="
	var originalTimeout string
	for _, kv := range in.env() {
		if strings.HasPrefix(kv, timeout) {
			originalTimeout = kv
		}
	}
	in.guardEnv = []string{
		"PYTHONPATH=" + dir,
		"STACKWEAVER_GALAXY_ORIGINAL_TIMEOUT=" + originalTimeout,
		timeout + "Galaxy credential origin checks were not initialized",
	}
	if len(in.AuthEnv) == 0 {
		return in, nil
	}
	in.AuthEnv = slices.Clone(in.AuthEnv)
	script := "#!/bin/sh\nunset"
	for _, kv := range in.AuthEnv {
		name, _, _ := strings.Cut(kv, "=")
		script += " " + name
	}
	if path, err := exec.LookPath("git"); err == nil { // without one ansible-galaxy does not find it either
		if path, err = filepath.Abs(path); err != nil {
			return in, fmt.Errorf("locating git: %w", err)
		}
		quoted := "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
		if err := os.WriteFile(filepath.Join(dir, "git"), []byte(script+"\nexec "+quoted+" \"$@\"\n"), 0o700); err != nil { //nolint:gosec // G306: ansible-galaxy executes it
			return in, fmt.Errorf("writing the script for git: %w", err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "hg"), []byte(noMercurial), 0o700); err != nil { //nolint:gosec // G306: ansible-galaxy executes it
		return in, fmt.Errorf("writing the script for hg: %w", err)
	}
	in.AuthEnv = append(in.AuthEnv, "PATH="+dir+string(os.PathListSeparator)+envLookup(in.env(), "PATH"))
	return in, nil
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
	if len(files) > 0 && in.Refused != nil {
		return "", "", in.Refused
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

	in, err = in.prepareGalaxyAuth(filepath.Join(in.JobDir, "galaxy", "bin"))
	if err != nil {
		logger.Errorf("Preparing the Galaxy install: %v", err)
		return "", "", errors.New("preparing Galaxy authentication failed")
	}

	// Events are recorded on a context that outlives the install: the one that says the
	// install was stopped has to be written after the context that stopped it has ended.
	eventCtx := context.WithoutCancel(ctx)
	if in.ServersNote != "" {
		EmitEvent(eventCtx, sink, Event{Event: "galaxy_servers", Task: "Galaxy servers", Stdout: in.ServersNote})
	}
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
