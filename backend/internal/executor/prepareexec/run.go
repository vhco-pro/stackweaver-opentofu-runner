// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package prepareexec runs a preparation: a tool's command on a captured source, in a container that
// holds nothing else, and the upload of what it produced. It knows no tool: everything that differs
// between tools comes from the definition and the job.
package prepareexec

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/runenv"
	"github.com/michielvha/stackweaver/core/tofu"
)

// Options are what a preparation needs from its caller.
type Options struct {
	// Client reaches the API with the work item's token.
	Client *executor.Client
	// WorkDir is an empty directory of this preparation, and SecretDir holds the mirror's files.
	WorkDir, SecretDir string
	// Tools holds the definitions; nil means preparation.DefaultTable.
	Tools *preparation.Table
	// Pack writes a directory as a configuration archive, by the capture's rules.
	Pack func(ctx context.Context, root string, out io.Writer) ([]byte, error)
	// Tofu returns the OpenTofu binary of a version; nil installs it.
	Tofu func(version, releases string) (string, error)
	// Out takes the log of the preparation.
	Out io.Writer
}

// Run runs the preparation of a work item's artifacts and uploads the prepared files and units.
func Run(ctx context.Context, jobID string, arts *runnercontract.WorkItemArtifacts, opts Options) error {
	job := arts.Preparation
	if job == nil {
		return errors.New("the work item names nothing to prepare")
	}
	tools := preparation.DefaultTable()
	if opts.Tools != nil {
		tools = *opts.Tools
	}
	definition, ok := tools.Lookup(job.Tool)
	if !ok {
		return fmt.Errorf("this executor does not know the tool %q; its image is older than the API", job.Tool)
	}
	directory, working := clean(job.Directory), clean(job.WorkingDirectory)

	source, err := fetchSource(ctx, opts.Client, job)
	if err != nil {
		return err
	}
	// The command works on a copy of its own, so that what it changes beside its output, such as
	// installed packages or a rewritten lock file, does not reach the plan.
	kept, scratch := filepath.Join(opts.WorkDir, "source"), filepath.Join(opts.WorkDir, "run")
	for _, dir := range []string{kept, scratch} {
		if err := os.Mkdir(dir, 0o750); err != nil {
			return fmt.Errorf("unpacking the source: %w", err)
		}
		if err := executor.ExtractTarGz(bytes.NewReader(source), dir); err != nil {
			return fmt.Errorf("unpacking the source: %w", err)
		}
	}
	if !isDir(scratch, directory) {
		return fmt.Errorf("the prepare directory %q is not in the repository", directory)
	}

	env, err := commandEnv(arts, job, opts) //nolint:contextcheck // core/tofu resolves once per job with its own deadline
	if err != nil {
		return err
	}
	if err := runCommand(ctx, job.Command, filepath.Join(scratch, filepath.FromSlash(directory)), env, opts.Out); err != nil {
		return err
	}

	// A tool with an output directory delivers that; one without delivers the working directory.
	output := working
	if definition.OutputDirectory != "" {
		output = path.Join(directory, definition.OutputDirectory)
	}
	if err := takeOver(scratch, kept, output); err != nil {
		return err
	}
	units, err := definition.Units(os.DirFS(kept), directory)
	if err != nil {
		return fmt.Errorf("reading what the command produced: %w", err)
	}
	if definition.ReadUnits != nil && len(units) == 0 {
		return fmt.Errorf("the command produced no %s unit in %s", definition.Name, output)
	}
	if !isDir(kept, working) {
		return fmt.Errorf("the working directory %q is not in the prepared files", working)
	}
	if definition.ReadUnits == nil && !holdsConfiguration(kept, working) {
		return fmt.Errorf("the working directory %q holds no OpenTofu configuration after the command", working)
	}

	archive, err := opts.Pack(ctx, kept, opts.Out)
	if err != nil {
		return fmt.Errorf("packing the prepared files: %w", err)
	}
	result, err := runnercontract.PreparationResult{Units: units}.Encode()
	if err != nil {
		return err
	}
	return opts.Client.UploadPreparation(ctx, jobID, archive, result)
}

// clean is a directory of the repository as the archive names it, "." for its root.
func clean(directory string) string {
	if rooted := path.Clean("/" + directory); rooted != "/" {
		return rooted[1:]
	}
	return "."
}

func fetchSource(ctx context.Context, c *executor.Client, job *runnercontract.PreparationJob) ([]byte, error) {
	if job.SourceBlob != nil {
		data, err := c.Blob(ctx, *job.SourceBlob)
		if err != nil {
			return nil, fmt.Errorf("fetching the source: %w", err)
		}
		return data, nil
	}
	data, err := base64.StdEncoding.DecodeString(job.Source)
	if err != nil {
		return nil, fmt.Errorf("decoding the source: %w", err)
	}
	return data, nil
}

// commandEnv is the environment of the command (D4, D5): the image's own settings, the mirror
// settings, the definition's variables and CI. Nothing of the platform, no variable the operator
// passes to runs and no identity of the pod reaches it. OpenTofu is on its path, for a tool that
// reads provider schemas.
func commandEnv(arts *runnercontract.WorkItemArtifacts, job *runnercontract.PreparationJob, opts Options) ([]string, error) {
	install := opts.Tofu
	releases, certificates := "", ""
	if arts.Mirror != nil {
		releases, certificates = arts.Mirror.TofuReleasesURL, arts.Mirror.CACertificates
	}
	if install == nil {
		install = func(version, releases string) (string, error) {
			if certificates != "" {
				if err := tofu.SetExtraRootCAs([]byte(certificates)); err != nil {
					return "", fmt.Errorf("reading the mirror's CA certificates: %w", err)
				}
			}
			binary, _, err := tofu.ResolveBinaryReporting(version, releases)
			return binary, err
		}
	}
	binary, err := install(job.TofuVersion, releases)
	if err != nil {
		return nil, fmt.Errorf("installing OpenTofu %s: %w", job.TofuVersion, err)
	}
	// The installed binary's name carries its version, so the command finds it through a link.
	bin := filepath.Join(opts.WorkDir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		return nil, fmt.Errorf("creating the command's binary directory: %w", err)
	}
	if err := os.Symlink(binary, filepath.Join(bin, tofu.BinaryName)); err != nil {
		return nil, fmt.Errorf("putting OpenTofu on the path: %w", err)
	}
	mirror, err := executor.MirrorEnv(arts.Mirror, opts.SecretDir)
	if err != nil {
		return nil, fmt.Errorf("applying the deployment's mirror settings: %w", err)
	}
	home := filepath.Join(opts.WorkDir, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		return nil, fmt.Errorf("creating the home directory: %w", err)
	}
	path := bin
	if dir := os.Getenv(runnercontract.EnvToolchainDir); dir != "" {
		path += string(os.PathListSeparator) + filepath.Join(dir, "bin")
	}
	cliConfig := ""
	if arts.Mirror != nil && arts.Mirror.ProviderNetworkMirror != "" {
		file := filepath.Join(opts.SecretDir, "stackweaver.tofurc")
		if err := os.WriteFile(file, []byte(executor.NetworkMirrorCLIConfig(arts.Mirror.ProviderNetworkMirror)), 0o600); err != nil {
			return nil, fmt.Errorf("writing the CLI configuration: %w", err)
		}
		cliConfig = file
	}
	env := runenv.ImageOwn(os.Environ(), "STACKWEAVER_")
	env = append(env, "HOME="+home, "CI=true", "TERRAFORM_BINARY_NAME=tofu",
		"PATH="+path+string(os.PathListSeparator)+os.Getenv("PATH"))
	for name, value := range mirror {
		env = append(env, name+"="+value)
	}
	if bundle := mirror["SSL_CERT_FILE"]; bundle != "" {
		const nodeCA = "NODE_EXTRA_CA_CERTS="
		if !slices.ContainsFunc(env, func(entry string) bool { return strings.HasPrefix(entry, nodeCA) }) {
			env = append(env, nodeCA+bundle)
		}
	}
	if cliConfig != "" {
		env = append(env, "TF_CLI_CONFIG_FILE="+cliConfig)
	}
	for name, value := range job.Environment {
		env = append(env, name+"="+value)
	}
	return env, nil
}

func runCommand(ctx context.Context, command, dir string, env []string, out io.Writer) error {
	_, _ = fmt.Fprintf(out, "Running: %s\n", command)
	cmd := exec.CommandContext(ctx, "sh", "-e", "-c", command) //nolint:gosec // the command is the repository's own, which is what a preparation runs
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, out, out
	err := executor.Run(ctx, cmd)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() >= 0 {
		return fmt.Errorf("the command exited with code %d", exit.ExitCode())
	}
	if err != nil {
		return fmt.Errorf("running the command: %w", err)
	}
	return nil
}

// takeOver replaces directory in the kept source with the command's, or removes it when the command
// left none. Both are reached without following a link out of their tree.
func takeOver(scratch, kept, directory string) error {
	if directory == "." {
		return errors.New("the prepared output cannot be the whole repository")
	}
	for _, root := range []string{scratch, kept} {
		for p := path.Dir(directory); p != "."; p = path.Dir(p) {
			info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p)))
			if err == nil && info.Mode()&fs.ModeSymlink != 0 {
				return fmt.Errorf("%s is a link; the output directory must not lie behind one", p)
			}
		}
	}
	from, to := filepath.Join(scratch, filepath.FromSlash(directory)), filepath.Join(kept, filepath.FromSlash(directory))
	if err := os.RemoveAll(to); err != nil {
		return fmt.Errorf("replacing %s: %w", directory, err)
	}
	if _, err := os.Lstat(from); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o750); err != nil {
		return fmt.Errorf("replacing %s: %w", directory, err)
	}
	if err := os.Rename(from, to); err != nil {
		return fmt.Errorf("replacing %s: %w", directory, err)
	}
	return nil
}

func isDir(root, directory string) bool {
	info, err := os.Stat(filepath.Join(root, filepath.FromSlash(directory)))
	return err == nil && info.IsDir()
}

func holdsConfiguration(root, directory string) bool {
	entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(directory)))
	if err != nil {
		return false
	}
	return slices.ContainsFunc(entries, func(e fs.DirEntry) bool {
		name := strings.TrimSuffix(e.Name(), ".json")
		return !e.IsDir() && (strings.HasSuffix(name, ".tf") || strings.HasSuffix(name, ".tofu"))
	})
}
