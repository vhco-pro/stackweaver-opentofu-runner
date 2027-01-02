// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package syncexec is the sync executor (#933, D2, decision 18): it runs one work item, a sync of
// the platform's control plane, in the platform image with the platform identity for the
// project-update class. It starts no program of a repository or an inventory, and the templates of
// a plugin configuration only compute (inventoryRules). A sync still gets no identity its tenant's jobs do not get. It is the only executor that clones from a VCS host: a
// playbook or configuration snapshot is captured here and every job starts from it. A token or an
// SSH deploy key is held in memory and handed to git without an argument, an environment variable
// or a file of the work directory.
package syncexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/backend/internal/executor/prepareexec"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gopkg.in/yaml.v3"
)

// Options tune an execution; the zero value is what production uses.
type Options struct {
	// WorkRoot is where the work and secret directories are made; empty means the temp directory.
	WorkRoot string
	// StatusInterval is how often the work item's status is polled for a stop; zero means two
	// seconds.
	StatusInterval time.Duration
	// Askpass is the binary git runs as its askpass helper; empty means this executable.
	Askpass string
	// Tools are the tools a capture looks for and a preparation runs; nil means
	// preparation.DefaultTable.
	Tools *preparation.Table
	// Tofu returns the OpenTofu binary a preparation puts on its path; nil installs it.
	Tofu func(version, releases string) (string, error)
	// Infracost is the pricing program of a cost estimate; empty means the job image's.
	Infracost string
	// CostEstimateTimeout is the time a cost estimate has; zero means five minutes.
	CostEstimateTimeout time.Duration
}

// Result is the outcome of a work item.
type Result struct {
	Status       string
	ErrorMessage string
}

// Execute runs one work item end to end and reports its completion.
func Execute(ctx context.Context, c *executor.Client, jobID string, opts Options) Result {
	var arts runnercontract.WorkItemArtifacts
	var (
		res    Result
		result *runnercontract.WorkResult
	)
	if err := c.Artifacts(ctx, jobID, &arts, func() int { return arts.ContractVersion }); err != nil {
		if errors.Is(err, runnercontract.ErrUnknownVersion) {
			c.ReportRefusal(ctx, jobID, "stderr", err)
		}
		res = Result{Status: "failed", ErrorMessage: "Failed to download the work item's artifacts: " + err.Error()}
		var se *executor.StatusError
		if errors.As(err, &se) && (se.Code == http.StatusConflict || se.Stops()) {
			// The API already ended the work item with the reason.
			return res
		}
	} else {
		mask := newSyncMask(&arts)
		res, result = run(ctx, c, jobID, &arts, mask, opts)
		res.ErrorMessage = mask.Lines(res.ErrorMessage)
		result.Stderr = mask.Lines(result.Stderr)
	}
	if err := c.Deliver(ctx, jobID, runnercontract.JobCompleteRequest{Status: res.Status, ErrorMessage: res.ErrorMessage, WorkResult: result}); err != nil {
		logger.Warnf("Failed to report the completion of work item %s: %v", jobID, err)
	}
	return res
}

// run executes the work item's kind and returns its outcome and result.
func run(ctx context.Context, c *executor.Client, jobID string, arts *runnercontract.WorkItemArtifacts, mask *outputmask.Mask, opts Options) (Result, *runnercontract.WorkResult) {
	result := &runnercontract.WorkResult{}
	failed := func(err error) (Result, *runnercontract.WorkResult) {
		return Result{Status: "failed", ErrorMessage: err.Error()}, result
	}
	root := opts.WorkRoot
	if root == "" {
		root = os.TempDir()
	}
	workDir, err := os.MkdirTemp(root, "sync-")
	if err != nil {
		return failed(fmt.Errorf("creating the work directory: %w", err))
	}
	defer func() { _ = os.RemoveAll(workDir) }()
	secrets, err := executor.NewSecretDir(root)
	if err != nil {
		return failed(fmt.Errorf("creating the secret directory: %w", err))
	}
	defer func() { _ = secrets.Shred() }()

	timeout := time.Duration(arts.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = time.Hour
	}
	timed, cancelTimeout := context.WithTimeout(ctx, timeout)
	defer cancelTimeout()
	jobCtx, stop := context.WithCancelCause(timed)
	defer stop(nil)
	interval := opts.StatusInterval
	if interval == 0 {
		interval = 2 * time.Second
	}
	go c.WatchCancellation(jobCtx, jobID, interval, stop)

	out := &outputStream{ctx: jobCtx, client: c, jobID: jobID, mask: mask, last: time.Now()}
	defer out.Close(ctx)

	mirror, err := executor.MirrorEnv(arts.Mirror, secrets.Dir())
	if err != nil {
		return failed(fmt.Errorf("applying the deployment's mirror settings: %w", err))
	}
	// What the image's environment admits (never the launcher's secrets), Ansible's home in the work
	// directory so it runs under a read-only root, and the mirror block.
	own := []string{"HOME=" + workDir, "ANSIBLE_HOME=" + filepath.Join(workDir, ".ansible")}
	for k, v := range mirror {
		own = append(own, k+"="+v)
	}
	env := append(ansible.InheritedEnv(), own...)
	mask.AddEnv(env)
	askpass := opts.Askpass
	if askpass == "" {
		if askpass, err = os.Executable(); err != nil {
			return failed(fmt.Errorf("locating the askpass helper: %w", err))
		}
	}
	cl := &cloner{
		askpass: askpass, ssh: "ssh", env: env, secretDir: secrets.Dir(), budget: newCheckoutBudget(arts.Kind),
		submoduleToken: func(ctx context.Context, host, repository string) (runnercontract.SubmoduleToken, error) {
			token, err := c.SubmoduleToken(ctx, jobID, host, repository)
			mask.Add(token.Token)
			return token, err
		},
	}

	switch arts.Kind {
	case models.WorkItemConfigurationPrepare:
		err = prepareexec.Run(jobCtx, jobID, arts, prepareexec.Options{
			Client: c, WorkDir: workDir, SecretDir: secrets.Dir(), Tools: opts.Tools, Tofu: opts.Tofu, Out: out,
			Pack: func(ctx context.Context, root string, out io.Writer) ([]byte, error) {
				data, _, err := captureTree(ctx, root, models.WorkItemConfigurationSnapshot, out)
				return data, err
			},
		})
	case runnercontract.WorkItemKindCostEstimate:
		err = runCostEstimate(jobCtx, arts, workDir, opts.Infracost, opts.CostEstimateTimeout, own, out, result)
	default:
		err = runKind(jobCtx, c, jobID, arts, opts.Tools, cl, workDir, secrets, mask, env, own, out, result)
	}
	if cause := context.Cause(jobCtx); errors.Is(cause, executor.ErrJobStopped) || ctx.Err() != nil {
		if c.Interrupted(ctx, jobID, cause) {
			return failed(executor.ErrInterrupted)
		}
		return Result{Status: "canceled", ErrorMessage: "the work item was stopped"}, result
	}
	if timed.Err() != nil {
		if arts.Kind == models.WorkItemRepositoryComparison {
			result.Comparison = unknownComparison("timeout")
			return Result{Status: "completed"}, result
		}
		return Result{Status: "failed", ErrorMessage: fmt.Sprintf("the work item exceeded its time limit of %s", timeout)}, result
	}
	if err != nil {
		_, _ = fmt.Fprintf(out, "\n%v\n", err)
		return failed(err)
	}
	return Result{Status: "completed"}, result
}

// runKind runs the step of the work item's kind. env is the environment its programs run in, and own the
// part of it that this execution set itself.
func runKind(ctx context.Context, c *executor.Client, jobID string, arts *runnercontract.WorkItemArtifacts, tools *preparation.Table, cl *cloner, workDir string, secrets *executor.SecretDir, mask *outputmask.Mask, env, own []string, out io.Writer, result *runnercontract.WorkResult) error {
	repo := filepath.Join(workDir, "repo")
	var manifest runnercontract.CaptureManifest
	var branch string
	upload := func(data []byte, pointers int) error {
		reportLFSPointers(out, pointers)
		manifest.LFSPointerCount = pointers
		return c.UploadSnapshot(ctx, jobID, result.Commit, branch, manifest, data)
	}
	cloneInto := func() error {
		if arts.Clone.Branch == "" {
			_, _ = fmt.Fprintf(out, "Cloning %s (default branch)\n", arts.Clone.URL)
		} else {
			_, _ = fmt.Fprintf(out, "Cloning %s (branch %s)\n", arts.Clone.URL, arts.Clone.Branch)
		}
		commit, tree, err := cl.cloneTree(ctx, arts.Clone, repo, out)
		if err != nil {
			return err
		}
		result.Commit = commit
		if arts.Clone.Submodules && arts.Clone.CheckAddress {
			return errors.New("submodules cannot be read from this kind of connection")
		}
		if arts.Clone.Submodules {
			manifest.Submodules, err = cl.cloneSubmodules(ctx, arts.Clone, repo, tree, out)
		}
		return err
	}
	switch arts.Kind {
	case models.WorkItemRepositoryComparison:
		result.Comparison = cl.compare(ctx, arts.Clone, arts.Comparison, workDir, mask)
		return nil
	case models.WorkItemPlaybookSnapshot:
		if arts.Clone == nil {
			return errors.New("the work item names no repository")
		}
		if err := cloneInto(); err != nil {
			return err
		}
		// The subject and author only describe the commit: a capture without them still runs.
		if subject, author, err := describeCommit(ctx, repo, cl.gitEnv(), mask); err != nil {
			_, _ = fmt.Fprintf(out, "%v\n", err)
		} else {
			result.CommitSubject = subject
			result.CommitAuthor = author
		}
		playbook, err := executor.RepositoryPath(arts.PlaybookPath)
		if err != nil {
			return err
		}
		if err := checkPlaybookFile(repo, playbook); err != nil {
			return err
		}
		data, pointers, err := BuildPlaybookSnapshot(ctx, repo)
		if err != nil {
			return fmt.Errorf("building the playbook snapshot: %w", err)
		}
		_, _ = fmt.Fprintf(out, "Captured %s at %s (%d bytes)\n", arts.PlaybookPath, result.Commit, len(data))
		return upload(data, pointers)
	case models.WorkItemConfigurationSnapshot, models.WorkItemModuleTagSnapshot:
		// The run's configuration: the repository at the requested commit or the branch head,
		// without its .git; the run's working directory is applied by the OpenTofu executor. A
		// module capture is the repository at its tag, from which the API publishes the version.
		if arts.Clone == nil {
			return errors.New("the work item names no repository")
		}
		if err := cloneInto(); err != nil {
			return err
		}
		if arts.Kind == models.WorkItemConfigurationSnapshot && arts.Clone.Commit == "" {
			ref, err := cl.localGit(ctx, repo, "rev-parse", "--symbolic-full-name", "HEAD")
			if err != nil {
				return fmt.Errorf("reading the captured branch: %w", err)
			}
			if name, ok := strings.CutPrefix(strings.TrimSuffix(string(ref), "\n"), "refs/heads/"); ok {
				branch = name
			}
		}
		if arts.Kind == models.WorkItemConfigurationSnapshot && arts.PreparationDirectory != nil {
			var err error
			if manifest.Preparation, err = recognizeTool(repo, *arts.PreparationDirectory, tools, out); err != nil {
				return err
			}
		}
		data, pointers, err := captureTree(ctx, repo, arts.Kind, out)
		if err != nil {
			return fmt.Errorf("archiving the configuration: %w", err)
		}
		_, _ = fmt.Fprintf(out, "Captured the configuration at %s (%d bytes)\n", result.Commit, len(data))
		return upload(data, pointers)
	case models.WorkItemInventoryFileSync:
		if arts.Clone == nil {
			return errors.New("the work item names no repository")
		}
		if err := cloneInto(); err != nil {
			return err
		}
		file, err := inventoryFile(repo, arts.InventoryPath)
		if err != nil {
			return err
		}
		if manifest.LFSPointerCount, err = inventoryPointers(ctx, repo, arts.InventoryPath); err != nil {
			return err
		}
		reportLFSPointers(out, manifest.LFSPointerCount)
		result.Manifest = &manifest
		if arts.Inventory != nil {
			credentials, err := credentialEnv(ctx, cl, arts, repo, file, secrets, mask)
			if err != nil {
				return err
			}
			isolated := append(ansible.IsolatedEnv(), own...)
			return parseInventoryFile(ctx, arts, file, InventoryCommandEnv(isolated, credentials), out, result)
		}
		content, err := os.ReadFile(file) //nolint:gosec // G304: a file of this work item's own clone
		if err != nil {
			return fmt.Errorf("reading the inventory file: %w", err)
		}
		mask.AddInventory(string(content))
		// Azure Workload Identity reads the subscription from the environment.
		var credentials []string
		if sub := azureSubscription(file, arts.AzureBindingSubscriptionID, arts.AzureSubscriptionID); sub != "" {
			credentials = append(credentials, "AZURE_SUBSCRIPTION_ID="+sub)
		}
		return parseInventoryFile(ctx, arts, file, InventoryCommandEnv(env, credentials), out, result)
	case models.WorkItemConstructedRebuild, models.WorkItemDynamicSourceSync:
		if arts.Inventory == nil {
			return errors.New("the work item carries no inventory command")
		}
		args, credentials, err := materialize(arts.Inventory, secrets)
		if err != nil {
			return err
		}
		if arts.Inventory.AzureIdentity != "" {
			_, _ = fmt.Fprintf(out, "Signing in to Azure as %s.\n", arts.Inventory.AzureIdentity)
		}
		_, _ = fmt.Fprintf(out, "$ ansible-inventory %s\n\n", strings.ReplaceAll(strings.Join(args, " "), secrets.Dir(), "<secrets>"))
		return inventory(ctx, args, InventoryCommandEnv(env, credentials), out, result)
	}
	return fmt.Errorf("work item kind %q is not supported", arts.Kind)
}

// parseInventoryFile runs ansible-inventory on the repository's inventory file.
func parseInventoryFile(ctx context.Context, arts *runnercontract.WorkItemArtifacts, file string, env []string, out io.Writer, result *runnercontract.WorkResult) error {
	_, _ = fmt.Fprintf(out, "Parsing %s @ %s\n$ ansible-inventory -i %s --list --export\n\n", arts.InventoryPath, result.Commit, arts.InventoryPath)
	return inventory(ctx, []string{"-i", file, "--list", "--export"}, env, out, result)
}

// inventory runs ansible-inventory and records its output and diagnostics in result.
func inventory(ctx context.Context, args, env []string, out io.Writer, result *runnercontract.WorkResult) error {
	parsed, stderr, err := RunAnsibleInventory(ctx, args, env, out)
	result.Stderr = stderr
	if err != nil {
		return err
	}
	raw, err := json.Marshal(parsed)
	if err != nil {
		return fmt.Errorf("encoding the inventory: %w", err)
	}
	result.Inventory = raw
	return nil
}

// materialize writes a command's files into the secret directory and puts its path in place of
// the placeholder in the arguments and environment.
func materialize(cmd *runnercontract.InventoryCommand, secrets *executor.SecretDir) (args, env []string, err error) {
	for name, content := range cmd.Files {
		path, err := within(secrets.Dir(), name)
		if err != nil {
			return nil, nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, nil, fmt.Errorf("creating the directory of %s: %w", name, err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return nil, nil, fmt.Errorf("writing %s: %w", name, err)
		}
	}
	expand := func(s string) string {
		return strings.ReplaceAll(s, runnercontract.SecretDirPlaceholder, secrets.Dir())
	}
	for _, a := range cmd.Args {
		args = append(args, expand(a))
	}
	for _, e := range cmd.Env {
		env = append(env, expand(e))
	}
	return args, env, nil
}

// within joins rel onto dir and refuses a path that leaves it.
func within(dir, rel string) (string, error) {
	path := filepath.Join(dir, filepath.FromSlash(rel))
	if r, err := filepath.Rel(dir, path); err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("refusing the path %q, which leaves its directory", rel)
	}
	return path, nil
}

// inventoryFile is the path of the inventory file rel in the clone repo. ansible-inventory follows
// links, in the file's own path and in the group_vars and host_vars it reads beside it, so a clone
// with a link that leaves the repository is refused, as is anything but a regular file and a script.
func inventoryFile(repo, rel string) (string, error) {
	file, err := within(repo, rel)
	if err != nil {
		return "", err
	}
	if r, err := filepath.Rel(repo, file); err != nil || r == ".git" || strings.HasPrefix(r, ".git"+string(filepath.Separator)) {
		return "", fmt.Errorf("refusing the inventory path %q: .git holds no inventory", rel)
	}
	if err := refuseOutsideLinks(repo); err != nil {
		return "", err
	}
	info, err := os.Stat(file)
	if err != nil {
		return "", fmt.Errorf("inventory file not found at path: %s", rel)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("the inventory path %s is not a regular file", rel)
	}
	if info.Mode()&0o111 != 0 {
		f, err := os.Open(file) //nolint:gosec // G304: a file of this work item's own clone
		if err != nil {
			return "", fmt.Errorf("reading the inventory file: %w", err)
		}
		defer func() { _ = f.Close() }()
		start := make([]byte, 2)
		if n, _ := io.ReadFull(f, start); n == 2 && string(start) == "#!" {
			return "", fmt.Errorf("the inventory file %s is a script, which a sync does not run; commit a static inventory or a plugin configuration", rel)
		}
	}
	return file, nil
}

// refuseOutsideLinks fails when a symbolic link of the clone repo leads outside it, or into its .git.
func refuseOutsideLinks(repo string) error {
	root, err := os.OpenRoot(repo)
	if err != nil {
		return fmt.Errorf("reading the clone: %w", err)
	}
	defer func() { _ = root.Close() }()
	paths := newRepoPaths(root)
	return fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("reading the clone: %w", err)
		}
		if d.IsDir() && isGitDir(d.Name()) {
			return fs.SkipDir
		}
		if d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		if _, ok := paths.follow(name); ok {
			return nil
		}
		target, err := root.Readlink(filepath.FromSlash(name))
		if err != nil {
			return fmt.Errorf("reading the clone: %w", err)
		}
		// A link to nothing is no way out as long as what it names is in the repository. When that is a
		// link itself, it is judged on its own.
		dir, last := path.Split(filepath.ToSlash(target))
		if _, _, ok := paths.walk(path.Dir(name), dir); ok && !path.IsAbs(target) && last != ".." && !isGitDir(last) {
			return nil
		}
		return fmt.Errorf("the symbolic link %s leaves the repository; remove it or point it at a file of the repository", name)
	})
}

func branchOf(src *runnercontract.CloneSource) string {
	if src.Branch == "" {
		return "main"
	}
	return src.Branch
}

// azureSubscription is the subscription an inventory file is read in: the subscription_id it names,
// else the binding's when it authenticates as the pod, whose identity the binding is, else the
// organization's.
func azureSubscription(path, binding, organization string) string {
	var doc map[string]any
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // G304: a file of this work item's own clone
		if yaml.Unmarshal(data, &doc) != nil {
			doc = nil
		}
	}
	if v, ok := doc["subscription_id"].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if binding != "" && asPodIdentity(doc) {
		return binding
	}
	return strings.TrimSpace(organization)
}

// asPodIdentity reports whether doc configures the azure_rm inventory plugin to authenticate with what
// the pod's environment holds, as the plugin decides it: when told to, or by default when the file
// names no profile, client or user of its own.
func asPodIdentity(doc map[string]any) bool {
	if plugin := doc["plugin"]; plugin != "azure_rm" && plugin != "azure.azcollection.azure_rm" {
		return false
	}
	switch doc["auth_source"] {
	case "env":
		return true
	case nil, "auto":
		return doc["profile"] == nil && doc["client_id"] == nil && doc["ad_user"] == nil
	}
	return false
}

// outputStream sends a work item's output to the API in order, every 4 KiB or a second after the last
// send, also when the work item prints nothing more, and the rest when closed.
type outputStream struct {
	ctx    context.Context //nolint:containedctx // the stream lives exactly as long as the work item
	client *executor.Client
	jobID  string
	// mask hides the work item's secrets, on whole lines, so that a value split over two writes is
	// not missed.
	mask *outputmask.Mask

	mu    sync.Mutex
	lines executor.LineSplitter
	// rests is what the mask carries from line to line.
	rests []string
	buf   bytes.Buffer
	last  time.Time
	// due sends what is buffered when no write does so in time. It is nil when none is waiting.
	due *time.Timer
}

// outputInterval is how long a whole line waits at most before it is sent.
const outputInterval = time.Second

func (o *outputStream) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.lines.Line = o.takeLocked
	_, _ = o.lines.Write(p)
	if time.Since(o.last) > outputInterval || o.buf.Len() > 4096 {
		o.flushLocked(o.ctx)
	} else if o.buf.Len() > 0 && o.due == nil {
		o.due = time.AfterFunc(outputInterval-time.Since(o.last), o.flushDue)
	}
	return len(p), nil
}

// flushDue sends what the last writes left. After a flush or Close there is nothing to send.
func (o *outputStream) flushDue() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.due = nil
	o.flushLocked(o.ctx)
}

// takeLocked masks a line and bounds the raw batch before the client encodes it.
func (o *outputStream) takeLocked(line string) {
	line, o.rests = o.mask.StderrLine(line, o.rests)
	if o.buf.Len()+len(line) > executor.MaxLineBytes {
		o.flushLocked(o.ctx)
	}
	o.buf.WriteString(line)
}

func (o *outputStream) flushLocked(ctx context.Context) {
	if o.buf.Len() == 0 {
		return
	}
	if err := o.client.Output(ctx, o.jobID, runnercontract.JobOutputRequest{Output: o.buf.String(), Stream: "stdout"}); err != nil {
		logger.Debugf("sending work item output: %v", err)
	}
	o.buf.Reset()
	o.last = time.Now()
}

// Close sends what is buffered, even after the work item's context ended.
func (o *outputStream) Close(ctx context.Context) {
	o.mu.Lock()
	defer o.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	o.ctx, o.lines.Line = ctx, o.takeLocked
	o.lines.Flush()
	o.flushLocked(ctx)
	if o.due != nil {
		o.due.Stop()
	}
}
