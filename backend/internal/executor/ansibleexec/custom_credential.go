// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/ansible/jobnames"
)

// The credentials of a custom type (#991, D6). Their injectors are Jinja templates an organization wrote.
// render_injectors.py renders them, in a process of its own, before the play starts, and what comes out of
// it reaches the play as environment variables, extra variables and files.

// renderSource is the renderer, which the executor brings, so that every job image renders alike.
//
//go:embed render_injectors.py
var renderSource []byte

// renderTimeout bounds the rendering of all of a job's injectors. A variable so tests can shorten it.
var renderTimeout = 30 * time.Second

// renderLimits hold the renderer while it renders.
type renderLimits struct {
	// Value and Total are the bytes of one rendered value and of all of them.
	Value int `json:"value"`
	Total int `json:"total"`
	// Memory is what the renderer may use beside its own code, in bytes.
	Memory int `json:"memory"`
	// CPU is the seconds after which the system stops a renderer whose launcher was killed.
	CPU int `json:"cpu"`
}

var customLimits = renderLimits{Value: 1 << 20, Total: 8 << 20, Memory: 256 << 20}

// renderEnvironment are the launcher's variables the renderer gets, with the LC_ ones: where its programs
// are, and how text is written. Its templates are an organization's, so it gets neither the cloud identity
// nor the proxy of a play, nor what the operator passes on to jobs.
var renderEnvironment = []string{"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LANGUAGE", "TZ", "VIRTUAL_ENV"}

// maxEnvironmentEntry is the size at which Linux refuses NAME=value for a new process (MAX_ARG_STRLEN).
const maxEnvironmentEntry = 128 << 10

// startLimit is what the arguments and the environment of the play may take together. Linux allows a new
// process a quarter of its stack, at least 128 KiB and at most 6 MiB (execve(2)); a sixteenth of that is left
// for what the play adds when it starts a program of its own.
func startLimit() int {
	const least, most = 128 << 10, 6 << 20
	allowed := uint64(least)
	if stack, ok := stackLimit(); ok {
		allowed = min(max(stack/4, least), most)
	}
	return int(allowed - allowed/16) //nolint:gosec // G115: at most 6 MiB
}

// startSize is what the entries of an environment or of a command line count towards startLimit.
func startSize(entries []string) (size int) {
	for _, entry := range entries {
		size += len(entry) + 1 + 8 // its NUL and the pointer to it
	}
	return size
}

// customInjection is what the job's custom credentials give its play.
type customInjection struct {
	// args are ansible-playbook options and env environment variables.
	args, env []string
}

// renderCredential is a credential as the renderer reads it.
type renderCredential struct {
	Values    map[string]any                     `json:"values"`
	Keys      []string                           `json:"keys"`
	Injectors runnercontract.CredentialInjectors `json:"injectors"`
	// Paths are where the files of the injectors will be, by the injector's name.
	Paths map[string]string `json:"paths"`
}

// credentialError says why a custom credential stops its job. It goes to users and holds no value.
func credentialError(c *runnercontract.CustomCredential, format string, args ...any) error {
	return fmt.Errorf("the credential %q of type %q cannot be used: %s", c.Name, c.Type, fmt.Sprintf(format, args...))
}

// injectCustomCredentials renders the injectors of credentials and writes the files and variables they
// give into secrets. playArgs and playEnv are the play's command line and environment without them, none of
// which they may set, and home is the job's own home when it has one. mask gets the rendered values that a
// secret can be in.
func injectCustomCredentials(ctx context.Context, credentials []runnercontract.CustomCredential, playArgs, playEnv []string, secrets *executor.SecretDir, home []string, mask *outputmask.Mask) (customInjection, error) {
	var injection customInjection
	if len(credentials) == 0 {
		return injection, nil
	}
	given := make([]renderCredential, len(credentials))
	for i := range credentials {
		c := &credentials[i]
		// The API refuses such a name too. A mistake there must not set a variable of the platform.
		for _, name := range slices.Sorted(maps.Keys(c.Injectors.Env)) {
			if name == "" || strings.ContainsAny(name, "=\x00") || jobnames.Platform(name) {
				return injection, credentialError(c, "it sets the environment variable %q, which belongs to the platform", name)
			}
			// What the operator passes on to the jobs of this launcher, which the API does not know.
			if slices.ContainsFunc(playEnv, func(entry string) bool { return strings.HasPrefix(entry, name+"=") }) {
				return injection, credentialError(c, "it sets the environment variable %s, which the launcher already sets for this job", name)
			}
		}
		given[i] = renderCredential{Values: c.Values, Keys: c.PrivateKeyFields, Injectors: c.Injectors, Paths: map[string]string{}}
		for j, name := range slices.Sorted(maps.Keys(c.Injectors.File)) {
			given[i].Paths[name] = secrets.Path(fmt.Sprintf("custom_credential_%d_%d", i, j))
		}
	}
	rendered, err := renderInjectors(ctx, credentials, given, secrets.Dir(), home)
	if err != nil {
		return injection, err
	}

	for i := range rendered {
		maskRendered(mask, &credentials[i], &rendered[i])
	}
	vars := map[string]any{}
	limit, size := startLimit(), startSize(playArgs)+startSize(playEnv)
	for i, r := range rendered {
		for name, content := range r.File {
			if _, err := secrets.Write(filepath.Base(given[i].Paths[name]), []byte(content)); err != nil {
				return customInjection{}, credentialError(&credentials[i], "its file %s could not be written", name)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(r.Env)) {
			entry := name + "=" + r.Env[name]
			if len(entry) >= maxEnvironmentEntry {
				return customInjection{}, credentialError(&credentials[i], "the value of its injector env.%s is too large for an environment variable", name)
			}
			if strings.Contains(entry, "\x00") {
				return customInjection{}, credentialError(&credentials[i], "the value of its injector env.%s holds a NUL character, which an environment variable cannot", name)
			}
			if size += startSize([]string{entry}); size > limit {
				return customInjection{}, credentialError(&credentials[i], "with the value of its injector env.%s, the environment and arguments of the play are larger than the %d KiB this launcher can start a play with", name, limit>>10)
			}
			injection.env = append(injection.env, entry)
		}
		for name, value := range r.ExtraVars {
			vars[name] = asData(value)
		}
	}
	if len(vars) > 0 {
		encoded, err := json.Marshal(vars)
		if err != nil {
			return customInjection{}, errors.New("encoding the extra variables of the job's credentials failed")
		}
		path, err := secrets.Write("custom_credential_vars.json", encoded)
		if err != nil {
			return customInjection{}, err
		}
		injection.args = []string{"-e", "@" + path}
	}
	return injection, nil
}

// asData is value with its texts in the JSON form of Ansible's !unsafe. A rendered value is data, as in AWX:
// braces in a password are no template. The YAML form is no choice, because ansible-core 2.19 and later read
// !unsafe "0123" as a number.
func asData(value any) any {
	switch value := value.(type) {
	case map[string]any:
		data := make(map[string]any, len(value))
		for name, item := range value {
			data[name] = asData(item)
		}
		return data
	case []any:
		data := make([]any, len(value))
		for i, item := range value {
			data[i] = asData(item)
		}
		return data
	default: // text: the renderer returns nothing else
		return map[string]any{"__ansible_unsafe": value}
	}
}

// renderInjectors runs the renderer on given, which holds credentials in the same order, and returns their
// injectors with every template rendered. The renderer's files are in a directory of their own under dir,
// which is shredded before the play starts: they hold values that no injector may give the play.
func renderInjectors(ctx context.Context, credentials []runnercontract.CustomCredential, given []renderCredential, dir string, home []string) ([]runnercontract.CredentialInjectors, error) {
	work, err := executor.NewSecretDir(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := work.Shred(); err != nil {
			logger.Warnf("Removing the files of the credential renderer: %v", err) // the job's own cleanup tries again
		}
	}()
	env := append(slices.DeleteFunc(ansible.IsolatedEnv(), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return !slices.Contains(renderEnvironment, name) && !strings.HasPrefix(name, "LC_")
	}), home...)
	python, err := ansiblePython(ctx, work, env)
	if err != nil {
		return nil, err
	}
	limits := customLimits
	limits.CPU = int(renderTimeout/time.Second) + 1
	input, err := json.Marshal(map[string]any{"credentials": given, "limits": limits})
	if err != nil {
		return nil, errors.New("encoding the job's credentials for their renderer failed")
	}
	script, err := work.Write("render_injectors.py", renderSource)
	if err != nil {
		return nil, err
	}
	source, err := work.Write("input.json", input)
	if err != nil {
		return nil, err
	}
	result := work.Path("result.json")

	render, cancel := context.WithTimeout(ctx, renderTimeout)
	defer cancel()
	cmd := executor.AuxiliaryCommand(render, python, "-B", script, source, result)
	cmd.Dir, cmd.Env = work.Dir(), env
	// What it writes to stderr is dropped: Python's own message can quote a value.
	var said bytes.Buffer
	cmd.Stdout = &said
	runErr := executor.Run(render, cmd)
	at, end := readRenderer(said.Bytes())
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case end.Refused != "":
		return nil, at.failure(credentials, end.Refused)
	case render.Err() != nil:
		return nil, at.failure(credentials, fmt.Sprintf("rendering the job's credentials took longer than %s", renderTimeout))
	case runErr != nil || !end.Rendered:
		logger.Errorf("The renderer of the job's credentials ended without a result: %v", runErr)
		return nil, at.failure(credentials, "the program that renders it stopped unexpectedly")
	}
	output, err := os.ReadFile(result) //nolint:gosec // G304: a fixed name in the job's secret directory
	if err != nil {
		return nil, fmt.Errorf("reading the rendered credentials: %w", err)
	}
	var rendered []runnercontract.CredentialInjectors
	if err := json.Unmarshal(output, &rendered); err != nil || len(rendered) != len(credentials) {
		return nil, errors.New("the rendered credentials are not readable") // the decoder's message can quote a value
	}
	return rendered, nil
}

// renderLine is a line of the renderer's output: the injector it is about to render, or how it ended.
type renderLine struct {
	Credential int    `json:"credential"`
	Injector   string `json:"injector"`
	Refused    string `json:"refused"`
	Rendered   bool   `json:"rendered"`
}

// readRenderer returns the last injector the renderer started on and its last line.
func readRenderer(output []byte) (at, end renderLine) {
	for line := range bytes.Lines(output) {
		var said renderLine
		if json.Unmarshal(line, &said) != nil {
			continue // cut off when it was stopped
		}
		if end = said; said.Injector != "" {
			at = said
		}
	}
	return at, end
}

// failure is why the injector could not be rendered.
func (l renderLine) failure(credentials []runnercontract.CustomCredential, reason string) error {
	if l.Injector == "" || l.Credential < 0 || l.Credential >= len(credentials) {
		return errors.New("the job's credentials of a custom type cannot be used: " + reason)
	}
	return credentialError(&credentials[l.Credential], "its injector %s failed: %s", l.Injector, reason)
}

// pythonOfAnsible finds the interpreter in what ansible-playbook --version prints.
var pythonOfAnsible = regexp.MustCompile(`(?m)^\s*python version = .* \((/.*)\)\s*$`)

// ansiblePython is the interpreter that runs ansible-playbook. Ansible is asked for it, because the program
// on the PATH can be a script that starts another one. It runs without the job's configuration, whose
// plugins and paths are the play's.
func ansiblePython(ctx context.Context, work *executor.SecretDir, env []string) (string, error) {
	cfg, err := work.Write("ansible.cfg", nil)
	if err != nil {
		return "", err
	}
	ask, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	cmd := executor.AuxiliaryCommand(ask, "ansible-playbook", "--version")
	cmd.Dir = work.Dir()
	cmd.Env = append(slices.Clone(env), "ANSIBLE_CONFIG="+cfg, "ANSIBLE_HOME="+work.Path("home"), "ANSIBLE_LOCAL_TEMP="+work.Path("local"))
	output, err := executor.Output(ask, cmd)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	found := pythonOfAnsible.FindSubmatch(output)
	if err != nil || found == nil {
		logger.Errorf("Finding the Python of ansible-playbook: %v", err)
		return "", errors.New("the job's credentials of a custom type cannot be used: ansible-playbook --version did not name its Python")
	}
	return string(found[1]), nil
}
