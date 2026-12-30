// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// renderStubs are newJobStubs whose ansible-playbook still tells its Python, so that the job renders its
// credentials with the real one, and which records a play instead of running it.
func renderStubs(t *testing.T) *jobStubs {
	t.Helper()
	requireAnsiblePlaybook(t)
	program, err := exec.LookPath("ansible-playbook")
	if err != nil {
		t.Fatal(err)
	}
	stubs := newJobStubs(t)
	stubs.write(t, "ansible-playbook", "#!/bin/sh\nif [ \"$1\" = --version ]; then exec '"+program+"' --version; fi\n"+ansiblePlaybookStub)
	return stubs
}

// write puts an executable script among the stubs.
func (s *jobStubs) write(t *testing.T, name, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, name), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
}

const (
	renderToken = "tok-4f1c-secret"
	renderPin   = "88776655"
)

// renderJob is a job with one credential, "own" of the type "Own type", that has injectors.
func renderJob(injectors runnercontract.CredentialInjectors) *fakeControlPlane {
	return &fakeControlPlane{artifacts: map[string]any{
		"playbook_path": "site.yml", "playbook_content": "- hosts: all\n",
		"custom_credentials": []runnercontract.CustomCredential{{
			Name: "own", Type: "Own type", SecretFields: []string{"token", "pin"}, Injectors: injectors,
			Values: map[string]any{"token": renderToken, "pin": renderPin, "region": "eu-west", "verify": true, "note": ""},
		}},
	}}
}

func environment(template string) runnercontract.CredentialInjectors {
	return runnercontract.CredentialInjectors{Env: map[string]string{"OWN_VALUE": template}}
}

func TestCustomCredentialRender_RendersAsJinjaDoes(t *testing.T) {
	want := map[string]string{
		"FILTER":      "{{ region | upper | replace('-', '_') }}",
		"CONDITION":   "{% if verify and not note %}checked{% else %}unchecked{% endif %}",
		"BINDING":     "{% set host = region ~ '.example.com' %}https://{{ host }}/{{ host | length }}",
		"LOOP":        "{% for part in region.split('-') %}{{ loop.index }}{{ part }}{% if not loop.last %},{% endif %}{% endfor %}",
		"MACRO":       "{% macro twice(x) %}{{ x }}{{ x }}{% endmacro %}{{ twice(region) }}",
		"DEFAULT":     "{{ missing | default('fallback') }}{{ note | default('unused') }}",
		"RAW":         "{% raw %}{{ region }}{% endraw %}",
		"FORMAT":      "{{ '{}/{:>4}'.format(region, 7) }} {{ '%s!' | format(region) }}",
		"ATTRIBUTE":   "{{ (region | attr('upper'))() }} {{ ('<{}>' | attr('format'))(region) }}",
		"LAST_LINE":   "one\n",
		"MANY_VALUES": "{{ [region, verify, 1.5, none] | join(';') }}",
	}
	rendered := map[string]string{
		"FILTER": "EU_WEST", "CONDITION": "checked", "BINDING": "https://eu-west.example.com/19", "LOOP": "1eu,2west",
		"MACRO": "eu-westeu-west", "DEFAULT": "fallback", "RAW": "{{ region }}", "FORMAT": "eu-west/   7 eu-west!",
		"ATTRIBUTE": "EU-WEST <eu-west>", "LAST_LINE": "one", "MANY_VALUES": "eu-west;True;1.5;None",
	}
	stubs := renderStubs(t)
	cp := renderJob(runnercontract.CredentialInjectors{Env: want})
	if result := runJob(t, cp, Options{}).result; result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", result)
	}
	env := strings.Split(stubs.read(t, "full_env"), "\n")
	for name := range want {
		if got := envLookup(env, name); got != rendered[name] {
			t.Errorf("%s = %q, want %q", want[name], got, rendered[name])
		}
	}
}

// An injector that does not render ends the job before its play. The message names the credential, its type
// and the injector, and neither it nor anything else the job reports holds a value.
func TestCustomCredentialRender_AFailureStopsTheJob(t *testing.T) {
	const (
		syntax    = "its template has a syntax error on line 1"
		undefined = "its template uses something that is not defined"
		sandbox   = "its template does something that Jinja's sandbox does not allow"
		tooLarge  = "its value is larger than 1048576 bytes"
		memory    = "its template needs more memory than it may use"
	)
	large := map[string]string{}
	for i := range 9 {
		large[fmt.Sprintf("template.part%d", i)] = "{{ 'x' * 1000000 }}"
	}
	tests := map[string]struct {
		injectors        runnercontract.CredentialInjectors
		injector, reason string
	}{
		"a syntax error":                 {environment("a{{ token "), "env.OWN_VALUE", syntax},
		"a filter that does not exist":   {environment("{{ token | nofilter }}"), "env.OWN_VALUE", syntax + ": No filter named 'nofilter'"},
		"an undefined name":              {environment("{{ user }}:{{ token }}"), "env.OWN_VALUE", undefined + ": user"},
		"an undefined name in a branch":  {environment("{% if token and nope %}a{% endif %}"), "env.OWN_VALUE", undefined + ": nope"},
		"a member that does not exist":   {environment("{{ {}[token] }}"), "env.OWN_VALUE", undefined},
		"a file that is not one":         {environment("{{ tower.filename }}"), "env.OWN_VALUE", undefined},
		"a filter named by a value":      {environment("{{ [1] | map(token) | list }}"), "env.OWN_VALUE", "could not be rendered"},
		"an operation a value has not":   {environment("{{ token + 1 }}"), "env.OWN_VALUE", "could not be rendered (TypeError)"},
		"a template of another file":     {environment("{% include token %}"), "env.OWN_VALUE", "could not be rendered"},
		"the class of a value":           {environment("{{ token.__class__.__mro__ }}"), "env.OWN_VALUE", sandbox},
		"the class through a filter":     {environment("{{ token | attr('__class__') }}"), "env.OWN_VALUE", sandbox},
		"the class through an item":      {environment("{{ token['__class__'] }}"), "env.OWN_VALUE", sandbox},
		"a call into os":                 {environment("{{ lipsum.__globals__['os'].popen('id').read() }}"), "env.OWN_VALUE", sandbox},
		"os through another global":      {environment("{{ cycler.__init__.__globals__.os.system('id') }}"), "env.OWN_VALUE", sandbox},
		"a format string":                {environment("{{ '{0.__class__}'.format(token) }}"), "env.OWN_VALUE", sandbox},
		"a format string by a filter":    {environment("{{ ('{0.__class__}' | attr('format'))(token) }}"), "env.OWN_VALUE", sandbox},
		"a format string by map":         {environment("{{ (['{0.__class__}'] | map('attr', 'format') | first)(token) }}"), "env.OWN_VALUE", sandbox},
		"a format string with a mapping": {environment("{{ '{a.__class__}'.format_map({'a': token}) }}"), "env.OWN_VALUE", sandbox},
		"a changed list":                 {environment("{% set all = [token] %}{{ all.append(1) }}"), "env.OWN_VALUE", sandbox},
		"a changed file path":            {environment("{% set tower.filename = '/etc/passwd' %}"), "env.OWN_VALUE", "could not be rendered"},
		"output without an end":          {environment("{% for i in range(99999) %}{% for i in range(99999) %}{{ token }}{% endfor %}{% endfor %}"), "env.OWN_VALUE", tooLarge},
		"one large text":                 {environment("{{ 'x' * 2000000 }}"), "env.OWN_VALUE", tooLarge},
		"a text larger than the memory":  {environment("{{ 'x' * 9000000000 }}"), "env.OWN_VALUE", memory},
		"a text that keeps growing": {
			environment("{% set all = namespace(x=token) %}{% for i in range(60) %}{% set all.x = all.x ~ all.x %}{% endfor %}"), "env.OWN_VALUE", memory,
		},
		"values that are too large together": {runnercontract.CredentialInjectors{File: large}, "file.template.part8", "too large together"},
		"more than a variable can hold":      {environment("{{ 'x' * 140000 }}"), "env.OWN_VALUE", "too large for an environment variable"},
		"a character no variable can hold":   {environment(`{{ "\x00" }}`), "env.OWN_VALUE", "NUL character"},
		"half a character":                   {environment(`{{ "\ud800" }}{{ token }}`), "env.OWN_VALUE", "could not be rendered"},
		"a file":                             {runnercontract.CredentialInjectors{File: map[string]string{"template": "{{ nope }}"}}, "file.template", undefined + ": nope"},
		"a text inside a variable": {
			runnercontract.CredentialInjectors{ExtraVars: map[string]any{"own": map[string]any{"list": []any{"{{ token }}", "{{ nope }}"}}}},
			"extra_vars.own.list.1", undefined + ": nope",
		},
	}
	// Each case runs the real Python renderer. They can share Ansible's interpreter discovery.
	requireAnsiblePlaybook(t)
	version, err := exec.CommandContext(t.Context(), "ansible-playbook", "--version").Output()
	if err != nil {
		t.Fatalf("reading the Ansible version: %v", err)
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			stubs := newJobStubs(t)
			if err := os.WriteFile(filepath.Join(stubs.dir, "version"), version, 0o600); err != nil {
				t.Fatalf("writing the Ansible version fixture: %v", err)
			}
			stubs.write(t, "ansible-playbook", "#!/bin/sh\nif [ \"$1\" = --version ]; then exec cat \"$(dirname \"$0\")/version\"; fi\n"+ansiblePlaybookStub)
			cp := renderJob(tt.injectors)
			run := runJob(t, cp, Options{})
			if run.result.Status != "failed" || stubs.read(t, "args") != "" {
				t.Fatalf("result = %+v and the play ran with %q, want a failure before the play", run.result, stubs.read(t, "args"))
			}
			for _, part := range []string{`the credential "own" of type "Own type"`, "injector " + tt.injector + " ", tt.reason} {
				if !strings.Contains(run.result.ErrorMessage, part) {
					t.Errorf("the error %q does not say %q", run.result.ErrorMessage, part)
				}
			}
			for where, text := range map[string]string{
				"error": run.result.ErrorMessage, "completion": string(cp.completionBody), "output": strings.Join(cp.outputs, ""), "events": fmt.Sprint(cp.recorded()),
			} {
				if strings.Contains(text, "tok-4f1c") || strings.Contains(text, renderPin) {
					t.Errorf("the %s holds a value: %s", where, text)
				}
			}
		})
	}
}

// AWX's documented example with several files, unchanged: it misses a closing brace, which the save of a
// type does not find.
func TestCustomCredentialRender_AWXExampleWithItsTypingError(t *testing.T) {
	stubs := renderStubs(t)
	cp := renderJob(runnercontract.CredentialInjectors{})
	cp.artifacts["custom_credentials"] = []runnercontract.CustomCredential{
		awxCredential(t, "multiple_files", "multiple_files", map[string]any{"cert": "certificate-1", "key": "key-4f1c"}),
	}
	result := runJob(t, cp, Options{}).result
	const want = `the credential "example" of type "AWX multiple_files" cannot be used: its injector env.MY_CERT failed: its template has a syntax error on line 1: `
	if result.Status != "failed" || !strings.Contains(result.ErrorMessage, want) || stubs.read(t, "args") != "" {
		t.Errorf("result = %+v and the play ran with %q, want a failure before the play that says %s", result, stubs.read(t, "args"), want)
	}
}

// endless keeps the renderer busy without any output.
const endless = "{% for i in range(99999) %}{% for i in range(99999) %}{% endfor %}{% endfor %}"

func TestCustomCredentialRender_IsBoundInTime(t *testing.T) {
	limit := renderTimeout
	renderTimeout = 3 * time.Second
	t.Cleanup(func() { renderTimeout = limit })
	stubs := renderStubs(t)
	result := runJob(t, renderJob(environment(endless)), Options{}).result
	const want = `the credential "own" of type "Own type" cannot be used: its injector env.OWN_VALUE failed: rendering the job's credentials took longer than 3s`
	if result.Status != "failed" || result.TimedOut || !strings.Contains(result.ErrorMessage, want) || stubs.read(t, "args") != "" {
		t.Errorf("result = %+v and the play ran with %q, want a failure before the play that says %s", result, stubs.read(t, "args"), want)
	}
}

func TestCustomCredentialRender_StopsWithTheJob(t *testing.T) {
	stubs := renderStubs(t)
	cp := renderJob(environment(endless))
	root := t.TempDir()
	var canceled time.Time
	go func() {
		// The renderer has its input, so it is running or about to.
		for !t.Failed() {
			if found, _ := filepath.Glob(filepath.Join(root, "ansible-job-*", "secrets", "stackweaver-secrets-*", "input.json")); len(found) > 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(time.Second)
		cp.mu.Lock()
		defer cp.mu.Unlock()
		cp.jobStatus, canceled = "canceled", time.Now()
	}()
	result := runJob(t, cp, Options{WorkRoot: root}).result
	if result.Status != "canceled" || stubs.read(t, "args") != "" {
		t.Errorf("result = %+v and the play ran with %q, want canceled before the play", result, stubs.read(t, "args"))
	}
	if took := time.Since(canceled); canceled.IsZero() || took > renderTimeout/2 {
		t.Errorf("the job ended %s after its cancel", took)
	}
}

// Nothing the renderer is started with holds a value: neither its arguments nor its environment. Its files
// are its user's alone, and are gone when the play starts.
func TestCustomCredentialRender_HandsNoSecretToAProcess(t *testing.T) {
	requireAnsiblePlaybook(t)
	version, err := exec.CommandContext(t.Context(), "ansible-playbook", "--version").Output()
	if err != nil {
		t.Fatal(err)
	}
	python := string(pythonOfAnsible.FindSubmatch(version)[1])
	// What a launcher holds and what it passes on to a play: its own secrets, its cloud identity, what the
	// operator lists, a proxy's password and a ticket cache.
	t.Setenv("DATABASE_PASSWORD", "launcher-secret")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "/launcher-secret")
	t.Setenv("AZURE_CLIENT_ID", "launcher-secret")
	t.Setenv("AZURE_SUBSCRIPTION_ID", "launcher-secret")
	t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", "OPERATOR_TOKEN,KRB5CCNAME")
	t.Setenv("OPERATOR_TOKEN", "launcher-secret")
	t.Setenv("KRB5CCNAME", "launcher-secret")
	t.Setenv("HTTPS_PROXY", "http://user:launcher-secret@proxy.example.com")

	stubs := newJobStubs(t)
	stubs.write(t, "python", `#!/bin/sh
rec="$(dirname "$0")"
echo "$@" > "$rec/render_args"
env > "$rec/render_env"
umask 000
'`+python+`' "$@" || exit
stat -c '%a %n' "$(dirname "$2")"/* > "$rec/render_files"
`)
	stubs.write(t, "ansible-playbook", "#!/bin/sh\nif [ \"$1\" = --version ]; then echo \"  python version = 3 (x) [y] ($(dirname \"$0\")/python)\"; exit; fi\n"+
		ansiblePlaybookStub+"find \"$(dirname \"$2\")\" -name 'custom_credential*' -exec stat -c '%a %n' {} + > \"$rec/play_files\"\nfind \"$(dirname \"$2\")\" -name input.json -o -name result.json -o -name 'render_*' > \"$rec/left\"\n")
	run := runJob(t, renderJob(runnercontract.CredentialInjectors{
		Env:       map[string]string{"OWN_VALUE": "{{ token }}"},
		ExtraVars: map[string]any{"own": "{{ pin }}"},
		File:      map[string]string{"template": "{{ token }}"},
	}), Options{})
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	for where, text := range map[string]string{
		"renderer's arguments": stubs.read(t, "render_args"), "renderer's environment": stubs.read(t, "render_env"), "play's arguments": stubs.read(t, "args"),
	} {
		if text == "" {
			t.Errorf("the %s were not recorded", where)
		}
		for _, secret := range []string{renderToken, renderPin, "launcher-secret"} {
			if strings.Contains(text, secret) {
				t.Errorf("the %s hold a secret:\n%s", where, text)
			}
		}
	}
	for line := range strings.Lines(stubs.read(t, "render_env")) {
		// The shell of this test's stub adds the last three.
		if name, _, _ := strings.Cut(strings.TrimSpace(line), "="); !slices.Contains(renderEnvironment, name) && !strings.HasPrefix(name, "LC_") &&
			!slices.Contains([]string{"ANSIBLE_HOME", "PWD", "SHLVL", "_"}, name) {
			t.Errorf("the renderer has the variable %s", name)
		}
	}
	modes := map[string]string{}
	for _, record := range []string{"render_files", "play_files"} {
		for line := range strings.Lines(stubs.read(t, record)) {
			mode, path, _ := strings.Cut(strings.TrimSpace(line), " ")
			modes[filepath.Base(path)] = mode
		}
	}
	want := map[string]string{
		"ansible.cfg": "600", "render_injectors.py": "600", "input.json": "600", "result.json": "600",
		"custom_credential_0_0": "600", "custom_credential_vars.json": "600",
	}
	for name := range modes {
		if name == "home" || name == "local" { // directories Ansible made for itself
			delete(modes, name)
		}
	}
	if !maps.Equal(modes, want) {
		t.Errorf("the job had the files %v, want %v", modes, want)
	}
	if left := stubs.read(t, "left"); left != "" {
		t.Errorf("the play started with files of the renderer:\n%s", left)
	}
}

// The system starts a program only when its arguments and environment fit together. Values that are each
// small enough and too large together stop the job with the name of the injector that no longer fits.
func TestCustomCredentialRender_TooLargeTogether(t *testing.T) {
	injectors := func(count int) runnercontract.CredentialInjectors {
		env := map[string]string{}
		for i := range count {
			env[fmt.Sprintf("BIG_%02d", i)] = "{{ 'x' * 120000 }}"
		}
		return runnercontract.CredentialInjectors{Env: env}
	}
	stubs := renderStubs(t)
	if result := runJob(t, renderJob(injectors(10)), Options{}).result; result.Status != "completed" {
		t.Errorf("1.2 MB of values = %+v, want completed", result)
	}
	if err := os.Remove(filepath.Join(stubs.dir, "args")); err != nil {
		t.Fatal(err)
	}
	result := runJob(t, renderJob(injectors(60)), Options{}).result
	const want = `^Failed to prepare the job's credentials: the credential "own" of type "Own type" cannot be used: with the value of its injector env\.BIG_\d\d, the environment and arguments of the play are larger than the \d+ KiB this launcher can start a play with$`
	if result.Status != "failed" || !regexp.MustCompile(want).MatchString(result.ErrorMessage) || stubs.read(t, "args") != "" {
		t.Errorf("result = %+v, want a failure before the play that matches %s", result, want)
	}
}
