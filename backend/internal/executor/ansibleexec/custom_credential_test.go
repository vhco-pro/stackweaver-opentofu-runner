// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The credentials of a custom type (#991) in jobs that the real ansible-playbook runs on localhost. In the
// Ansible job image these run through make test-ansible-job-image.

// injected is what a play found of the job's credentials.
type injected struct {
	Env   map[string]string `json:"env"`
	Vars  map[string]any    `json:"vars"`
	Files map[string]struct {
		Path    string `json:"path"`
		Mode    string `json:"mode"`
		Content string `json:"content"`
	} `json:"files"`
}

// customCredentialJob is a job on localhost with credentials whose play writes what it finds into the file
// record: its whole environment, the variables vars, and the file each environment variable of files names.
// The play starts with tasks. members are further members of the job's artifacts.
func customCredentialJob(t *testing.T, credentials []runnercontract.CustomCredential, members map[string]any, vars, files []string, tasks string) (cp *fakeControlPlane, record string) {
	t.Helper()
	requireAnsiblePlaybook(t)
	record = filepath.Join(t.TempDir(), "record.py.json")
	// The variables reach the script as JSON on its standard input, so the play does nothing with a value.
	var names []string
	for _, name := range vars {
		names = append(names, fmt.Sprintf("%q: %s", name, name))
	}
	tasks += fmt.Sprintf(`    - name: record
      no_log: true
      ansible.builtin.command:
        argv: ["{{ ansible_playbook_python }}", "{{ playbook_dir }}/record.py", %q, %q]
        stdin: >-
          {{ {%s} | to_json }}
`, record, strings.Join(files, ","), strings.Join(names, ", "))
	all := map[string]any{"custom_credentials": credentials}
	maps.Copy(all, members)
	all["inventory_content"] = `{"all": {"hosts": {"localhost": {"ansible_connection": "local"}}}}`
	return nestedPlaybookJob(t, all, map[string]string{
		"playbooks/x/site.yml": "- hosts: localhost\n  gather_facts: false\n  tasks:\n" + tasks,
		"playbooks/x/record.py": `import json, os, sys
files = {}
for name in filter(None, sys.argv[2].split(",")):
    path = os.environ[name]
    with open(path, encoding="utf-8", newline="") as file:
        files[name] = {"path": path, "mode": oct(os.stat(path).st_mode & 0o7777), "content": file.read()}
with open(sys.argv[1], "w") as out:
    json.dump({"env": dict(os.environ), "vars": json.load(sys.stdin), "files": files}, out)
`,
	}), record
}

// runInjected runs the job, which must succeed, and returns what its play recorded.
func runInjected(t *testing.T, cp *fakeControlPlane, record string) injected {
	t.Helper()
	run := runJob(t, cp, Options{})
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed; output:\n%s", run.result, strings.Join(cp.outputs, "\n"))
	}
	var found injected
	content, err := os.ReadFile(record) //nolint:gosec // G304: a file of the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(content, &found); err != nil {
		t.Fatal(err)
	}
	for name, file := range found.Files {
		if file.Mode != "0o600" {
			t.Errorf("the file of %s has mode %s, want 0600", name, file.Mode)
		}
		if !inSecretDir(run.root, file.Path) {
			t.Errorf("the file of %s is %s, which is not in the job's secret directory", name, file.Path)
		}
		if _, err := os.Stat(file.Path); !os.IsNotExist(err) {
			t.Errorf("the file of %s outlived the job (stat error %v)", name, err)
		}
	}
	return found
}

func TestCustomCredential_ReachesThePlay(t *testing.T) {
	const (
		token = " tök'en \"q\" $HOME \\n {{ 1 + 1 }} {% raw %} # 😀 " //nolint:gosec // G101: a made-up value
		key   = "-----BEGIN KEY-----\nline: 1\n-----END KEY-----\n"
	)
	credentials := []runnercontract.CustomCredential{
		{
			Name: "monitoring", Type: "Monitoring API",
			Values:       map[string]any{"token": token, "key": key, "region": "eu-west", "verify": true, "note": ""},
			SecretFields: []string{"token", "key"},
			Injectors: runnercontract.CredentialInjectors{
				Env: map[string]string{
					"MON_API": "{{ token }}", "MON_KEY_FILE": "{{ tower.filename.key }}", "MON_INI": "{{ stackweaver.filename.ini }}",
					"MON_NOTE": "{{ note }}", "MON_VERIFY": "{{ verify }}",
				},
				ExtraVars: map[string]any{
					"mon_region": "{{ region }}", "yes": "no",
					// Texts that YAML reads as something else.
					"mon_texts": []any{"0123", "1e3", "null", "true", "2026-01-01", "", "- a", "{a: 1}"}, "mon_pin": "0123",
					"mon": map[string]any{"token": "{{ token }}", "list": []any{"{{ region }}-1", map[string]any{"key": "{{ key }}"}}, "ini": "{{ tower.filename.ini }}"}, //nolint:gosec // G101: templates
				},
				File: map[string]string{
					"template.key": "{{ key }}",
					"template.ini": "[mon]\nregion={{ region }}\nkey_file={{ tower.filename.key }}\n\n",
				},
			},
		},
		// A second credential with a file of its own, which has no name.
		{
			Name: "store", Type: "Store", Values: map[string]any{"password": "store-pass"}, SecretFields: []string{"password"},
			Injectors: runnercontract.CredentialInjectors{
				Env:  map[string]string{"STORE_FILE": "{{ tower.filename }}"},
				File: map[string]string{"template": "{{ password }}"},
			},
		},
	}
	cp, record := customCredentialJob(t, credentials, nil, []string{"mon_region", "mon", "yes", "mon_texts", "mon_pin"}, []string{"MON_KEY_FILE", "MON_INI", "STORE_FILE"}, "")
	found := runInjected(t, cp, record)

	for name, want := range map[string]string{"MON_API": token, "MON_NOTE": "", "MON_VERIFY": "True"} {
		if got, set := found.Env[name]; !set || got != want {
			t.Errorf("the play has %s=%q (set: %t), want %q", name, got, set, want)
		}
	}
	wantVars := map[string]any{
		"mon_region": "eu-west", "yes": "no", "mon_pin": "0123",
		"mon_texts": []any{"0123", "1e3", "null", "true", "2026-01-01", "", "- a", "{a: 1}"},
		"mon":       map[string]any{"token": token, "list": []any{"eu-west-1", map[string]any{"key": key}}, "ini": found.Files["MON_INI"].Path},
	}
	if !reflect.DeepEqual(found.Vars, wantVars) {
		t.Errorf("the play has the variables %q, want %q", found.Vars, wantVars)
	}
	// Jinja drops one newline at the end of a template, and none of a value.
	for name, want := range map[string]string{
		"MON_KEY_FILE": key, "MON_INI": "[mon]\nregion=eu-west\nkey_file=" + found.Files["MON_KEY_FILE"].Path + "\n", "STORE_FILE": "store-pass",
	} {
		if got := found.Files[name].Content; got != want {
			t.Errorf("the file of %s holds %q, want %q", name, got, want)
		}
	}
}

// awxCredentialTypes is where core keeps the examples of AWX's documentation. The job image's run mounts it
// at the place this path has from there.
const awxCredentialTypes = "../../../../core/services/ansible/testdata/awx-credential-types/" //nolint:gosec // G101: a path

func readAWXExample(t *testing.T, name string, into any) {
	t.Helper()
	content, err := os.ReadFile(awxCredentialTypes + name + ".json") //nolint:gosec // G304: core's testdata
	if err != nil {
		t.Fatalf("reading AWX's example: %v", err)
	}
	if err := json.Unmarshal(content, into); err != nil {
		t.Fatalf("reading AWX's example %s: %v", name, err)
	}
}

// awxCredential is a credential of the type of an example, with the values its expected file gives.
func awxCredential(t *testing.T, fields, injectors string, values map[string]any) runnercontract.CustomCredential {
	t.Helper()
	credential := runnercontract.CustomCredential{Name: "example", Type: "AWX " + injectors, Values: values}
	readAWXExample(t, injectors+".injectors", &credential.Injectors)
	var inputs struct {
		Fields []struct {
			ID     string `json:"id"`
			Secret bool   `json:"secret"`
		} `json:"fields"`
	}
	readAWXExample(t, fields+".inputs", &inputs)
	for _, field := range inputs.Fields {
		if _, given := values[field.ID]; !given {
			t.Fatalf("the expected file of %s gives no value for %s", injectors, field.ID)
		}
		if field.Secret {
			credential.SecretFields = append(credential.SecretFields, field.ID)
		}
	}
	return credential
}

// AWX's documented examples give a job the values its documentation describes, and the types AWX brings along
// those its own injectors set. The example with several files
// has a typing error, one closing brace too few, with which AWX does not render it either: this renders the
// copy that has the brace (multiple_files_closed).
func TestCustomCredential_AWXExamples(t *testing.T) {
	for injectors, fields := range map[string]string{ //nolint:gosec // G101: names of example files
		"environment": "environment", "extra_vars": "extra_vars", "single_file": "single_file", "multiple_files_closed": "multiple_files",
		"insights": "insights", "rhv": "rhv", "controller": "controller",
		"kubernetes_bearer_token": "kubernetes_bearer_token", "openstack": "openstack", "terraform": "terraform",
	} {
		t.Run(injectors, func(t *testing.T) {
			var want struct {
				Values    map[string]any    `json:"values"`
				Env       map[string]string `json:"env"`
				ExtraVars map[string]any    `json:"extra_vars"`
				Files     map[string]string `json:"files"`
			}
			readAWXExample(t, injectors+".expected", &want)
			credential := awxCredential(t, fields, injectors, want.Values)
			if len(want.Env)+len(want.Files) != len(credential.Injectors.Env) || len(want.ExtraVars) != len(credential.Injectors.ExtraVars) {
				t.Fatalf("the expected file does not cover the injectors %+v", credential.Injectors)
			}
			var vars, files []string
			for name := range want.ExtraVars {
				vars = append(vars, name)
			}
			for name := range want.Files {
				files = append(files, name)
			}
			cp, record := customCredentialJob(t, []runnercontract.CustomCredential{credential}, nil, vars, files, "")
			found := runInjected(t, cp, record)
			for name, value := range want.Env {
				if found.Env[name] != value {
					t.Errorf("the play has %s=%q, want %q", name, found.Env[name], value)
				}
			}
			for name, value := range want.ExtraVars {
				if !reflect.DeepEqual(found.Vars[name], value) {
					t.Errorf("the play has the variable %s = %q, want %q", name, found.Vars[name], value)
				}
			}
			for name, content := range want.Files {
				if found.Files[name].Content != content {
					t.Errorf("the file of %s holds %q, want %q", name, found.Files[name].Content, content)
				}
			}
		})
	}
}

func TestCustomCredential_WinsOverALaunchVariable(t *testing.T) {
	cp, record := customCredentialJob(t, []runnercontract.CustomCredential{{
		Name: "db", Type: "Database", Values: map[string]any{"host": "db-1"},
		Injectors: runnercontract.CredentialInjectors{ExtraVars: map[string]any{"db_host": "{{ host }}"}},
	}}, map[string]any{"extra_vars": map[string]any{"db_host": "typed-at-launch", "other": "kept"}}, []string{"db_host", "other"}, nil, "")
	found := runInjected(t, cp, record)
	if want := map[string]any{"db_host": "db-1", "other": "kept"}; !reflect.DeepEqual(found.Vars, want) {
		t.Errorf("the play has the variables %v, want %v", found.Vars, want)
	}
}

// The API holds a type to the names it may set. The executor checks them again, so that a wrong answer of
// the API sets no variable of the platform.
func TestCustomCredential_CannotSetAVariableOfThePlatform(t *testing.T) {
	for _, name := range []string{"ANSIBLE_CONFIG", "PATH", "STACKWEAVER_ARTIFACTS_FILE", "LD_PRELOAD=/x", "BASH_ENV", ""} {
		t.Run(name, func(t *testing.T) {
			stubs := newJobStubs(t)
			cp := &fakeControlPlane{artifacts: map[string]any{
				"playbook_path": "site.yml", "playbook_content": "- hosts: all\n",
				"custom_credentials": []runnercontract.CustomCredential{{
					Name: "own", Type: "Own type", Values: map[string]any{"token": "tok-4f1c"}, SecretFields: []string{"token"},
					Injectors: runnercontract.CredentialInjectors{Env: map[string]string{name: "{{ token }}"}},
				}},
			}}
			result := runJob(t, cp, Options{}).result
			if result.Status != "failed" || stubs.read(t, "args") != "" {
				t.Fatalf("result = %+v and the play ran with %q, want a failure before the play", result, stubs.read(t, "args"))
			}
			for _, part := range []string{`"own"`, `"Own type"`, name, "platform"} {
				if !strings.Contains(result.ErrorMessage, part) {
					t.Errorf("the error %q does not name %s", result.ErrorMessage, part)
				}
			}
		})
	}
}

// What the launcher passes on to a play from its own environment is the platform's too. The API does not
// know those names, so the executor compares with the environment the play is about to get.
func TestCustomCredential_CannotSetAVariableOfTheLauncher(t *testing.T) {
	t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", "SITE_REGISTRY")
	t.Setenv("SITE_REGISTRY", "registry.internal")
	t.Setenv("AWS_REGION", "eu-west-1")
	for _, name := range []string{"SITE_REGISTRY", "AWS_REGION"} {
		t.Run(name, func(t *testing.T) {
			stubs := newJobStubs(t)
			cp := &fakeControlPlane{artifacts: map[string]any{
				"playbook_path": "site.yml", "playbook_content": "- hosts: all\n",
				"custom_credentials": []runnercontract.CustomCredential{{
					Name: "own", Type: "Own type", Values: map[string]any{"value": "tok-4f1c"},
					Injectors: runnercontract.CredentialInjectors{Env: map[string]string{name: "{{ value }}"}},
				}},
			}}
			result := runJob(t, cp, Options{}).result
			if result.Status != "failed" || stubs.read(t, "args") != "" {
				t.Fatalf("result = %+v and the play ran with %q, want a failure before the play", result, stubs.read(t, "args"))
			}
			for _, part := range []string{`"own"`, `"Own type"`, name, "the launcher"} {
				if !strings.Contains(result.ErrorMessage, part) {
					t.Errorf("the error %q does not name %s", result.ErrorMessage, part)
				}
			}
			for _, value := range []string{"registry.internal", "eu-west-1", "tok-4f1c"} {
				if strings.Contains(result.ErrorMessage, value) {
					t.Errorf("the error holds a value: %s", result.ErrorMessage)
				}
			}
		})
	}
}

// OpenSSH refuses a key file whose last line does not end, and a pasted key often lacks the newline. A field
// that holds a key gets it in files, as in AWX, and is left as it is elsewhere.
func TestCustomCredential_AKeyFileEndsWithANewline(t *testing.T) {
	stubs := renderStubs(t)
	stubs.write(t, "ansible-playbook", strings.Replace(stubs.read(t, "ansible-playbook"), "#!/bin/sh\n", "#!/bin/sh\nrec=\"$(dirname \"$0\")\"\n", 1)+`
for name in bare ended empty text; do cp "$(printenv "FILE_$name")" "$rec/$name"; done
printf %s "$KEY" > "$rec/env"
`)
	const key = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
	cp := renderJob(runnercontract.CredentialInjectors{
		Env: map[string]string{
			"FILE_bare": "{{ tower.filename.bare }}", "FILE_ended": "{{ tower.filename.ended }}", "FILE_empty": "{{ tower.filename.empty }}",
			"FILE_text": "{{ tower.filename.text }}", "KEY": "{{ bare }}",
		},
		File: map[string]string{"template.bare": "{{ bare }}", "template.ended": "{{ ended }}", "template.empty": "{{ empty }}", "template.text": "{{ text }}"},
	})
	credential := &cp.artifacts["custom_credentials"].([]runnercontract.CustomCredential)[0]
	credential.Values = map[string]any{"bare": key, "ended": key + "\n", "empty": "", "text": key}
	credential.SecretFields, credential.PrivateKeyFields = []string{"bare", "ended", "empty", "text"}, []string{"bare", "ended", "empty"}
	if result := runJob(t, cp, Options{}).result; result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", result)
	}
	for name, want := range map[string]string{"bare": key + "\n", "ended": key + "\n", "empty": "", "text": key, "env": key} {
		got, err := os.ReadFile(filepath.Join(stubs.dir, name)) //nolint:gosec // G304: a file the stub wrote into the test's own directory
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s holds %q, want %q", name, got, want)
		}
	}
}

// What a job takes from a Google Cloud key beside the key itself is a default, so a custom credential may
// set another.
func TestCustomCredential_WinsOverTheDefaultsOfAGoogleCloudKey(t *testing.T) {
	for _, name := range []string{"GCP_PROJECT", "GCE_PROJECT", "GCE_EMAIL", "GCE_CREDENTIALS_FILE_PATH"} {
		t.Run(name, func(t *testing.T) {
			cp, record := customCredentialJob(t, []runnercontract.CustomCredential{{
				Name: "billing", Type: "Project", Values: map[string]any{"value": "of-the-credential"},
				Injectors: runnercontract.CredentialInjectors{Env: map[string]string{name: "{{ value }}"}},
			}}, map[string]any{"gcp_service_account": `{"project_id": "project-of-the-key", "client_email": "robot@example.invalid"}`}, nil, nil, "")
			if got := runInjected(t, cp, record).Env[name]; got != "of-the-credential" {
				t.Errorf("%s = %q, want the custom credential's", name, got)
			}
		})
	}
}
