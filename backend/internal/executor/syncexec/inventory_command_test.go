// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// How the sync executor runs ansible-inventory: the environment it hands the engine and what it
// makes of the engine's exit (#886). The executor is the only process that runs the engine (#885),
// so these tests live beside it.
//
// ansible-core treats an inventory source no plugin could parse as a warning: it exits 0 and
// prints an empty inventory. A sync that trusts that exit records a wrong password or an
// unreachable endpoint as a successful sync that found nothing, and a source with overwrite on
// then removes every host and group it owns. The engine has a setting that turns the warning
// into a failure, and these tests pin that the executor sets it and that the failure it produces
// is an error carrying the engine's own words.
//
// The engine here is a shell script standing in for ansible-inventory. What the real one does
// with the same environment is checked by runner-images/ansible/tests/.

package syncexec

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/jsonexact"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// fakeEnginePluginFailure behaves like ansible-core 2.21 when the plugin a source names raises:
// the plugin's error is a warning on stderr, and whether the run then fails depends on the
// unparsed-source setting alone.
const fakeEnginePluginFailure = `#!/bin/sh
echo "[WARNING]: Failed to parse inventory with 'auto' plugin: [Errno 111] Connection refused" >&2
if [ "$ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED" = "true" ]; then
	echo "[ERROR]: Completely failed to parse inventory source $2" >&2
	exit 1
fi
echo "[WARNING]: No inventory was parsed, only implicit localhost is available" >&2
printf '%s' '{"_meta": {"hostvars": {}}, "all": {"children": ["ungrouped"]}}'
`

// fakeEngineEmpty is a plugin that reached its provider and was told there is nothing: exit 0, an
// empty inventory and nothing on stderr, whatever the unparsed-source setting says.
const fakeEngineEmpty = `#!/bin/sh
printf '%s' '{"_meta": {"hostvars": {}}, "all": {"children": ["ungrouped"]}}'
`

// fakeEngineGarbage exits 0 without printing an inventory.
const fakeEngineGarbage = `#!/bin/sh
echo "not json"
`

// fakeAnsibleInventory puts script first on PATH as ansible-inventory for the rest of the test.
func fakeAnsibleInventory(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ansible-inventory"), []byte(script), 0o700); err != nil { //nolint:gosec // an executable is the point
		t.Fatalf("writing the fake ansible-inventory: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestInventoryCommandEnv(t *testing.T) {
	const want = "ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED=true"

	tests := []struct {
		name        string
		base        []string
		credentials []string
	}{
		{name: "nothing inherited"},
		{name: "runner environment and credentials", base: []string{"PATH=/usr/bin", "ANSIBLE_HOME=/tmp/.ansible"}, credentials: []string{"VMWARE_HOST=vc.example.com"}},
		{name: "the runner turned it off", base: []string{"ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED=false"}},
		{name: "a credential turned it off", credentials: []string{"ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED=false"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := slices.Clone(tt.base)
			got := InventoryCommandEnv(tt.base, tt.credentials)

			// os/exec keeps the last value of a duplicated key, so the setting holds only as the
			// final entry.
			if len(got) == 0 || got[len(got)-1] != want {
				t.Errorf("last entry = %q, want %q (env: %q)", lastOf(got), want, got)
			}
			for _, kv := range slices.Concat(tt.base, tt.credentials) {
				if !slices.Contains(got, kv) {
					t.Errorf("env dropped %q (env: %q)", kv, got)
				}
			}
			if !slices.Equal(tt.base, base) {
				t.Errorf("base was modified: %q, want %q", tt.base, base)
			}
		})
	}
}

// A sync that signs in to Azure with a client secret gets no workload identity token of the pod, which
// azure.azcollection would use in place of the secret; a token the sync itself brings stays.
func TestInventoryCommandEnvAzureIdentity(t *testing.T) {
	pod := []string{"PATH=/usr/bin", "AZURE_FEDERATED_TOKEN_FILE=/pod/token", "AZURE_AUTHORITY_HOST=https://login.microsoftonline.com/"}
	secret := []string{"AZURE_CLIENT_ID=c", "AZURE_SECRET=s"}
	for name, tt := range map[string]struct {
		credentials []string
		token       string
	}{
		"a client secret":       {credentials: secret},
		"no credential":         {credentials: []string{"AZURE_SUBSCRIPTION_ID=s"}, token: "/pod/token"},
		"a token of the sync's": {credentials: []string{"AZURE_CLIENT_ID=c", "AZURE_FEDERATED_TOKEN_FILE=/sync/token"}, token: "/sync/token"},
	} {
		t.Run(name, func(t *testing.T) {
			got, authority := "", false
			for _, kv := range InventoryCommandEnv(pod, tt.credentials) {
				if v, ok := strings.CutPrefix(kv, "AZURE_FEDERATED_TOKEN_FILE="); ok {
					got = v
				}
				authority = authority || strings.HasPrefix(kv, "AZURE_AUTHORITY_HOST=")
			}
			if got != tt.token || authority != (tt.token != "") {
				t.Errorf("token file %q, authority %v; want %q", got, authority, tt.token)
			}
		})
	}
}

func TestInventoryCommandEnvKeepsVerboseOutputOffStdout(t *testing.T) {
	const disabled = "ANSIBLE_VERBOSE_TO_STDERR=false"
	env := InventoryCommandEnv(nil, []string{disabled})
	if slices.Index(env, "ANSIBLE_VERBOSE_TO_STDERR=true") <= slices.Index(env, disabled) {
		t.Fatal("inventory verbosity must go to stderr even when a credential disables it")
	}
}

func lastOf(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[len(s)-1]
}

func TestRunAnsibleInventory_PluginFailureIsAnError(t *testing.T) {
	fakeAnsibleInventory(t, fakeEnginePluginFailure)

	// The runner's own environment says "only warn"; the sync must not inherit that.
	env := InventoryCommandEnv(
		append(os.Environ(), "ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED=false"), nil,
	)
	var diagnostics bytes.Buffer
	inventory, stderr, err := RunAnsibleInventory(t.Context(), []string{"-i", "/tmp/vmware.yml", "--list"}, env, &diagnostics)

	if err == nil {
		t.Fatalf("err = nil with inventory %v, want the engine's failure", inventory)
	}
	if inventory != nil {
		t.Errorf("inventory = %v, want nil: a failed run has nothing to reconcile", inventory)
	}
	for _, want := range []string{"Connection refused", "Completely failed to parse inventory source /tmp/vmware.yml"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to carry %q", err, want)
		}
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to carry %q", stderr, want)
		}
		if !strings.Contains(diagnostics.String(), want) {
			t.Errorf("diagnostics = %q, want it to carry %q", diagnostics.String(), want)
		}
	}
}

func TestRunAnsibleInventory_EmptyResultIsNotAnError(t *testing.T) {
	fakeAnsibleInventory(t, fakeEngineEmpty)

	inventory, stderr, err := RunAnsibleInventory(
		t.Context(), []string{"-i", "/tmp/vmware.yml", "--list"}, InventoryCommandEnv(os.Environ(), nil), &bytes.Buffer{},
	)
	if err != nil {
		t.Fatalf("err = %v, want nil: a source that has no hosts is a successful sync", err)
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}
	if inventory == nil {
		t.Fatal("inventory = nil, want the empty inventory the engine printed")
	}
	meta, _ := inventory["_meta"].(map[string]any)
	if hostvars, _ := meta["hostvars"].(map[string]any); len(hostvars) != 0 {
		t.Errorf("hostvars = %v, want none", hostvars)
	}
}

func TestRunAnsibleInventory_UnreadableOutputIsAnError(t *testing.T) {
	fakeAnsibleInventory(t, fakeEngineGarbage)

	inventory, _, err := RunAnsibleInventory(
		t.Context(), []string{"-i", "/tmp/vmware.yml", "--list"}, InventoryCommandEnv(os.Environ(), nil), &bytes.Buffer{},
	)
	if err == nil {
		t.Fatalf("err = nil with inventory %v, want a parse error", inventory)
	}
	if inventory != nil {
		t.Errorf("inventory = %v, want nil", inventory)
	}
}

// The engine reads a configuration, variables and plugins beside its working directory, so it gets an empty
// one. A module path that the operator passes through stays, behind the rules.
func TestRunAnsibleInventory_DirectoryAndModulePath(t *testing.T) {
	fakeAnsibleInventory(t, "#!/bin/sh\necho \"files: $(ls -A)\" >&2\necho \"path: $PYTHONPATH\" >&2\necho '{}'\n")
	t.Chdir(t.TempDir())
	if err := os.WriteFile("ansible.cfg", []byte("[defaults]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for passed, want := range map[string]string{"/opt/lib": ":/opt/lib\n", "": "\n"} {
		_, stderr, err := RunAnsibleInventory(t.Context(), []string{"--list"}, []string{"PATH=" + os.Getenv("PATH"), "PYTHONPATH=" + passed}, &bytes.Buffer{})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stderr, "files: \n") {
			t.Errorf("the working directory is not empty:\n%s", stderr)
		}
		if !strings.HasSuffix(stderr, want) || strings.Contains(stderr, "::") || strings.HasSuffix(stderr, ":\n") {
			t.Errorf("with %q the module path is:\n%s", passed, stderr)
		}
	}
}

func TestRunAnsibleInventory_MissingEngineIsAnError(t *testing.T) {
	// Nothing on PATH: what a process sees when Ansible is not installed beside it.
	t.Setenv("PATH", t.TempDir())

	inventory, _, err := RunAnsibleInventory(
		t.Context(), []string{"-i", "/tmp/vmware.yml", "--list"}, InventoryCommandEnv(os.Environ(), nil), &bytes.Buffer{},
	)
	if err == nil {
		t.Fatalf("err = nil with inventory %v, want the exec failure", inventory)
	}
	if inventory != nil {
		t.Errorf("inventory = %v, want nil", inventory)
	}
}

// fakeEngineExactNumbers prints a host whose variables a float decode would change (#1274, AC-01):
// an integer above 2^53, a float written 1.0, an exponent, a decimal past float precision and the
// same values nested.
const fakeEngineExactNumbers = `#!/bin/sh
printf '%s' '{"_meta": {"hostvars": {"h1": {"big": 9007199254740993, "ratio": 1.0, "small": 1.230e-5, "precise": 0.1234567890123456789, "nested": {"ids": [9007199254740993, 1.0]}}}}, "all": {"children": ["ungrouped"]}, "ungrouped": {"hosts": ["h1"]}}'
`

// exactNumberPaths are the AC-01 values at their paths under h1's host variables.
var exactNumberPaths = []struct {
	path []any
	want json.Number
}{
	{[]any{"big"}, "9007199254740993"},
	{[]any{"ratio"}, "1.0"},
	{[]any{"small"}, "1.230e-5"},
	{[]any{"precise"}, "0.1234567890123456789"},
	{[]any{"nested", "ids", 0}, "9007199254740993"},
	{[]any{"nested", "ids", 1}, "1.0"},
}

// assertExactHostVars checks the AC-01 values under _meta.hostvars.h1 of a decoded inventory.
func assertExactHostVars(t *testing.T, inventory map[string]any) {
	t.Helper()
	meta, _ := inventory["_meta"].(map[string]any)
	hostvars, _ := meta["hostvars"].(map[string]any)
	h1, ok := hostvars["h1"].(map[string]any)
	if !ok {
		t.Fatalf("no host variables for h1 in %v", inventory)
	}
	for _, tc := range exactNumberPaths {
		var cur any = h1
		for _, step := range tc.path {
			switch s := step.(type) {
			case string:
				m, _ := cur.(map[string]any)
				cur = m[s]
			case int:
				a, _ := cur.([]any)
				if s >= len(a) {
					t.Fatalf("%v: array too short in %v", tc.path, h1)
				}
				cur = a[s]
			}
		}
		n, ok := cur.(json.Number)
		if !ok {
			t.Errorf("%v: got %T (%v), want json.Number %s", tc.path, cur, cur, tc.want)
			continue
		}
		if n != tc.want {
			t.Errorf("%v: got %s, want %s", tc.path, n, tc.want)
		}
	}
}

func TestRunAnsibleInventory_KeepsExactNumbers(t *testing.T) {
	fakeAnsibleInventory(t, fakeEngineExactNumbers)

	inventory, _, err := RunAnsibleInventory(
		t.Context(), []string{"-i", "/tmp/source.yml", "--list"}, InventoryCommandEnv(os.Environ(), nil), &bytes.Buffer{},
	)
	if err != nil {
		t.Fatalf("RunAnsibleInventory: %v", err)
	}
	assertExactHostVars(t, inventory)
}

func TestInventory_TransportKeepsExactNumbers(t *testing.T) {
	fakeAnsibleInventory(t, fakeEngineExactNumbers)

	var result runnercontract.WorkResult
	if err := inventory(t.Context(), []string{"-i", "/tmp/source.yml", "--list"},
		InventoryCommandEnv(os.Environ(), nil), &bytes.Buffer{}, &result); err != nil {
		t.Fatalf("inventory: %v", err)
	}
	var decoded map[string]any
	if err := jsonexact.Unmarshal(result.Inventory, &decoded); err != nil {
		t.Fatalf("decoding result.Inventory: %v\n%s", err, result.Inventory)
	}
	assertExactHostVars(t, decoded)
}
