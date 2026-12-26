// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// File syncs read by the real ansible-inventory (#1628). They skip on a host without it, and
// `make test-ansible-job-image` runs them in the Ansible job image and fails when one did not pass.

package syncexec

import (
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func needAnsibleInventory(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ansible-inventory"); err != nil {
		t.Skip("ansible-inventory is not installed")
	}
}

// enginesInventory is what a sync reports: the groups with their own hosts and variables, and under _meta
// the variables of each host itself.
type enginesInventory struct {
	groups   map[string]inventoryGroup
	hostVars map[string]map[string]any
}

type inventoryGroup struct {
	Hosts []string       `json:"hosts"`
	Vars  map[string]any `json:"vars"`
}

func (f *captureAPI) parsed(t *testing.T) enginesInventory {
	t.Helper()
	if res, _ := f.run(t); res.Status != "completed" {
		t.Fatalf("the sync ended %s: %s\n%s", res.Status, res.ErrorMessage, f.output.String())
	}
	var members map[string]json.RawMessage
	var meta struct {
		HostVars map[string]map[string]any `json:"hostvars"`
	}
	if err := json.Unmarshal(f.complete.WorkResult.Inventory, &members); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(members["_meta"], &meta); err != nil {
		t.Fatal(err)
	}
	delete(members, "_meta")
	got := enginesInventory{groups: map[string]inventoryGroup{}, hostVars: meta.HostVars}
	for name, raw := range members {
		var group inventoryGroup
		if err := json.Unmarshal(raw, &group); err != nil {
			t.Fatalf("group %s: %v", name, err)
		}
		got.groups[name] = group
	}
	return got
}

// What Ansible reads of a repository without submodules is the same whether they are asked for or not.
func TestInventoryEngine_PlainRepository(t *testing.T) {
	needAnsibleInventory(t)
	a := newGitHost(t)
	a.commit("org/inventory", map[string]string{
		"prod/hosts.ini": "[web]\nweb1\n", "prod/group_vars/all.yml": "from: repository\n", "prod/host_vars/web1.yml": "role: front\n",
	}, nil)
	for _, asked := range []bool{false, true} {
		f := inventoryCapture(a)
		f.arts.Clone.Submodules = asked
		got := f.parsed(t)
		if hosts := got.groups["web"].Hosts; !slices.Equal(hosts, []string{"web1"}) {
			t.Errorf("with submodules asked for %v Ansible reports the hosts %v of web, want web1", asked, hosts)
		}
		if vars, want := got.groups["all"].Vars, map[string]any{"from": "repository"}; !maps.Equal(vars, want) {
			t.Errorf("with submodules asked for %v Ansible reports the variables %v of all, want %v", asked, vars, want)
		}
		if want := map[string]map[string]any{"web1": {"role": "front"}}; !reflect.DeepEqual(got.hostVars, want) {
			t.Errorf("with submodules asked for %v Ansible reports the host variables %v, want %v", asked, got.hostVars, want)
		}
	}
}

// The pointers a sync counts are those in the variable files that Ansible reads beside the inventory, and
// in no other file. Every file sets a variable of its own, which tells whether Ansible read it.
func TestInventoryEngine_PointerFiles(t *testing.T) {
	needAnsibleInventory(t)
	read := []string{
		"group_vars/web/vars.yaml", "group_vars/web/plain", "group_vars/web/sub/deep.json", "group_vars/db.json",
		"host_vars/web1.example.test", "host_vars/web2.yml",
	}
	left := []string{
		"group_vars/web/.hidden.yml", "group_vars/web/vars.yml~", "group_vars/web/logo.png", "group_vars/web/old.d/vars.yml",
		"group_vars/logo.png", "group_vars/web.yml", "group_vars/db.vault", "host_vars/web2.yaml",
	}
	files := map[string]string{"prod/hosts.ini": "[web]\nweb1.example.test\nweb2\n[db]\nweb1.example.test\n[logo]\nweb2\n"}
	marker := map[string]string{}
	for i, name := range slices.Concat(read, left) {
		marker[name] = "marker_" + string(rune('a'+i))
		files["prod/"+name] = `{"` + marker[name] + `": true}` + "\n"
	}
	a := newGitHost(t)
	a.commit("org/inventory", files, nil)
	seen, inventory := map[string]any{}, inventoryCapture(a).parsed(t)
	for _, vars := range inventory.hostVars {
		maps.Copy(seen, vars)
	}
	for _, group := range inventory.groups {
		maps.Copy(seen, group.Vars)
	}

	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range files {
		write(name, content)
	}
	for name, variable := range marker {
		_, loaded := seen[variable]
		if want := slices.Contains(read, name); loaded != want {
			t.Errorf("Ansible read %s: %t, want %t", name, loaded, want)
		}
		write("prod/"+name, lfsPointer)
		count, err := inventoryPointers(t.Context(), dir, "prod/hosts.ini")
		if err != nil {
			t.Fatal(err)
		}
		if counted := count == 1; counted != loaded {
			t.Errorf("a pointer in %s counts %d, and Ansible read that file: %t", name, count, loaded)
		}
		write("prod/"+name, files["prod/"+name])
	}
	if t.Failed() {
		t.Logf("Ansible reports the variables %s", strings.Join(slices.Sorted(maps.Keys(seen)), ", "))
	}
}
