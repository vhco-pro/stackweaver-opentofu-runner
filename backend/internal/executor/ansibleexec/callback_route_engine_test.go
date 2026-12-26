// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build engine

package ansibleexec

import (
	_ "embed"
	"encoding/json"
	"maps"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/services/ansible"
)

// servedBy prints the address at which the SSH server took the play's connection, or that there was none.
const servedBy = `- hosts: all
  gather_facts: false
  tasks:
    - name: reach
      ansible.builtin.shell: set -- $SSH_CONNECTION; echo "${3:-the launcher}"
`

// The play of a provisioning callback's job connects to the address that called, whatever its inventory
// says about the way to the host (#1647). One SSH server answers at the caller's address and at another
// one, and the play tells which it reached. Each setting is first proven to move a job whose inventory
// is not reduced.
func TestEngine_CallbackConnectsToItsCaller(t *testing.T) {
	const caller, other = "127.0.0.1", "127.0.0.2"
	t.Setenv("ANSIBLE_HOST_KEY_CHECKING", "")
	server := newSSHServer(t, other)
	for name, tc := range map[string]struct {
		level string // whose variables hold the setting; TestReduceToCallbackHost covers the others
		vars  map[string]any
		moved string // where the setting takes a job
	}{
		"an address variable":    {"host", map[string]any{"ansible_ssh_host": other}, other},
		"common SSH arguments":   {"group", map[string]any{"ansible_ssh_common_args": "-o HostName=" + other}, other},
		"the launcher itself":    {"inventory", map[string]any{"ansible_connection": "local"}, "the launcher"},
		"replaced SSH arguments": {"inventory", map[string]any{"ansible_ssh_args": "-o HostName=" + other}, other},
	} {
		t.Run(name, func(t *testing.T) {
			vars := map[string]map[string]any{
				"host": {"ansible_host": caller, "ansible_port": server.port}, "group": {}, "inventory": {},
			}
			maps.Copy(vars[tc.level], tc.vars)
			rendered, err := json.Marshal(map[string]any{
				"all": map[string]any{"children": map[string]any{"web": nil}, "vars": vars["inventory"]},
				"web": map[string]any{"hosts": map[string]any{"web1": vars["host"]}, "vars": vars["group"]},
			})
			if err != nil {
				t.Fatal(err)
			}
			reduced, _, err := ansible.ReduceToCallbackHost(string(rendered), "web1", caller)
			if err != nil {
				t.Fatal(err)
			}
			for inventory, want := range map[string]string{string(rendered): tc.moved, reduced: caller} {
				run := runCfgJob(t, nestedPlaybookJob(t, map[string]any{
					"inventory_content": inventory,
					"credential":        map[string]any{"type": "ssh", "username": server.user, "ssh_key": server.privateKey},
					"job_config":        map[string]any{"provisioning_callback": true},
				}, map[string]string{"playbooks/x/site.yml": servedBy}))
				if got := run.tasks["reach"].Stdout; run.result.Status != "completed" || got != want {
					t.Errorf("the play ended %q and reached %q, want %q with\n%s\n%s", run.result.Status, got, want, inventory, run.reported)
				}
			}
		})
	}
}

// refreshedCallbackHandout is what the API answered the launcher of a callback's job whose host a refresh
// had added, with settings on every level that lead elsewhere. TestAnsibleArtifacts_RefreshedProvisioningCallback
// records it and fails when the API answers something else.
//
//go:embed testdata/callback_refreshed_handout.json
var refreshedCallbackHandout []byte

// The same for a host that a refresh added, with the job's own handout. Only what the engine test cannot
// have from the API is its own: the server's port and login, and the playbook that tells the endpoints apart.
func TestEngine_RefreshedCallbackConnectsToItsCaller(t *testing.T) {
	const caller, other = "127.0.0.1", "127.0.0.2"
	t.Setenv("ANSIBLE_HOST_KEY_CHECKING", "")
	server := newSSHServer(t, other)
	var handout map[string]any
	if err := json.Unmarshal(refreshedCallbackHandout, &handout); err != nil {
		t.Fatal(err)
	}
	const recorded = `"ansible_port": 2222`
	inventory, _ := handout["inventory_content"].(string)
	if strings.Count(inventory, recorded) != 1 || !strings.Contains(inventory, `"web1"`) {
		t.Fatalf("the recorded handout has no host web1 at port 2222:\n%s", inventory)
	}
	handout["inventory_content"] = strings.Replace(inventory, recorded, `"ansible_port": `+strconv.Itoa(server.port), 1)
	handout["credential"] = map[string]any{"type": "ssh", "username": server.user, "ssh_key": server.privateKey}
	delete(handout, "playbook_path")
	delete(handout, "playbook_source")
	run := runCfgJob(t, nestedPlaybookJob(t, handout, map[string]string{"playbooks/x/site.yml": servedBy}))
	if got := run.tasks["reach"].Stdout; run.result.Status != "completed" || got != caller {
		t.Errorf("the play ended %q and reached %q, want %q\n%s", run.result.Status, got, caller, run.reported)
	}
}
