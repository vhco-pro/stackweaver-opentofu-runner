// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a constructed inventory rebuild leaves behind, on the launcher path (#933, D2): the API
// builds the command, the sync executor runs it, and the API persists what it reports. These cases
// moved here from the platform runner's queue path, which ran the build with its own database,
// with the same expectations (#886, #909, #932):
//
//   - a source ansible-inventory cannot parse fails the build, which prunes nothing;
//   - a build that no longer derives a host or a group removes both;
//   - a constructed inventory is derived-only: a rebuild replaces every row;
//   - the rules a user wrote cannot read the launcher's secrets.
//
// ansible-inventory is a stand-in on PATH that fails the way ansible-core does: only when the
// unparsed-source setting is on. The test needs real rows, so it is gated behind `integration`
// and skips unless $TEST_DATABASE_URL is set. Cleanup is scoped to the fixture's own rows.

//go:build integration

package syncexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

// constructedFixture is a constructed inventory with one input inventory holding one host. The
// constructed inventory already carries what an earlier build derived: that host and a group it
// was placed in by a rule.
type constructedFixture struct {
	db           *gorm.DB
	inventories  *repository.AnsibleInventoryRepository
	export       *ansible.InventoryService
	constructed  *models.AnsibleInventory
	hostName     string
	derivedHost  *models.AnsibleInventoryHost
	derivedGroup *models.AnsibleInventoryGroup
}

func setupConstructedFixture(t *testing.T) *constructedFixture {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatalf("connecting to the test database: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	inventories := repository.NewAnsibleInventoryRepository(db)

	org := &models.Organization{ID: uuid.New(), Name: "constructed-org-" + sfx}
	hosted := models.NewHostedPool(org.ID)
	input := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, Name: "constructed-input-" + sfx, Type: models.InventoryTypeStatic}
	constructed := &models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: org.ID, Name: "constructed-derived-" + sfx, Type: models.InventoryTypeConstructed,
		SourceVars: "groups:\n  prod: env == 'prod'\n",
	}
	for _, row := range []any{org, hosted, input, constructed} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		db.Where("organization_id = ?", org.ID).Delete(&models.WorkItem{})
		for _, id := range []uuid.UUID{constructed.ID, input.ID} {
			if err := inventories.Delete(id); err != nil {
				t.Errorf("removing inventory %s: %v", id, err)
			}
		}
		db.Where("id = ?", hosted.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})

	f := &constructedFixture{
		db: db, inventories: inventories, constructed: constructed, hostName: "constructed-web-" + sfx,
		export: ansible.NewInventoryService(inventories, repository.NewOrganizationRepository(db)),
	}
	if err := inventories.SetConstructedInputs(constructed.ID, []uuid.UUID{input.ID}); err != nil {
		t.Fatalf("linking the input inventory: %v", err)
	}
	inputHost := &models.AnsibleInventoryHost{InventoryID: input.ID, Name: f.hostName, Enabled: true, Variables: models.InventoryVariables{"env": "prod"}}
	f.derivedHost = &models.AnsibleInventoryHost{InventoryID: constructed.ID, Name: f.hostName, Enabled: true, Variables: models.InventoryVariables{"env": "prod"}}
	f.derivedGroup = &models.AnsibleInventoryGroup{InventoryID: constructed.ID, Name: "prod"}
	for _, host := range []*models.AnsibleInventoryHost{inputHost, f.derivedHost} {
		if err := inventories.CreateHost(host); err != nil {
			t.Fatalf("seeding host %s: %v", host.Name, err)
		}
	}
	if err := inventories.CreateGroup(f.derivedGroup); err != nil {
		t.Fatalf("seeding the derived group: %v", err)
	}
	if err := inventories.AddHostGroupMembership(f.derivedHost.ID, f.derivedGroup.ID); err != nil {
		t.Fatalf("seeding the membership: %v", err)
	}
	return f
}

// inputsOnlyOutput is what the engine prints when it parsed the input and skipped constructed.yml:
// the input's host, ungrouped, and no derived group.
func (f *constructedFixture) inputsOnlyOutput() string {
	return fmt.Sprintf(
		`{"_meta": {"hostvars": {%q: {"env": "prod"}}}, "all": {"children": ["ungrouped"]}, "ungrouped": {"hosts": [%q]}}`,
		f.hostName, f.hostName,
	)
}

// rebuild runs one rebuild of the constructed inventory end to end: the work item is requested and
// claimed, the API side builds its artifacts, the sync executor runs them against a stand-in for
// the runner routes, and the API side persists the completion.
func (f *constructedFixture) rebuild(t *testing.T) {
	t.Helper()
	items := ansible.NewWorkItemService(f.db, nil)
	item, err := items.RequestInventorySync(t.Context(), f.constructed, "manual")
	if err != nil {
		t.Fatalf("requesting the rebuild: %v", err)
	}
	executeWorkItem(t, ansible.NewWorkItemRuntime(f.db, f.export, nil), item)
}

// executeWorkItem runs a claimed work item end to end: the API side starts it and builds its
// artifacts, the sync executor runs them against a stand-in for the runner routes, and the API side
// persists the output and the completion.
func executeWorkItem(t *testing.T, rt *ansible.WorkItemRuntime, item *models.WorkItem) {
	t.Helper()
	if err := rt.Started(item); err != nil {
		t.Fatalf("starting work item %s: %v", item.ID, err)
	}
	cmd, err := rt.Command(item)
	if err != nil {
		t.Fatalf("building the command of work item %s: %v", item.ID, err)
	}
	executeArtifacts(t, rt, item, runnercontract.WorkItemArtifacts{ContractVersion: runnercontract.Version, JobID: item.ID, Kind: item.Kind, Inventory: cmd})
}

// executeArtifacts runs a started work item on arts and persists what the executor reports.
func executeArtifacts(t *testing.T, rt *ansible.WorkItemRuntime, item *models.WorkItem, arts runnercontract.WorkItemArtifacts) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/artifacts"):
			_ = json.NewEncoder(w).Encode(arts)
		case strings.HasSuffix(r.URL.Path, "/status"):
			_, _ = w.Write([]byte(`{"status":"running"}`))
		case strings.HasSuffix(r.URL.Path, "/output"):
			var req runnercontract.JobOutputRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if err := rt.AppendOutput(item, req.Output); err != nil {
				t.Errorf("appending output: %v", err)
			}
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case strings.HasSuffix(r.URL.Path, "/complete"):
			var req runnercontract.JobCompleteRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			status := models.WorkItemStatusFailed
			if req.Status == "completed" {
				status = models.WorkItemStatusCompleted
			}
			if _, err := rt.FinishedContext(t.Context(), item, status, req.ErrorMessage, req.WorkResult); err != nil {
				t.Errorf("finishing work item %s: %v", item.ID, err)
			}
			_, _ = w.Write([]byte(`{"status":"completed"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	Execute(t.Context(), executor.NewClient(srv.URL, "job-token", "runner"), item.ID, Options{WorkRoot: t.TempDir()})
}

func (f *constructedFixture) count(t *testing.T, table string, id uuid.UUID) int64 {
	t.Helper()
	var n int64
	if err := f.db.Table(table).Where("id = ?", id).Count(&n).Error; err != nil {
		t.Fatalf("counting %s: %v", table, err)
	}
	return n
}

func (f *constructedFixture) memberships(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := f.db.Table("ansible_inventory_host_groups").
		Where("ansible_inventory_host_id = ? AND ansible_inventory_group_id = ?", f.derivedHost.ID, f.derivedGroup.ID).
		Count(&n).Error; err != nil {
		t.Fatalf("counting memberships: %v", err)
	}
	return n
}

func (f *constructedFixture) storedInventory(t *testing.T) models.AnsibleInventory {
	t.Helper()
	var inventory models.AnsibleInventory
	if err := f.db.First(&inventory, "id = ?", f.constructed.ID).Error; err != nil {
		t.Fatalf("reading the constructed inventory: %v", err)
	}
	return inventory
}

func (f *constructedFixture) onlyBuild(t *testing.T) models.AnsibleInventorySync {
	t.Helper()
	var builds []models.AnsibleInventorySync
	if err := f.db.Where("inventory_id = ?", f.constructed.ID).Find(&builds).Error; err != nil {
		t.Fatalf("reading the sync history: %v", err)
	}
	if len(builds) != 1 {
		t.Fatalf("found %d sync history rows for the constructed inventory, want 1", len(builds))
	}
	return builds[0]
}

func TestConstructedBuild_RejectedRulesKeepDerivedRows(t *testing.T) {
	f := setupConstructedFixture(t)
	// ansible-core 2.21 with a constructed.yml its plugin rejects: the plugin's error is a
	// warning, and the run fails only when the unparsed-source setting is on.
	fakeAnsibleInventory(t, `#!/bin/sh
echo "[WARNING]: Failed to parse inventory with 'auto' plugin: Config 'groups' has an invalid value" >&2
if [ "$ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED" = "true" ]; then
	echo "[ERROR]: Completely failed to parse inventory source constructed.yml" >&2
	exit 1
fi
echo "[WARNING]: Unable to parse constructed.yml as an inventory source" >&2
cat <<'INVENTORY'
`+f.inputsOnlyOutput()+`
INVENTORY
`)

	f.rebuild(t)

	if n := f.count(t, "ansible_inventory_groups", f.derivedGroup.ID); n != 1 {
		t.Errorf("the derived group: %d rows, want 1 (a failed build prunes nothing)", n)
	}
	if n := f.count(t, "ansible_inventory_hosts", f.derivedHost.ID); n != 1 {
		t.Errorf("the derived host: %d rows, want 1 (a failed build prunes nothing)", n)
	}
	if n := f.memberships(t); n != 1 {
		t.Errorf("the host's membership of the derived group: %d rows, want 1", n)
	}
	const engineError = "Completely failed to parse inventory source"
	inventory := f.storedInventory(t)
	if inventory.LastSyncStatus != "failed" {
		t.Errorf("inventory last_sync_status = %q, want %q", inventory.LastSyncStatus, "failed")
	}
	if !strings.Contains(inventory.LastSyncError, engineError) {
		t.Errorf("inventory last_sync_error = %q, want it to carry %q", inventory.LastSyncError, engineError)
	}
	build := f.onlyBuild(t)
	if build.Status != models.InventorySyncStatusFailed {
		t.Errorf("build status = %q, want %q", build.Status, models.InventorySyncStatusFailed)
	}
	for _, want := range []string{"Config 'groups' has an invalid value", engineError} {
		if !strings.Contains(build.Output, want) {
			t.Errorf("build output = %q, want it to carry %q", build.Output, want)
		}
	}
}

func TestConstructedBuild_RowsNoLongerDerivedAreRemoved(t *testing.T) {
	f := setupConstructedFixture(t)
	stale := &models.AnsibleInventoryHost{InventoryID: f.constructed.ID, Name: "constructed-gone-" + uuid.NewString()[:8], Enabled: true}
	if err := f.inventories.CreateHost(stale); err != nil {
		t.Fatal(err)
	}
	fakeAnsibleInventory(t, "#!/bin/sh\ncat <<'INVENTORY'\n"+f.inputsOnlyOutput()+"\nINVENTORY\n")

	f.rebuild(t)

	if n := f.count(t, "ansible_inventory_groups", f.derivedGroup.ID); n != 0 {
		t.Errorf("the group the rules no longer derive: %d rows, want 0", n)
	}
	if n := f.count(t, "ansible_inventory_hosts", stale.ID); n != 0 {
		t.Errorf("the host no input has any more: %d rows, want 0", n)
	}
	if n := f.count(t, "ansible_inventory_hosts", f.derivedHost.ID); n != 1 {
		t.Errorf("the host the input still has: %d rows, want 1", n)
	}
	if n := f.memberships(t); n != 0 {
		t.Errorf("the host's membership of the derived group: %d rows, want 0", n)
	}
	if inventory := f.storedInventory(t); inventory.LastSyncStatus != "successful" {
		t.Errorf("inventory last_sync_status = %q (%s), want %q", inventory.LastSyncStatus, inventory.LastSyncError, "successful")
	}
	if build := f.onlyBuild(t); build.Status != models.InventorySyncStatusSuccessful {
		t.Errorf("build status = %q, want %q", build.Status, models.InventorySyncStatusSuccessful)
	}
}

func TestConstructedCommand_NullRulesPrepareInputInventory(t *testing.T) {
	f := setupConstructedFixture(t)
	if err := f.db.Model(f.constructed).UpdateColumn("source_vars", "null\n").Error; err != nil {
		t.Fatalf("saving the constructed rules: %v", err)
	}

	inventory := f.storedInventory(t)
	cmd, err := ansible.ConstructedCommand(f.inventories, f.export, &inventory)
	if err != nil {
		t.Fatalf("preparing the constructed command: %v", err)
	}
	var rules map[string]any
	if err := yaml.Unmarshal([]byte(cmd.Files["constructed.yml"]), &rules); err != nil {
		t.Fatalf("parsing the prepared rules: %v", err)
	}
	if diff := cmp.Diff(map[string]any{"plugin": "ansible.builtin.constructed", "strict": false}, rules); diff != "" {
		t.Errorf("prepared rules differ (-want +got):\n%s", diff)
	}

	var input struct {
		Ungrouped struct {
			Hosts map[string]map[string]any `json:"hosts"`
		} `json:"ungrouped"`
	}
	if err := json.Unmarshal([]byte(cmd.Files["00_input.json"]), &input); err != nil {
		t.Fatalf("parsing the prepared input inventory: %v", err)
	}
	if got := input.Ungrouped.Hosts[f.hostName]["env"]; got != "prod" {
		t.Errorf("prepared input host %q has env = %v, want prod", f.hostName, got)
	}
	wantArgs := []string{
		"-i", runnercontract.SecretDirPlaceholder + "/00_input.json",
		"-i", runnercontract.SecretDirPlaceholder + "/constructed.yml",
		"--list", "--export",
	}
	if !slices.Equal(cmd.Args, wantArgs) {
		t.Errorf("constructed command args = %q, want %q", cmd.Args, wantArgs)
	}
}

func TestConstructedBuild_NullRulesUseInputInventory(t *testing.T) {
	needAnsibleInventory(t)
	f := setupConstructedFixture(t)
	if err := f.db.Model(f.constructed).UpdateColumn("source_vars", "null\n").Error; err != nil {
		t.Fatalf("saving the constructed rules: %v", err)
	}

	f.rebuild(t)

	build := f.onlyBuild(t)
	if build.Status != models.InventorySyncStatusSuccessful {
		t.Fatalf("build status = %q, want successful: %s", build.Status, build.Error)
	}
	if n := f.count(t, "ansible_inventory_hosts", f.derivedHost.ID); n != 1 {
		t.Errorf("hosts still reported by the input = %d, want 1", n)
	}
	if n := f.count(t, "ansible_inventory_groups", f.derivedGroup.ID); n != 0 {
		t.Errorf("groups derived by the old rules = %d, want 0", n)
	}
}

// A constructed inventory is derived-only (owner decision 2026-10-16, #909): the service refuses a
// hand-made group, and one left over from before the rule is removed by the next rebuild.
func TestConstructedBuild_IsDerivedOnly(t *testing.T) {
	f := setupConstructedFixture(t)
	if _, err := f.export.CreateGroup(context.Background(), f.constructed.ID, "handmade-"+uuid.NewString()[:8], "added by a person", nil, nil); !errors.Is(err, ansible.ErrConstructedInventory) {
		t.Fatalf("creating a group by hand in a constructed inventory: %v, want ErrConstructedInventory", err)
	}
	leftOver := &models.AnsibleInventoryGroup{InventoryID: f.constructed.ID, Name: "handmade-" + uuid.NewString()[:8], Description: "added by a person before the rule"}
	if err := f.inventories.CreateGroup(leftOver); err != nil {
		t.Fatal(err)
	}
	fakeAnsibleInventory(t, "#!/bin/sh\ncat <<'INVENTORY'\n"+f.inputsOnlyOutput()+"\nINVENTORY\n")

	f.rebuild(t)

	if n := f.count(t, "ansible_inventory_groups", leftOver.ID); n != 0 {
		t.Errorf("the group left over from before the rule: %d rows, want 0 (a rebuild replaces the whole set)", n)
	}
	if n := f.count(t, "ansible_inventory_hosts", f.derivedHost.ID); n != 1 {
		t.Errorf("the host the input still has: %d rows, want 1", n)
	}
}

// The constructed rules a user wrote run with the inherited allowlist, never the launcher's
// secrets (#932).
func TestConstructedBuild_RulesCannotReadRunnerSecrets(t *testing.T) {
	f := setupConstructedFixture(t)
	secrets := map[string]string{
		"DATABASE_PASSWORD": "placeholder-database-password", "STACKWEAVER_TOKEN": "placeholder-agent-token",
		"STACKWEAVER_HOSTED_SECRET": "placeholder-hosted-secret", "SOME_FUTURE_PLATFORM_KEY": "placeholder-future-secret",
	}
	for k, v := range secrets {
		t.Setenv(k, v)
	}
	record := filepath.Join(t.TempDir(), "env")
	fakeAnsibleInventory(t, "#!/bin/sh\nenv > \""+record+"\"\ncat <<'INVENTORY'\n"+f.inputsOnlyOutput()+"\nINVENTORY\n")

	f.rebuild(t)

	seen, err := os.ReadFile(record) //nolint:gosec // G304: a file this test's own stand-in wrote
	if err != nil {
		t.Fatalf("the stand-in ansible-inventory recorded no environment: %v", err)
	}
	for name, value := range secrets {
		if strings.Contains(string(seen), name+"=") || strings.Contains(string(seen), value) {
			t.Errorf("the constructed rules can read the launcher's %s", name)
		}
	}
}

const emptyInventory = `{"_meta": {"hostvars": {}}, "all": {"children": ["ungrouped"]}}`

// limitAwareEngine is a stand-in that prints output for the limit it must be given ("" for none), and
// says that the patterns of unmatched matched nothing, the way ansible-core 2.21 does
// (TestEngine_ConstructedLimit): a warning, or a failure when the host-pattern setting is "error".
func limitAwareEngine(limit, output string, unmatched ...string) string {
	script := `#!/bin/sh
limit=""
while [ $# -gt 0 ]; do
	if [ "$1" = "--limit" ]; then limit="$2"; fi
	shift
done
if [ "$limit" != "` + limit + `" ]; then
	echo "[ERROR]: the limit is $limit" >&2
	exit 1
fi
if [ -z "$limit" ] && [ -n "$ANSIBLE_HOST_PATTERN_MISMATCH" ]; then
	echo "[ERROR]: the host-pattern setting is set on a build without a limit" >&2
	exit 1
fi
`
	for _, pattern := range unmatched {
		script += `if [ "$ANSIBLE_HOST_PATTERN_MISMATCH" = "error" ]; then
	echo "[ERROR]: Could not match supplied host pattern, ignoring: ` + pattern + `" >&2
	exit 1
fi
if [ "$ANSIBLE_HOST_PATTERN_MISMATCH" = "warning" ]; then
	echo "[WARNING]: Could not match supplied host pattern, ignoring: ` + pattern + `" >&2
fi
`
	}
	return script + "cat <<'INVENTORY'\n" + output + "\nINVENTORY\n"
}

func (f *constructedFixture) setLimit(t *testing.T, limit string) {
	t.Helper()
	if err := f.db.Model(f.constructed).Update("constructed_limit", limit).Error; err != nil {
		t.Fatalf("setting the limit: %v", err)
	}
	f.constructed.ConstructedLimit = limit
}

// A limit that names no host or group of the inputs fails the build, which prunes nothing (#1606).
// The engine's default is a warning and an empty inventory, which removed every derived row.
func TestConstructedBuild_LimitWithoutMatchKeepsDerivedRows(t *testing.T) {
	f := setupConstructedFixture(t)
	f.setLimit(t, "nomatch")
	fakeAnsibleInventory(t, limitAwareEngine("nomatch", emptyInventory, "nomatch"))

	f.rebuild(t)

	if n := f.count(t, "ansible_inventory_groups", f.derivedGroup.ID); n != 1 {
		t.Errorf("the derived group: %d rows, want 1 (a limit without a match prunes nothing)", n)
	}
	if n := f.count(t, "ansible_inventory_hosts", f.derivedHost.ID); n != 1 {
		t.Errorf("the derived host: %d rows, want 1 (a limit without a match prunes nothing)", n)
	}
	if n := f.memberships(t); n != 1 {
		t.Errorf("the host's membership of the derived group: %d rows, want 1", n)
	}
	const reason = "the limit selects no host, and no host or group matches nomatch"
	inventory := f.storedInventory(t)
	if inventory.LastSyncStatus != "failed" {
		t.Errorf("inventory last_sync_status = %q, want %q", inventory.LastSyncStatus, "failed")
	}
	if !strings.Contains(inventory.LastSyncError, reason) {
		t.Errorf("inventory last_sync_error = %q, want it to carry %q", inventory.LastSyncError, reason)
	}
	build := f.onlyBuild(t)
	if build.Status != models.InventorySyncStatusFailed {
		t.Errorf("build status = %q, want %q", build.Status, models.InventorySyncStatusFailed)
	}
	if warning := "[WARNING]: Could not match supplied host pattern, ignoring: nomatch"; !strings.Contains(build.Output, warning) {
		t.Errorf("the build's output lacks the engine's warning: %q", build.Output)
	}
}

// A pattern that matches nothing beside one that selects hosts, or an exclusion of a group that does
// not exist, rebuilds as the engine does by default. The history shows the engine's warning and names
// the pattern once in its summary, so a mistyped part can be seen.
func TestConstructedBuild_LimitWithAnUnmatchedPartSucceeds(t *testing.T) {
	for _, tc := range []struct{ limit, unmatched string }{{"%s,retired-*", "retired-*"}, {"all:!retired", "retired"}} {
		t.Run(tc.limit, func(t *testing.T) {
			f := setupConstructedFixture(t)
			limit := strings.ReplaceAll(tc.limit, "%s", f.hostName)
			f.setLimit(t, limit)
			fakeAnsibleInventory(t, limitAwareEngine(limit, f.inputsOnlyOutput(), tc.unmatched))

			f.rebuild(t)

			if n := f.count(t, "ansible_inventory_hosts", f.derivedHost.ID); n != 1 {
				t.Errorf("the host the limit selects: %d rows, want 1", n)
			}
			if n := f.count(t, "ansible_inventory_groups", f.derivedGroup.ID); n != 0 {
				t.Errorf("the group no longer derived: %d rows, want 0 (the rebuild applies)", n)
			}
			if inventory := f.storedInventory(t); inventory.LastSyncStatus != "successful" || inventory.LastSyncError != "" {
				t.Errorf("inventory last_sync_status = %q (%s), want %q", inventory.LastSyncStatus, inventory.LastSyncError, "successful")
			}
			output := f.onlyBuild(t).Output
			for _, line := range []string{
				"[WARNING]: Could not match supplied host pattern, ignoring: " + tc.unmatched + "\n",
				"No host or group matches this part of the limit: " + tc.unmatched + "\n",
			} {
				if strings.Count(output, line) != 1 {
					t.Errorf("the build's output does not hold %q once: %q", line, output)
				}
			}
		})
	}
}

// A limit whose groups exist and share no host selects nothing on purpose: the build succeeds empty.
func TestConstructedBuild_LimitWithoutCommonHostIsEmpty(t *testing.T) {
	f := setupConstructedFixture(t)
	f.setLimit(t, "web:&db")
	fakeAnsibleInventory(t, limitAwareEngine("web:&db", emptyInventory))

	f.rebuild(t)

	if n := f.count(t, "ansible_inventory_hosts", f.derivedHost.ID); n != 0 {
		t.Errorf("the host the limit does not select: %d rows, want 0", n)
	}
	if inventory := f.storedInventory(t); inventory.LastSyncStatus != "successful" {
		t.Errorf("inventory last_sync_status = %q (%s), want %q", inventory.LastSyncStatus, inventory.LastSyncError, "successful")
	}
}

// A limit that matches keeps building as before.
func TestConstructedBuild_LimitWithMatchSucceeds(t *testing.T) {
	f := setupConstructedFixture(t)
	f.setLimit(t, f.hostName)
	fakeAnsibleInventory(t, limitAwareEngine(f.hostName, f.inputsOnlyOutput()))

	f.rebuild(t)

	if n := f.count(t, "ansible_inventory_hosts", f.derivedHost.ID); n != 1 {
		t.Errorf("the host the limit matches: %d rows, want 1", n)
	}
	if inventory := f.storedInventory(t); inventory.LastSyncStatus != "successful" {
		t.Errorf("inventory last_sync_status = %q (%s), want %q", inventory.LastSyncStatus, inventory.LastSyncError, "successful")
	}
}

// Without a limit the host-pattern setting is not passed, and inputs that really hold no host
// still build an empty inventory: the build succeeds and removes what it no longer derives.
func TestConstructedBuild_EmptyInputsWithoutLimitStillEmpty(t *testing.T) {
	f := setupConstructedFixture(t)
	fakeAnsibleInventory(t, limitAwareEngine("", emptyInventory))

	f.rebuild(t)

	if n := f.count(t, "ansible_inventory_hosts", f.derivedHost.ID); n != 0 {
		t.Errorf("the host no input has any more: %d rows, want 0", n)
	}
	if n := f.count(t, "ansible_inventory_groups", f.derivedGroup.ID); n != 0 {
		t.Errorf("the group no longer derived: %d rows, want 0", n)
	}
	if inventory := f.storedInventory(t); inventory.LastSyncStatus != "successful" {
		t.Errorf("inventory last_sync_status = %q (%s), want %q", inventory.LastSyncStatus, inventory.LastSyncError, "successful")
	}
}
