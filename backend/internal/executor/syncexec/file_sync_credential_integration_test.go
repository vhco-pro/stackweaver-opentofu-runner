// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package syncexec

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// AC-12 through the executor: after the credential is detached, and after it is deleted, the inventory's
// next sync clones the repository, runs the plugin without the credential and stores the hosts it lists.
func TestExecute_FileSyncAfterTheCredentialIsRemoved(t *testing.T) {
	f := setupConstructedFixture(t)
	org := f.constructed.OrganizationID
	key := []byte("0123456789abcdef0123456789abcdef")
	cryptoService, err := crypto.NewCryptoService(key)
	if err != nil {
		t.Fatal(err)
	}
	credentialRepo := repository.NewAnsibleCredentialRepository(f.db)
	credentials := ansible.NewCredentialService(credentialRepo, key)
	runtime := ansible.NewWorkItemRuntime(f.db, f.export,
		ansible.NewInventorySourceService(repository.NewAnsibleInventorySourceRepository(f.db), f.inventories, credentialRepo, cryptoService))

	for name, remove := range map[string]func(inventory, credential uuid.UUID) error{
		"detached": func(inventory, _ uuid.UUID) error {
			return f.inventories.UpdateWithBinding(inventory, func(_ *gorm.DB, inv *models.AnsibleInventory) error {
				inv.CredentialID, inv.CredentialRepositoryID = nil, ""
				return nil
			}, false, nil)
		},
		"deleted": func(_, credential uuid.UUID) error {
			return credentials.DeleteCredential(credential, func(*models.AnsibleCredential) error { return nil })
		},
	} {
		t.Run(name, func(t *testing.T) {
			suffix := uuid.NewString()[:8]
			conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org, Provider: models.VCSProviderGitHub, AccountName: "removed-" + suffix}
			if err := f.db.Create(conn).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Delete(&models.VCSConnection{}, "id = ?", conn.ID) })
			credential, err := credentials.CreateCredential(ansible.CreateCredentialInput{
				OrganizationID: org, Name: "removed-" + suffix, Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: "marker-key", AWSSecretAccessKey: "marker-secret",
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Delete(&models.AnsibleCredential{}, "id = ?", credential.ID) })
			inventory := &models.AnsibleInventory{
				ID: uuid.New(), OrganizationID: org, Name: "removed-" + suffix, Type: models.InventoryTypeVCS, VCSConnectionID: &conn.ID,
				VCSRepository: "acme/inventories", VCSBranch: "main", InventoryPath: "site.yml", CredentialID: &credential.ID, CredentialRepositoryID: "1001",
			}
			if err := f.db.Create(inventory).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				f.db.Where("inventory_id = ?", inventory.ID).Delete(&models.WorkItem{})
				if err := f.inventories.Delete(inventory.ID); err != nil {
					t.Errorf("removing the inventory: %v", err)
				}
			})
			if err := remove(inventory.ID, credential.ID); err != nil {
				t.Fatal(err)
			}
			now, err := f.inventories.GetByID(inventory.ID)
			if err != nil {
				t.Fatal(err)
			}
			item, err := ansible.NewWorkItemService(f.db, nil).RequestInventorySync(t.Context(), now, "manual")
			if err != nil {
				t.Fatal(err)
			}
			if err := runtime.Started(item); err != nil {
				t.Fatal(err)
			}
			command, err := runtime.FileSyncCredential(now)
			if err != nil || command != nil {
				t.Fatalf("the sync gets the credential %+v, %v; want none", command, err)
			}

			// The plugin lists a host only when it runs without the credential.
			ran := filepath.Join(t.TempDir(), "ran")
			fakeAnsibleInventory(t, "#!/bin/sh\n[ -z \"$AWS_ACCESS_KEY_ID$AWS_SECRET_ACCESS_KEY\" ] || exit 4\ntouch '"+ran+"'\necho '{\"_meta\":{\"hostvars\":{}},\"all\":{\"children\":[\"web\"]},\"web\":{\"hosts\":[\"web1\"]}}'\n")
			repo := newFileSyncRepo(t, "plugin: aws_ec2\n")
			executeArtifacts(t, runtime, item, runnercontract.WorkItemArtifacts{
				ContractVersion: runnercontract.Version, JobID: item.ID, Kind: item.Kind, InventoryPath: now.InventoryPath, Inventory: command,
				Clone:  &runnercontract.CloneSource{URL: repo.url, Branch: now.VCSBranch, Username: "x-access-token", Token: fileSyncToken},
				Mirror: &runnercontract.Mirror{CACertificates: repo.ca},
			})
			var done models.WorkItem
			if err := f.db.First(&done, "id = ?", item.ID).Error; err != nil {
				t.Fatal(err)
			}
			if done.Status != models.WorkItemStatusCompleted || done.ErrorMessage != "" || !started(t, ran) {
				t.Errorf("the sync is %q with %q, want it completed by the plugin", done.Status, done.ErrorMessage)
			}
			var hosts []string
			if err := f.db.Model(&models.AnsibleInventoryHost{}).Where("inventory_id = ?", inventory.ID).Pluck("name", &hosts).Error; err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(hosts, []string{"web1"}) {
				t.Errorf("the inventory has the hosts %q, want web1", hosts)
			}
		})
	}
}
