// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A VCS inventory file sync whose artifacts carry the inventory's cloud credential (#1320).

package syncexec

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

const fileSyncToken = "tok-inventory-0123456789" //nolint:gosec // G101: a test value

// fileSyncRepo is a served repository whose site.yml a file sync reads.
type fileSyncRepo struct {
	url, ca, work, bare string
}

func newFileSyncRepo(t *testing.T, content string) *fileSyncRepo {
	t.Helper()
	url, ca, _, root := gitServerAt(t, "x-access-token", fileSyncToken)
	caPEM, err := os.ReadFile(ca) //nolint:gosec // G304: the test server's CA
	if err != nil {
		t.Fatal(err)
	}
	r := &fileSyncRepo{url: url, ca: string(caPEM), work: filepath.Join(root, "work"), bare: filepath.Join(root, "repo.git")}
	r.commit(t, content)
	gitIn(t, r.work, "push", "-q", r.bare, "main")
	return r
}

func (r *fileSyncRepo) commit(t *testing.T, content string) {
	t.Helper()
	commitIn(t, r.work, content)
}

// head is the commit that ref of the served repository names.
func (r *fileSyncRepo) head(t *testing.T, ref string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", r.bare, "rev-parse", "--verify", ref+"^{commit}").Output() //nolint:gosec,noctx // G204: the test's own repository
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// sync runs a file sync of the repository's branch, as it is now, with cmd as its artifacts' inventory
// member.
func (r *fileSyncRepo) sync(t *testing.T, branch string, cmd *runnercontract.InventoryCommand) (*fakeAPI, Result) {
	t.Helper()
	commit := ""
	if cmd != nil {
		commit = r.head(t, branch)
	}
	return r.syncAt(t, branch, commit, cmd)
}

// syncAt is sync with the commit that the API names.
func (r *fileSyncRepo) syncAt(t *testing.T, branch, commit string, cmd *runnercontract.InventoryCommand) (*fakeAPI, Result) {
	t.Helper()
	api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
		ContractVersion: runnercontract.Version, JobID: "wi-file", Kind: "inventory_file_sync", InventoryPath: "site.yml",
		Clone:     &runnercontract.CloneSource{URL: r.url, Branch: branch, Commit: commit, FetchRef: "refs/heads/" + branch, Username: "x-access-token", Token: fileSyncToken},
		Inventory: cmd,
		Mirror:    &runnercontract.Mirror{CACertificates: r.ca},
	}}
	srv := api.serve(t)
	return api, Execute(t.Context(), executor.NewClient(srv.URL, "job-token", "runner"), "wi-file", Options{WorkRoot: t.TempDir()})
}

// recordingEngine is a stand-in ansible-inventory that writes its environment to the returned file,
// so that the file exists only when the plugin was started.
func recordingEngine(t *testing.T) string {
	t.Helper()
	record := filepath.Join(t.TempDir(), "environment")
	fakeAnsibleInventory(t, "#!/bin/sh\nenv > '"+record+"'\necho '{\"_meta\":{\"hostvars\":{}}}'\n")
	return record
}

func started(t *testing.T, record string) bool {
	t.Helper()
	_, err := os.Stat(record)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

func awsCredential() *runnercontract.InventoryCommand {
	return &runnercontract.InventoryCommand{
		CredentialType: "aws",
		Env:            []string{"AWS_ACCESS_KEY_ID=AKIATESTMARKER", "AWS_SECRET_ACCESS_KEY=aws-marker-secret"},
	}
}

// AC-07: the plugin runs with the credential and no identity of the launcher, and nothing the
// credential carries turns a refused plugin or the lenient parse back on.
func TestExecute_FileSyncCredentialEnvironment(t *testing.T) {
	identity := map[string]string{ //nolint:gosec // G101: names and paths of a fixture
		"AWS_WEB_IDENTITY_TOKEN_FILE": "/var/run/secrets/aws/token", "AWS_ROLE_ARN": "arn:aws:iam::000000000000:role/launcher",
		"AWS_ROLE_SESSION_NAME":              "launcher",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "/var/run/secrets/pods/token",
		"AZURE_FEDERATED_TOKEN_FILE": "/var/run/secrets/azure/token", "AZURE_CLIENT_ID": "launcher-client",
		"AZURE_TENANT_ID": "launcher-tenant", "AZURE_TENANT": "launcher-tenant",
		"AZURE_SUBSCRIPTION_ID": "launcher-subscription",
		// What an operator passes through can be an identity whatever its name.
		"AWS_SESSION_TOKEN": "launcher-session", "AWS_PROFILE": "launcher", "AZURE_FEDERATED_TOKEN": "launcher-assertion",
		"GCP_ACCESS_TOKEN": "launcher-gcp", "OPERATOR_SETTING": "launcher-setting",
	}
	for name, value := range identity {
		t.Setenv(name, value)
	}
	t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", "AWS_SESSION_TOKEN,AWS_PROFILE,AZURE_FEDERATED_TOKEN,GCP_ACCESS_TOKEN,OPERATOR_SETTING")
	t.Setenv("AWS_REGION", "eu-west-1")
	repo := newFileSyncRepo(t, "plugin: amazon.aws.aws_ec2\n")

	environment := func(t *testing.T, cmd *runnercontract.InventoryCommand) map[string]string {
		t.Helper()
		record := recordingEngine(t)
		if api, res := repo.sync(t, "main", cmd); res.Status != "completed" {
			t.Fatalf("the sync ended %q: %s\n%s", res.Status, res.ErrorMessage, api.output.String())
		}
		data, err := os.ReadFile(record) //nolint:gosec // G304: written by the stub above
		if err != nil {
			t.Fatal(err)
		}
		env := map[string]string{}
		for line := range strings.Lines(string(data)) {
			key, value, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
			env[key] = value
		}
		for key, want := range map[string]string{
			"ANSIBLE_INVENTORY_ENABLED":                "host_list,auto,yaml,ini,toml",
			"ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED": "true",
			"AWS_REGION": "eu-west-1", "PATH": os.Getenv("PATH"),
		} {
			if env[key] != want {
				t.Errorf("%s = %q, want %q", key, env[key], want)
			}
		}
		return env
	}

	t.Run("with a credential", func(t *testing.T) {
		cmd := awsCredential()
		cmd.Env = append(cmd.Env, "ANSIBLE_INVENTORY_ENABLED=script", "ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED=false")
		env := environment(t, cmd)
		if env["AWS_ACCESS_KEY_ID"] != "AKIATESTMARKER" || env["AWS_SECRET_ACCESS_KEY"] != "aws-marker-secret" {
			t.Errorf("the plugin did not get the credential: %q, %q", env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"])
		}
		for name := range identity {
			if value, ok := env[name]; ok {
				t.Errorf("the plugin got the launcher's %s=%s", name, value)
			}
		}
	})
	t.Run("without a credential", func(t *testing.T) {
		env := environment(t, nil)
		for name, want := range identity {
			if env[name] != want {
				t.Errorf("%s = %q, want the launcher's %q", name, env[name], want)
			}
		}
		if _, ok := env["AWS_ACCESS_KEY_ID"]; ok {
			t.Error("a sync without a credential got an access key")
		}
	})
}

// The key file of a GCP credential is in the secret directory while the plugin runs, and the
// environment names it there.
func TestExecute_FileSyncCredentialFile(t *testing.T) {
	seen := filepath.Join(t.TempDir(), "key")
	fakeAnsibleInventory(t, "#!/bin/sh\ncp \"$GOOGLE_APPLICATION_CREDENTIALS\" '"+seen+"'\necho '{\"_meta\":{\"hostvars\":{}}}'\n")
	const key = `{"type":"service_account","private_key":"marker"}`
	api, res := newFileSyncRepo(t, "plugin: google.cloud.gcp_compute\n").sync(t, "main", &runnercontract.InventoryCommand{
		CredentialType: "gcp",
		Files:          map[string]string{"gcp-service-account.json": key},
		Env:            []string{"GOOGLE_APPLICATION_CREDENTIALS=" + runnercontract.SecretDirPlaceholder + "/gcp-service-account.json", "GCP_AUTH_KIND=application"},
	})
	if res.Status != "completed" {
		t.Fatalf("the sync ended %q: %s\n%s", res.Status, res.ErrorMessage, api.output.String())
	}
	if got, err := os.ReadFile(seen); err != nil || string(got) != key { //nolint:gosec // G304: written by the stub above
		t.Errorf("the plugin read %q, %v; want the key file", got, err)
	}
}

// A credential-bearing sync gets the credential's subscription. The organization's and a binding's belong
// to another identity and are not used; a subscription the file names is the plugin's own to apply.
func TestExecute_FileSyncCredentialSubscription(t *testing.T) {
	for _, tt := range []struct{ name, credential, want string }{
		{"the credential's", "of-the-credential", "of-the-credential"},
		{"none", "", "unset"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := filepath.Join(t.TempDir(), "subscription")
			fakeAnsibleInventory(t, "#!/bin/sh\nprintf %s \"${AZURE_SUBSCRIPTION_ID-unset}\" > '"+got+"'\necho '{\"_meta\":{\"hostvars\":{}}}'\n")
			repo := newFileSyncRepo(t, "plugin: azure.azcollection.azure_rm\n")
			cmd := &runnercontract.InventoryCommand{CredentialType: "azure", Env: []string{"AZURE_CLIENT_ID=client", "AZURE_SECRET=azure-marker-secret", "AZURE_TENANT=tenant"}}
			if tt.credential != "" {
				cmd.Env = append(cmd.Env, "AZURE_SUBSCRIPTION_ID="+tt.credential)
			}
			api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
				ContractVersion: runnercontract.Version, JobID: "wi-file", Kind: "inventory_file_sync", InventoryPath: "site.yml", AzureSubscriptionID: "of-the-organization", AzureBindingSubscriptionID: "of-the-binding",
				Clone:     &runnercontract.CloneSource{URL: repo.url, Branch: "main", Commit: repo.head(t, "main"), Username: "x-access-token", Token: fileSyncToken},
				Inventory: cmd, Mirror: &runnercontract.Mirror{CACertificates: repo.ca},
			}}
			res := Execute(t.Context(), executor.NewClient(api.serve(t).URL, "job-token", "runner"), "wi-file", Options{WorkRoot: t.TempDir()})
			if res.Status != "completed" {
				t.Fatalf("the sync ended %q: %s", res.Status, res.ErrorMessage)
			}
			if sub, err := os.ReadFile(got); err != nil || string(sub) != tt.want { //nolint:gosec // G304: written by the stub above
				t.Errorf("the plugin ran in subscription %q, %v; want %q", sub, err, tt.want)
			}
		})
	}
}

// AC-08: a tag does not stand in for the approved branch.
func TestExecute_FileSyncCredentialRefusesATag(t *testing.T) {
	const refusal = "The inventory's ref is not a branch; a credential is used only with a branch"
	repo := newFileSyncRepo(t, "plugin: amazon.aws.aws_ec2\n")
	gitIn(t, repo.work, "tag", "release")
	gitIn(t, repo.work, "push", "-q", repo.bare, "refs/tags/release")

	t.Run("a tag", func(t *testing.T) {
		record := recordingEngine(t)
		_, res := repo.sync(t, "release", awsCredential())
		if res.Status != "failed" || !strings.Contains(res.ErrorMessage, refusal) {
			t.Errorf("the sync ended %q: %s; want a failure that says %q", res.Status, res.ErrorMessage, refusal)
		}
		if started(t, record) {
			t.Error("the plugin was started")
		}
	})
	t.Run("a tag without a credential", func(t *testing.T) {
		recordingEngine(t)
		if _, res := repo.sync(t, "release", nil); res.Status != "completed" {
			t.Errorf("the sync ended %q: %s", res.Status, res.ErrorMessage)
		}
	})
	t.Run("a branch beside a tag of its name", func(t *testing.T) {
		// The tag stays at a file no credential may be used with, so only the branch's commit passes.
		repo.commit(t, "plugin: ansible.builtin.constructed\n")
		gitIn(t, repo.work, "tag", "-f", "release")
		gitIn(t, repo.work, "push", "-qf", repo.bare, "refs/tags/release")
		gitIn(t, repo.work, "checkout", "-q", "-b", "release")
		repo.commit(t, "plugin: aws_ec2\n")
		gitIn(t, repo.work, "push", "-q", repo.bare, "refs/heads/release:refs/heads/release")
		record := recordingEngine(t)
		if _, res := repo.syncAt(t, "release", repo.head(t, "refs/heads/release"), awsCredential()); res.Status != "completed" {
			t.Errorf("the sync ended %q: %s", res.Status, res.ErrorMessage)
		}
		if !started(t, record) {
			t.Error("the plugin was not started")
		}
	})
}

// The plugin gets the credential only for the commit the API found on the approved repository's branch,
// whatever the branch or the repository's name stands for when the clone is made (#1320).
func TestExecute_FileSyncCredentialPinnedCommit(t *testing.T) {
	run := func(t *testing.T, repo *fileSyncRepo, commit string) (*fakeAPI, Result, string) {
		t.Helper()
		seen := filepath.Join(t.TempDir(), "file")
		fakeAnsibleInventory(t, "#!/bin/sh\ncp \"$2\" '"+seen+"'\necho '{\"_meta\":{\"hostvars\":{}}}'\n")
		api, res := repo.syncAt(t, "main", commit, awsCredential())
		content, err := os.ReadFile(seen) //nolint:gosec // G304: written by the stub above
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return api, res, string(content)
	}
	t.Run("the branch moved", func(t *testing.T) {
		repo := newFileSyncRepo(t, "plugin: aws_ec2\n")
		approved := repo.head(t, "main")
		repo.commit(t, "plugin: aws_rds\n")
		gitIn(t, repo.work, "push", "-q", repo.bare, "main")
		api, res, read := run(t, repo, approved)
		if res.Status != "completed" || read != "plugin: aws_ec2\n" {
			t.Fatalf("the sync ended %q: %s; the plugin read %q, want the file of the approved commit", res.Status, res.ErrorMessage, read)
		}
		if got := api.complete.WorkResult.Commit; got != approved {
			t.Errorf("the sync reports commit %q, want %q", got, approved)
		}
	})
	t.Run("the name stands for another repository", func(t *testing.T) {
		repo, other := newFileSyncRepo(t, "plugin: aws_ec2\n"), newFileSyncRepo(t, "plugin: aws_rds\n")
		approved := repo.head(t, "main")
		if err := os.RemoveAll(repo.bare); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(other.bare, repo.bare); err != nil {
			t.Fatal(err)
		}
		if _, res, read := run(t, repo, approved); res.Status != "failed" || read != "" || !strings.Contains(res.ErrorMessage, approved) {
			t.Errorf("the sync ended %q: %s; the plugin read %q, want a failure that names the commit and no plugin", res.Status, res.ErrorMessage, read)
		}
	})
	t.Run("the API named no commit", func(t *testing.T) {
		repo := newFileSyncRepo(t, "plugin: aws_ec2\n")
		if _, res, read := run(t, repo, ""); res.Status != "failed" || read != "" {
			t.Errorf("the sync ended %q: %s; the plugin read %q, want a failure and no plugin", res.Status, res.ErrorMessage, read)
		}
	})
}

// AC-08: a credential reaches only the inventory plugins of its own cloud.
func TestExecute_FileSyncCredentialPluginList(t *testing.T) {
	plugins := map[string][]string{
		"aws":    {"amazon.aws.aws_ec2", "amazon.aws.aws_rds", "aws_ec2", "aws_rds"},
		"azure":  {"azure.azcollection.azure_rm", "azure_rm"},
		"gcp":    {"google.cloud.gcp_compute", "gcp_compute"},
		"vmware": {"vmware.vmware.vms"},
	}
	another := map[string]string{"aws": "azure_rm", "azure": "aws_ec2", "gcp": "vmware.vmware.vms", "vmware": "gcp_compute"}
	repo := newFileSyncRepo(t, "all: {}\n")
	run := func(t *testing.T, credentialType, file string) (bool, Result) {
		t.Helper()
		repo.commit(t, file)
		gitIn(t, repo.work, "push", "-q", repo.bare, "main")
		record := recordingEngine(t)
		_, res := repo.sync(t, "main", &runnercontract.InventoryCommand{CredentialType: credentialType, Env: []string{"MARKER_PASSWORD=marker"}})
		return started(t, record), res
	}
	refused := func(t *testing.T, credentialType, file, names string) {
		t.Helper()
		ran, res := run(t, credentialType, file)
		want := "This inventory has a " + credentialType + " credential, which is used only with " + strings.Join(plugins[credentialType], ", ") + "; the file names " + names
		if ran || res.Status != "failed" || !strings.Contains(res.ErrorMessage, want) {
			t.Errorf("started = %t, the sync ended %q: %s\nwant a failure before the plugin starts that says %q", ran, res.Status, res.ErrorMessage, want)
		}
	}
	for credentialType, listed := range plugins {
		for _, plugin := range listed {
			t.Run(credentialType+" with "+plugin, func(t *testing.T) {
				if ran, res := run(t, credentialType, "plugin: "+plugin+"\n"); !ran || res.Status != "completed" {
					t.Errorf("started = %t, the sync ended %q: %s", ran, res.Status, res.ErrorMessage)
				}
			})
		}
		for _, plugin := range []string{"ansible.builtin.constructed", another[credentialType]} {
			t.Run(credentialType+" with "+plugin, func(t *testing.T) {
				refused(t, credentialType, "plugin: "+plugin+"\n", plugin)
			})
		}
		t.Run(credentialType+" with a static inventory", func(t *testing.T) {
			refused(t, credentialType, "all:\n  hosts:\n    web1:\n", "no plugin")
		})
	}
	t.Run("an INI inventory", func(t *testing.T) { refused(t, "aws", "[web]\nweb1\n", "no plugin") })
	t.Run("a plugin named twice", func(t *testing.T) {
		ran, res := run(t, "aws", "plugin: ansible.builtin.constructed\nplugin: aws_ec2\n")
		if want := "its file can be read in more than one way: line 2 gives a setting for the second time"; ran || res.Status != "failed" || !strings.Contains(res.ErrorMessage, want) {
			t.Errorf("started = %t, the sync ended %q: %s\nwant a failure before the plugin starts that says %q", ran, res.Status, res.ErrorMessage, want)
		}
	})
	t.Run("a credential of an unknown type", func(t *testing.T) {
		if ran, res := run(t, "ssh", "plugin: aws_ec2\n"); ran || res.Status != "failed" {
			t.Errorf("started = %t, the sync ended %q: %s", ran, res.Status, res.ErrorMessage)
		}
	})
}

// AC-09: what the plugin prints of the credential's secrets is masked wherever the sync reports it,
// however short the secret is, and the account's identifiers stay readable.
func TestExecute_FileSyncMasksCredentialValues(t *testing.T) {
	const gcpKey = `{"type":"service_account","client_email":"sync@example.test","private_key_id":"marker-key-id","private_key":"-----BEGIN PRIVATE KEY-----\ngcp-marker-line-one\ngcp-marker-line-two\n-----END PRIVATE KEY-----\n"}`
	for _, tt := range []struct {
		name, plugin, printed, want string
		cmd                         *runnercontract.InventoryCommand
		secrets                     []string
	}{
		{"an AWS key", "aws_ec2", "AKIATESTMARKER with aws-marker-secret refused", "AKIATESTMARKER with *** refused", awsCredential(), []string{"aws-marker-secret"}},
		{
			"a short VMware password", "vmware.vmware.vms", "sync-user with pw9x! refused", "sync-user with *** refused",
			&runnercontract.InventoryCommand{CredentialType: "vmware", Env: []string{"VMWARE_USER=sync-user", "VMWARE_PASSWORD=pw9x!"}},
			[]string{"pw9x!"},
		},
		{
			"a VMware password of three characters", "vmware.vmware.vms", "sync-user with 9x! refused...", "sync-user with *** refused...",
			&runnercontract.InventoryCommand{CredentialType: "vmware", Env: []string{"VMWARE_USER=sync-user", "VMWARE_PASSWORD=9x!"}},
			[]string{"9x!"},
		},
		{
			"a GCP key file", "gcp_compute", "sync@example.test marker-key-id gcp-marker-line-one refused", "sync@example.test *** *** refused",
			&runnercontract.InventoryCommand{CredentialType: "gcp", Files: map[string]string{"gcp-service-account.json": gcpKey}, Env: []string{"GCP_AUTH_KIND=application"}},
			[]string{"marker-key-id", "gcp-marker-line-one"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeAnsibleInventory(t, "#!/bin/sh\necho '"+tt.printed+"' >&2\nexit 4\n")
			api, res := newFileSyncRepo(t, "plugin: "+tt.plugin+"\n").sync(t, "main", tt.cmd)
			if res.Status != "failed" || api.complete == nil || api.complete.WorkResult == nil {
				t.Fatalf("result = %+v, completion = %+v", res, api.complete)
			}
			for where, text := range map[string]string{"output": api.output.String(), "diagnostics": api.complete.WorkResult.Stderr, "error": api.complete.ErrorMessage} {
				for _, secret := range tt.secrets {
					if strings.Contains(text, secret) {
						t.Errorf("the %s holds %q:\n%s", where, secret, text)
					}
				}
				if !strings.Contains(text, tt.want) {
					t.Errorf("the %s does not hold %q:\n%s", where, tt.want, text)
				}
			}
		})
	}
}
