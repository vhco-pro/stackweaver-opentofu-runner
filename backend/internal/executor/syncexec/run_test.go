// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The sync executor end to end against a stand-in API (#933, D2, AC10): a playbook snapshot is
// cloned, scoped and uploaded with its commit; a constructed rebuild runs the command its
// artifacts carry, with the files written into the secret directory, and reports the inventory;
// the secret directory is gone afterwards.

package syncexec

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
)

type fakeAPI struct {
	arts runnercontract.WorkItemArtifacts

	mu       sync.Mutex
	output   strings.Builder
	snapshot []byte
	commit   string
	branch   string
	complete *runnercontract.JobCompleteRequest
	// manifestSize is how many of snapshot's last bytes are the upload's manifest.
	manifestSize int
}

func (f *fakeAPI) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/artifacts"):
			_ = json.NewEncoder(w).Encode(f.arts)
		case strings.HasSuffix(r.URL.Path, "/status"):
			_, _ = io.WriteString(w, `{"status":"running"}`)
		case strings.HasSuffix(r.URL.Path, "/output"):
			var req runnercontract.JobOutputRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			f.output.WriteString(req.Output)
			_, _ = io.WriteString(w, `{"status":"ok"}`)
		case strings.HasSuffix(r.URL.Path, "/snapshot"):
			f.snapshot, _ = io.ReadAll(r.Body)
			f.commit = r.Header.Get(runnercontract.HeaderSnapshotCommit)
			f.branch = r.Header.Get(runnercontract.HeaderSnapshotBranch)
			f.manifestSize, _ = strconv.Atoi(r.Header.Get(runnercontract.HeaderSnapshotManifestSize))
			_, _ = io.WriteString(w, `{"status":"stored"}`)
		case strings.HasSuffix(r.URL.Path, "/complete"):
			var req runnercontract.JobCompleteRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			f.complete = &req
			_, _ = io.WriteString(w, `{"status":"completed"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestExecute_PlaybookSnapshot(t *testing.T) {
	t.Parallel()
	const token = "tok-snapshot-0123456789" //nolint:gosec // G101: a test value
	url, ca, commit := gitServer(t, "x-access-token", token)
	caPEM, err := os.ReadFile(ca) //nolint:gosec // G304: the test server's CA
	if err != nil {
		t.Fatal(err)
	}
	api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
		ContractVersion: runnercontract.Version, JobID: "wi-snap", Kind: "playbook_snapshot", PlaybookPath: "site.yml",
		Clone:  &runnercontract.CloneSource{URL: url, Branch: "main", Username: "x-access-token", Token: token},
		Mirror: &runnercontract.Mirror{CACertificates: string(caPEM)},
	}}
	srv := api.serve(t)
	root := t.TempDir()
	res := Execute(t.Context(), executor.NewClient(srv.URL, "job-token", "runner"), "wi-snap", Options{WorkRoot: root})
	if res.Status != "completed" {
		t.Fatalf("work item ended %q: %s\noutput:\n%s", res.Status, res.ErrorMessage, api.output.String())
	}
	if len(api.snapshot) == 0 || api.commit != commit {
		t.Errorf("uploaded %d bytes at %q, want the snapshot at %s", len(api.snapshot), api.commit, commit)
	}
	if api.complete == nil || api.complete.Status != "completed" || api.complete.WorkResult == nil || api.complete.WorkResult.Commit != commit {
		t.Errorf("completion = %+v", api.complete)
	}
	if r := api.complete.WorkResult; r == nil || r.CommitSubject == "" || r.CommitAuthor != "t" {
		t.Errorf("the capture reports subject %q and author %q, want the commit's subject and its author's name", r.CommitSubject, r.CommitAuthor)
	}
	if strings.Contains(api.output.String(), token) {
		t.Error("the output carries the token")
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Errorf("the work root still holds %d entries after the work item", len(entries))
	}
}

func TestExecute_GenericGitPlaybookSnapshotOmitsCredentialFromCommitDetails(t *testing.T) {
	const token = "fixture-playbook-token"
	server := gitfixture.NewHTTPS(t)
	server.Protect("git", token)
	repo := gitfixture.NewRepo(t, server.Root, "plays.git")
	repo.Commit(map[string]*string{"site.yml": text("- hosts: all\n")})
	api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
		ContractVersion: runnercontract.Version, JobID: "wi-snap", Kind: models.WorkItemPlaybookSnapshot, PlaybookPath: "site.yml",
		Clone: &runnercontract.CloneSource{
			URL: server.Address + "/plays.git", Branch: "main", Username: "git", Token: token,
			CheckAddress: true, PrivateHost: true, CACertificate: server.CA,
		},
	}}
	client := executor.NewClient(api.serve(t).URL, "job-token", "runner")
	for _, tt := range []struct {
		name, subject, author string
	}{
		{"within the limits", "Update playbook " + token, token},
		{"across the limits", strings.Repeat("x", 490) + token, strings.Repeat("x", 245) + token},
	} {
		t.Run(tt.name, func(t *testing.T) {
			repo.Git("commit", "--allow-empty", "--author="+tt.author+" <ada@example.test>", "-qm", tt.subject)
			repo.Git("push", "origin", "main")
			commit := repo.Git("rev-parse", "HEAD")
			res := Execute(t.Context(), client, "wi-snap", Options{WorkRoot: t.TempDir()})
			if res.Status != "completed" || api.complete == nil || api.complete.WorkResult == nil || api.commit != commit {
				t.Fatal("the playbook snapshot did not complete at the expected commit")
			}
			result := api.complete.WorkResult
			if result.CommitSubject != "" || result.CommitAuthor != "" {
				t.Errorf("the completion retained a subject of %d and an author of %d bytes from credential-bearing metadata",
					len(result.CommitSubject), len(result.CommitAuthor))
			}
			if strings.Contains(api.output.String(), token) {
				t.Error("the capture log contains the token")
			}
		})
	}
}

func TestExecute_GenericGitPlaybookSnapshotMasksShortTokenInLog(t *testing.T) {
	const token = "qZ"
	const repository = "plays-" + token + ".git"
	server := gitfixture.NewHTTPS(t)
	server.Protect("git", token)
	repo := gitfixture.NewRepo(t, server.Root, repository)
	commit := repo.Commit(map[string]*string{"site.yml": text("- hosts: all\n")})
	api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
		ContractVersion: runnercontract.Version, JobID: "wi-snap", Kind: models.WorkItemPlaybookSnapshot, PlaybookPath: "site.yml",
		Clone: &runnercontract.CloneSource{
			URL: server.Address + "/" + repository, Branch: "main", Username: "git", Token: token,
			CheckAddress: true, PrivateHost: true, CACertificate: server.CA,
		},
	}}
	res := Execute(t.Context(), executor.NewClient(api.serve(t).URL, "job-token", "runner"), "wi-snap", Options{WorkRoot: t.TempDir()})
	if res.Status != "completed" || api.commit != commit {
		t.Fatal("the authenticated capture did not complete at the expected commit")
	}
	output := api.output.String()
	if strings.Contains(output, token) {
		t.Error("the capture log contains the short token")
	}
	if !strings.Contains(output, "Cloning ") || !strings.Contains(output, "Captured site.yml") {
		t.Error("the capture log omits the clone or capture record")
	}
}

func TestExecute_GenericGitRedactsBasicAuthInLogAndCommitDetails(t *testing.T) {
	const username, token = "git", "fixture-basic-auth-token"
	wireCredential := base64.StdEncoding.EncodeToString([]byte(username + ":" + token))
	server := gitfixture.NewHTTPS(t)
	server.Protect(username, token)
	repo := gitfixture.NewRepo(t, server.Root, "plays.git")
	repo.Commit(map[string]*string{"site.yml": text("- hosts: all\n")})
	repo.Git("commit", "--allow-empty", "--author="+wireCredential+" <ada@example.test>", "-qm", "Update playbook "+wireCredential)
	repo.Git("push", "origin", "main")
	commit := repo.Git("rev-parse", "HEAD")
	api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
		ContractVersion: runnercontract.Version, JobID: "wi-snap", Kind: models.WorkItemPlaybookSnapshot, PlaybookPath: "site.yml",
		Clone: &runnercontract.CloneSource{
			URL: server.Address + "/plays.git", Branch: "main", Username: username, Token: token,
			CheckAddress: true, PrivateHost: true, CACertificate: server.CA,
		},
	}}
	client := executor.NewClient(api.serve(t).URL, "job-token", "runner")
	res := Execute(t.Context(), client, "wi-snap", Options{WorkRoot: t.TempDir()})
	if res.Status != "completed" || api.complete == nil || api.complete.WorkResult == nil || api.commit != commit {
		t.Fatal("the authenticated capture did not complete at the expected commit")
	}
	result := api.complete.WorkResult
	if result.CommitSubject != "" || result.CommitAuthor != "" {
		t.Error("the completion includes the HTTP authorization credential")
	}

	server.Before(func(w http.ResponseWriter, r *http.Request) bool {
		if authorization := r.Header.Get("Authorization"); authorization != "" {
			http.Error(w, "fixture echoed "+authorization, http.StatusForbidden)
			return true
		}
		return false
	})
	res = Execute(t.Context(), client, "wi-snap", Options{WorkRoot: t.TempDir()})
	if res.Status != "failed" || !strings.Contains(api.output.String(), "fixture echoed Basic ") {
		t.Fatal("Git did not report the fixture's response to the authenticated request")
	}
	if strings.Contains(api.output.String(), wireCredential) || strings.Contains(res.ErrorMessage, wireCredential) {
		t.Error("the failed capture exposed the HTTP authorization credential")
	}
}

// A file sync runs in the subscription its inventory file names, else in the one its artifacts carry
// (#1600, AC-09), and in none when neither names one.
func TestExecute_FileSyncSubscription(t *testing.T) {
	const token = "tok-inventory-0123456789" //nolint:gosec // G101: a test value
	const own, organization, binding = "aaaaaaaa-0000-4000-8000-00000000000a", "aaaaaaaa-0000-4000-8000-00000000000b", "aaaaaaaa-0000-4000-8000-00000000000c"
	const azure = "plugin: azure.azcollection.azure_rm\n"
	for _, tt := range []struct{ name, file, binding, organization, want string }{
		{"the file's", azure + "subscription_id: " + own + "\n", binding, organization, own},
		{"the binding's before the organization's", azure, binding, organization, binding},
		{"the organization's", azure, "", organization, organization},
		{"none", azure, "", "", "unset"},
		{"the plugin's short name", "plugin: azure_rm\n", binding, "", binding},
		{"a file that names the automatic choice", azure + "auth_source: auto\n", binding, "", binding},
		{"a file that names the environment", azure + "auth_source: env\nclient_id: ignored\n", binding, "", binding},
		// Another identity than the pod's never gets the binding's subscription.
		{"a managed identity", azure + "auth_source: msi\n", binding, "", "unset"},
		{"a managed identity in an organization with a subscription", azure + "auth_source: msi\n", binding, organization, organization},
		{"the Azure CLI's", azure + "auth_source: cli\n", binding, "", "unset"},
		{"a credential file", azure + "auth_source: credential_file\n", binding, "", "unset"},
		{"a choice the file computes", azure + "auth_source: \"{{ lookup('env', 'X') }}\"\n", binding, "", "unset"},
		{"a profile", azure + "profile: other\n", binding, "", "unset"},
		{"a client", azure + "client_id: c\nsecret: s\ntenant: t\n", binding, "", "unset"},
		{"a user", azure + "ad_user: u\npassword: p\n", binding, "", "unset"},
		{"another plugin", "plugin: amazon.aws.aws_ec2\n", binding, "", "unset"},
		{"a static inventory", "[web]\nweb1\n", binding, "", "unset"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			url, ca, _, root := gitServerAt(t, "x-access-token", token)
			commitIn(t, filepath.Join(root, "work"), tt.file)
			gitIn(t, filepath.Join(root, "work"), "push", "-q", filepath.Join(root, "repo.git"), "main")
			caPEM, err := os.ReadFile(ca) //nolint:gosec // G304: the test server's CA
			if err != nil {
				t.Fatal(err)
			}
			got := filepath.Join(t.TempDir(), "subscription")
			fakeAnsibleInventory(t, "#!/bin/sh\nprintf %s \"${AZURE_SUBSCRIPTION_ID-unset}\" > '"+got+"'\necho '{\"_meta\":{\"hostvars\":{}}}'\n")
			api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
				ContractVersion: runnercontract.Version, JobID: "wi-file", Kind: "inventory_file_sync", InventoryPath: "site.yml", AzureSubscriptionID: tt.organization, AzureBindingSubscriptionID: tt.binding,
				Clone:  &runnercontract.CloneSource{URL: url, Branch: "main", Username: "x-access-token", Token: token},
				Mirror: &runnercontract.Mirror{CACertificates: string(caPEM)},
			}}
			srv := api.serve(t)
			if res := Execute(t.Context(), executor.NewClient(srv.URL, "job-token", "runner"), "wi-file", Options{WorkRoot: t.TempDir()}); res.Status != "completed" {
				t.Fatalf("the sync ended %q: %s", res.Status, res.ErrorMessage)
			}
			sub, err := os.ReadFile(got) //nolint:gosec // G304: written by the stub above
			if err != nil {
				t.Fatal(err)
			}
			if string(sub) != tt.want {
				t.Errorf("ansible-inventory ran in subscription %q, want %q", sub, tt.want)
			}
		})
	}
}

// A playbook path the snapshot would not hold as a file is refused at the capture, not when a job
// runs it.
func TestExecute_PlaybookSnapshotRefusesAPathItCannotHold(t *testing.T) {
	t.Parallel()
	const token = "tok-snapshot-0123456789" //nolint:gosec // G101: a test value
	url, ca, _, root := gitServerAt(t, "x-access-token", token)
	work := filepath.Join(root, "work")
	writeFile(t, work, "playbooks/web.yml", "- hosts: all\n")
	writeFile(t, work, "playbooks/loose.yml", "- hosts: all\n  vars_files: [vars.yml]\n")
	for link, target := range map[string]string{"link.yml": "playbooks/web.yml", "linked": "playbooks", "nowhere.yml": "none.yml", "dir.yml": "playbooks", "out.yml": "../out.yml"} {
		if err := os.Symlink(target, filepath.Join(work, link)); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, work, "add", "playbooks", "link.yml", "linked", "nowhere.yml", "dir.yml", "out.yml")
	gitIn(t, work, "commit", "-q", "-m", "paths")
	gitIn(t, work, "push", "-q", filepath.Join(root, "repo.git"), "main")
	caPEM, err := os.ReadFile(ca) //nolint:gosec // G304: the test server's CA
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ name, playbook, refusal string }{
		{"a directory", "playbooks", "is not a file: playbooks"},
		{"a missing file", "playbooks/none.yml", "not found at path: playbooks/none.yml"},
		{"a link to nothing", "nowhere.yml", "leads to no file of the repository: nowhere.yml"},
		{"a link out of the repository", "out.yml", "leads to no file of the repository: out.yml"},
		{"a link to a directory", "dir.yml", "is not a file: dir.yml"},
		{"a link", "link.yml", ""},
		{"a file under a linked directory, in a capture of the whole repository", "linked/loose.yml", ""},
		{"a file under a linked directory, in a scoped capture", "linked/web.yml", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
				ContractVersion: runnercontract.Version, JobID: "wi-path", Kind: "playbook_snapshot", PlaybookPath: tt.playbook,
				Clone:  &runnercontract.CloneSource{URL: url, Branch: "main", Username: "x-access-token", Token: token},
				Mirror: &runnercontract.Mirror{CACertificates: string(caPEM)},
			}}
			srv := api.serve(t)
			res := Execute(t.Context(), executor.NewClient(srv.URL, "job-token", "runner"), "wi-path", Options{WorkRoot: t.TempDir()})
			if tt.refusal == "" {
				if res.Status != "completed" {
					t.Fatalf("work item ended %q: %s, want a snapshot", res.Status, res.ErrorMessage)
				}
				dir := t.TempDir()
				if err := executor.ExtractPlaybookSnapshot(bytes.NewReader(api.snapshot), dir); err != nil {
					t.Fatal(err)
				}
				if info, err := os.Stat(filepath.Join(dir, tt.playbook)); err != nil || !info.Mode().IsRegular() {
					t.Errorf("the job has no playbook at %s: %v", tt.playbook, err)
				}
				return
			}
			if res.Status != "failed" || !strings.Contains(res.ErrorMessage, tt.refusal) {
				t.Errorf("work item ended %q: %s, want a failure that says %q", res.Status, res.ErrorMessage, tt.refusal)
			}
			if len(api.snapshot) != 0 {
				t.Error("a snapshot was uploaded")
			}
		})
	}
}

func TestExecute_ConstructedRebuildRunsItsCommand(t *testing.T) {
	if _, err := exec.LookPath("ansible-inventory"); err != nil {
		t.Skip("ansible-inventory is not installed")
	}
	api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
		ContractVersion: runnercontract.Version, JobID: "wi-con", Kind: "constructed_rebuild",
		Inventory: &runnercontract.InventoryCommand{
			Files: map[string]string{
				"00_input.json":   `{"all":{"hosts":{"web1":{"role":"web"},"db1":{"role":"db"}}}}`,
				"constructed.yml": "plugin: ansible.builtin.constructed\nstrict: false\nkeyed_groups:\n  - key: role\n    prefix: role\n",
			},
			Args: []string{"-i", runnercontract.SecretDirPlaceholder + "/00_input.json", "-i", runnercontract.SecretDirPlaceholder + "/constructed.yml", "--list"},
		},
	}}
	srv := api.serve(t)
	res := Execute(t.Context(), executor.NewClient(srv.URL, "job-token", "runner"), "wi-con", Options{WorkRoot: t.TempDir()})
	if res.Status != "completed" {
		t.Fatalf("work item ended %q: %s\noutput:\n%s", res.Status, res.ErrorMessage, api.output.String())
	}
	var inv map[string]any
	if api.complete == nil || api.complete.WorkResult == nil || json.Unmarshal(api.complete.WorkResult.Inventory, &inv) != nil {
		t.Fatalf("completion carries no inventory: %+v", api.complete)
	}
	if _, ok := inv["role_web"]; !ok {
		t.Errorf("the rebuilt inventory has no role_web group: %v", inv)
	}
}

// A configuration and a module are captured without .git, and with the content of the files their
// repository links to.
func TestExecute_ConfigurationSnapshot(t *testing.T) {
	t.Parallel()
	const token = "tok-config-0123456789" //nolint:gosec // G101: a test value
	url, ca, _, root := gitServerAt(t, "oauth2", token)
	work := filepath.Join(root, "work")
	symlink(t, work, "envs/prod/linked.yml", "../../site.yml")
	symlink(t, work, "outside", "/etc")
	gitIn(t, work, "add", ".")
	commit := commitIn(t, work, "- hosts: linked\n")
	gitIn(t, work, "push", "-q", filepath.Join(root, "repo.git"), "main")
	caPEM, err := os.ReadFile(ca) //nolint:gosec // G304: the test server's CA
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"configuration_snapshot", "module_tag_snapshot"} {
		t.Run(kind, func(t *testing.T) {
			api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
				ContractVersion: runnercontract.Version, JobID: "wi-cfg", Kind: kind,
				Clone:  &runnercontract.CloneSource{URL: url, Branch: "main", Username: "oauth2", Token: token},
				Mirror: &runnercontract.Mirror{CACertificates: string(caPEM)},
			}}
			srv := api.serve(t)
			res := Execute(t.Context(), executor.NewClient(srv.URL, "job-token", "runner"), "wi-cfg", Options{WorkRoot: t.TempDir()})
			if res.Status != "completed" {
				t.Fatalf("work item ended %q: %s", res.Status, res.ErrorMessage)
			}
			if api.commit != commit {
				t.Errorf("uploaded at %q, want %s", api.commit, commit)
			}
			dir := t.TempDir()
			if err := executor.ExtractTarGz(bytes.NewReader(api.snapshot), dir); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"site.yml", "envs/prod/linked.yml"} {
				got, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: the test's own directory
				if err != nil || string(got) != "- hosts: linked\n" {
					t.Errorf("%s = %q, %v; want the repository's content", name, got, err)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
				t.Error("the configuration carries the repository's .git")
			}
			if out := api.output.String(); !strings.Contains(out, `Leaving out the symbolic link "outside"`) {
				t.Errorf("the output does not name the link that was left out:\n%s", out)
			}
		})
	}
}

// commitIn makes a commit in the work repository that changes site.yml to content and returns it.
func commitIn(t *testing.T, work, content string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(work, "site.yml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, work, "commit", "-q", "-am", content)
	head, err := exec.Command("git", "-C", work, "rev-parse", "HEAD").Output() //nolint:gosec,noctx // G204: the test's own repository
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(head))
}

// A capture asked for a commit gets that commit, even when the branch has moved past it before
// the executor runs and the executor's clone is shallow (#938, AC-20). A commit the branch does not
// hold arrives through the clone source's fetch ref, as a pull request from a fork does; a commit
// the host does not have fails the capture.
func TestExecute_ConfigurationSnapshotAtARequestedCommit(t *testing.T) {
	t.Parallel()
	const token = "tok-pinned-0123456789" //nolint:gosec // G101: a test value
	url, ca, first, root := gitServerAt(t, "oauth2", token)
	work, bare := filepath.Join(root, "work"), filepath.Join(root, "repo.git")
	second := commitIn(t, work, "- hosts: second\n")
	gitIn(t, work, "push", "-q", bare, "main")
	gitIn(t, work, "checkout", "-q", "-b", "fork", first)
	pull := commitIn(t, work, "- hosts: pull-request\n")
	gitIn(t, work, "push", "-q", bare, "fork:refs/pull/1/head")
	caPEM, err := os.ReadFile(ca) //nolint:gosec // G304: the test server's CA
	if err != nil {
		t.Fatal(err)
	}
	capture := func(t *testing.T, src runnercontract.CloneSource) (*fakeAPI, Result) {
		t.Helper()
		src.URL, src.Branch, src.Username, src.Token = url, "main", "oauth2", token
		api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
			ContractVersion: runnercontract.Version, JobID: "wi-pin", Kind: "configuration_snapshot",
			Clone: &src, Mirror: &runnercontract.Mirror{CACertificates: string(caPEM)},
		}}
		srv := api.serve(t)
		return api, Execute(t.Context(), executor.NewClient(srv.URL, "job-token", "runner"), "wi-pin", Options{WorkRoot: t.TempDir()})
	}
	contentOf := func(t *testing.T, api *fakeAPI) string {
		t.Helper()
		dir := t.TempDir()
		if err := executor.ExtractTarGz(bytes.NewReader(api.snapshot), dir); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(dir, "site.yml")) //nolint:gosec // G304: the test's own directory
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	setAllowReachable := func(t *testing.T, allow bool) {
		t.Helper()
		gitIn(t, bare, "config", "uploadpack.allowReachableSHA1InWant", strconv.FormatBool(allow))
		gitIn(t, bare, "config", "uploadpack.allowAnySHA1InWant", "false")
	}

	t.Run("an earlier commit of the branch, fetched by id", func(t *testing.T) {
		setAllowReachable(t, true)
		api, res := capture(t, runnercontract.CloneSource{Commit: first})
		if res.Status != "completed" {
			t.Fatalf("work item ended %q: %s", res.Status, res.ErrorMessage)
		}
		if api.commit != first || contentOf(t, api) != "- hosts: all\n" {
			t.Errorf("captured %s with %q, want the requested %s, not the branch head %s", api.commit, contentOf(t, api), first, second)
		}
	})
	t.Run("an earlier commit of the branch, when the host refuses a fetch by id", func(t *testing.T) {
		setAllowReachable(t, false)
		api, res := capture(t, runnercontract.CloneSource{Commit: first})
		if res.Status != "completed" {
			t.Fatalf("work item ended %q: %s", res.Status, res.ErrorMessage)
		}
		if api.commit != first || contentOf(t, api) != "- hosts: all\n" {
			t.Errorf("captured %s with %q, want the requested %s", api.commit, contentOf(t, api), first)
		}
	})
	t.Run("a commit only the fetch ref holds", func(t *testing.T) {
		setAllowReachable(t, false)
		api, res := capture(t, runnercontract.CloneSource{Commit: pull, FetchRef: "refs/pull/1/head"})
		if res.Status != "completed" {
			t.Fatalf("work item ended %q: %s", res.Status, res.ErrorMessage)
		}
		if api.commit != pull || contentOf(t, api) != "- hosts: pull-request\n" {
			t.Errorf("captured %s with %q, want the pull request's %s", api.commit, contentOf(t, api), pull)
		}
	})
	t.Run("a commit the host does not have fails the capture", func(t *testing.T) {
		setAllowReachable(t, true)
		api, res := capture(t, runnercontract.CloneSource{Commit: strings.Repeat("0", 39) + "1"})
		if res.Status == "completed" || api.snapshot != nil {
			t.Errorf("the capture of an absent commit ended %q and uploaded %d byte(s); it must fail without uploading", res.Status, len(api.snapshot))
		}
	})
}

// A sync whose container or pod is told to stop, which nobody canceled, fails with that reason.
func TestExecute_AnInterruptedSyncIsNotCanceled(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	// The clone's server never answers; the placement is stopped once it is asked.
	silent, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	go func() {
		conn, err := silent.Accept()
		if err != nil {
			return
		}
		stop()
		t.Cleanup(func() { _ = conn.Close() })
	}()
	api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
		ContractVersion: runnercontract.Version, JobID: "wi-stop", Kind: "playbook_snapshot", PlaybookPath: "site.yml",
		Clone: &runnercontract.CloneSource{URL: "https://" + silent.Addr().String() + "/repo.git", Branch: "main"},
	}}
	res := Execute(ctx, executor.NewClient(api.serve(t).URL, "job-token", "runner"), "wi-stop", Options{WorkRoot: t.TempDir()})
	if res.Status != "failed" || api.complete == nil || api.complete.Status != "failed" || !strings.Contains(api.complete.ErrorMessage, "interrupted") {
		t.Errorf("result %+v, completion %+v; want a failure that says it was interrupted", res, api.complete)
	}
}

// A snapshot of a workspace with a tool reports what it recognized in the directory it is given.
func TestExecute_ConfigurationSnapshotReportsTheTool(t *testing.T) {
	t.Parallel()
	const token = "tok-tool-0123456789" //nolint:gosec // G101: a test value
	url, ca, _, root := gitServerAt(t, "oauth2", token)
	work := filepath.Join(root, "work")
	for name, content := range map[string]string{
		"infra/cdktf.json":        `{"language":"typescript"}`,
		"infra/package-lock.json": "{}",
		"plain/main.tf":           "",
		"own/tool.yaml":           "",
		"own/run.sh":              "",
	} {
		writeFile(t, work, name, content)
	}
	gitIn(t, work, "add", ".")
	gitIn(t, work, "commit", "-q", "-m", "tools")
	gitIn(t, work, "push", "-q", filepath.Join(root, "repo.git"), "main")
	caPEM, err := os.ReadFile(ca) //nolint:gosec // G304: the test server's CA
	if err != nil {
		t.Fatal(err)
	}
	// A definition that only this test has is recognized by the same path as those Stackweaver ships.
	tools, err := preparation.DefaultTable().With(preparation.Definition{
		ID: "test-tool", Name: "Test", Markers: []string{"tool.yaml"},
		Languages: []preparation.Language{{Name: "sh", PackageManager: "none", Files: []string{"run.sh"}}},
	})
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		kind      string
		directory *string
		tools     *preparation.Table
		want      *runnercontract.RecognizedPreparation
	}{
		"CDK Terrain": {
			directory: new("infra"),
			want:      &runnercontract.RecognizedPreparation{Tool: "cdk-terrain", Language: "typescript", PackageManager: "npm"},
		},
		"a definition of the test's own": {
			directory: new("own"), tools: &tools,
			want: &runnercontract.RecognizedPreparation{Tool: "test-tool", Language: "sh", PackageManager: "none"},
		},
		"no tool in the directory":                    {directory: new("plain")},
		"the root holds none":                         {directory: new("")},
		"no directory there":                          {directory: new("gone")},
		"a workspace without a tool is not looked at": {},
		"a module capture is not looked at":           {kind: models.WorkItemModuleTagSnapshot, directory: new("infra")},
	} {
		t.Run(name, func(t *testing.T) {
			api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
				ContractVersion: runnercontract.Version, JobID: "wi-tool", Kind: cmp.Or(tc.kind, models.WorkItemConfigurationSnapshot),
				Clone:                &runnercontract.CloneSource{URL: url, Branch: "main", Username: "oauth2", Token: token},
				Mirror:               &runnercontract.Mirror{CACertificates: string(caPEM)},
				PreparationDirectory: tc.directory,
			}}
			srv := api.serve(t)
			res := Execute(t.Context(), executor.NewClient(srv.URL, "job-token", "runner"), "wi-tool", Options{WorkRoot: t.TempDir(), Tools: tc.tools})
			if res.Status != "completed" {
				t.Fatalf("work item ended %q: %s", res.Status, res.ErrorMessage)
			}
			manifest, err := runnercontract.DecodeCaptureManifest(api.snapshot[len(api.snapshot)-api.manifestSize:])
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(manifest.Preparation, tc.want) {
				t.Errorf("the manifest reports %+v, want %+v", manifest.Preparation, tc.want)
			}
		})
	}
}

func TestExecute_InventorySyncUsesPoolProxyBeforeDeploymentFallback(t *testing.T) {
	const fallback = "http://deployment-proxy.example.test:3128"
	const pool = "http://pool-user:pool-password@pool-proxy.example.test:3128" //nolint:gosec // G101: a placeholder credential
	for _, tc := range []struct {
		name, lower, upper, want string
	}{
		{name: "lowercase pool proxy", lower: pool, want: pool},
		{name: "uppercase pool proxy", upper: pool, want: pool},
		{name: "deployment fallback", want: fallback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("https_proxy", tc.lower)
			t.Setenv("HTTPS_PROXY", tc.upper)
			fakeAnsibleInventory(t, `#!/bin/sh
if [ "${https_proxy:-$HTTPS_PROXY}" != "`+tc.want+`" ]; then
	echo "proxy authentication required (407)" >&2
	exit 1
fi
printf '%s' '{"_meta":{"hostvars":{}},"all":{"children":["ungrouped"]}}'
`)
			api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
				ContractVersion: runnercontract.Version, JobID: "wi-proxy", Kind: "constructed_rebuild",
				Mirror:    &runnercontract.Mirror{HTTPSProxy: fallback},
				Inventory: &runnercontract.InventoryCommand{Args: []string{"--list"}},
			}}
			srv := api.serve(t)
			res := Execute(t.Context(), executor.NewClient(srv.URL, "job-token", "runner"), "wi-proxy", Options{WorkRoot: t.TempDir()})
			if res.Status != "completed" {
				t.Fatalf("inventory sync ended %q: %s", res.Status, res.ErrorMessage)
			}
		})
	}
}
