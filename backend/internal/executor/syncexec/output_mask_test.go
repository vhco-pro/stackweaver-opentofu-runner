// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// What an inventory sync reports, its output, its diagnostics and its error, holds none of the
// secrets it was given: those of its environment and of the files it reads. The
// inventory itself is the sync's result and is stored as it is.
func TestExecute_ASyncReportsNoSecretValues(t *testing.T) {
	bin := t.TempDir()
	const script = `#!/bin/sh
cat >&2 <<'ERR'
[WARNING]: could not sign in as admin with env-secret-1 or inline-token-1
[ERROR]: host-password-1 token-of-a-file and keyline-of-the-key region eu-west
ERR
printf 'split across env-sec' >&2
sleep 1.2
printf 'ret-1 writes\n' >&2
[ -n "$SW_TEST_FAIL" ] || { echo '{"_meta":{"hostvars":{"web-1":{"ansible_password":"host-password-1"}}}}'; exit 0; }
exit 4
`
	if err := os.WriteFile(filepath.Join(bin, "ansible-inventory"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for name, tc := range map[string]struct{ env, status string }{
		"a failed sync":     {"SW_TEST_FAIL=1", "failed"},
		"a successful sync": {"SW_TEST_FAIL=", "completed"},
	} {
		t.Run(name, func(t *testing.T) {
			api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
				ContractVersion: runnercontract.Version, JobID: "wi-mask", Kind: "dynamic_source_sync",
				Inventory: &runnercontract.InventoryCommand{
					Files: map[string]string{
						"source.yml":     "plugin: example\nregion: eu-west\napi_token: inline-token-1\n",
						"00_input.json":  `{"all":{"hosts":{"web-1":{"ansible_password":"host-password-1"}}}}`,
						"account.json":   `{"private_key":"-----BEGIN KEY-----\nkeyline-of-the-key\n-----END KEY-----\n"}`,
						"identity/token": "token-of-a-file",
					},
					Args: []string{"--list"},
					Env:  []string{"VMWARE_USER=admin", "VMWARE_PASSWORD=env-secret-1", tc.env},
				},
			}}
			srv := api.serve(t)
			res := Execute(t.Context(), executor.NewClient(srv.URL, "job-token", "runner"), "wi-mask", Options{WorkRoot: t.TempDir()})
			if res.Status != tc.status || api.complete == nil || api.complete.WorkResult == nil {
				t.Fatalf("result = %+v, completion = %+v", res, api.complete)
			}
			reported := map[string]string{"output": api.output.String(), "diagnostics": api.complete.WorkResult.Stderr}
			if tc.status == "failed" {
				reported["error"] = api.complete.ErrorMessage
			}
			for where, text := range reported {
				for _, secret := range []string{"env-sec", "ret-1", "inline-token-1", "host-password-1", "token-of-a-file", "keyline-of-the-key"} {
					if strings.Contains(text, secret) {
						t.Errorf("the %s holds %q:\n%s", where, secret, text)
					}
				}
				if !strings.Contains(text, "as admin with ***") || !strings.Contains(text, "region eu-west") || !strings.Contains(text, "across *** writes") {
					t.Errorf("the %s lost its other text:\n%s", where, text)
				}
			}
			if tc.status == "completed" && !strings.Contains(string(api.complete.WorkResult.Inventory), "host-password-1") {
				t.Errorf("the inventory was changed: %s", api.complete.WorkResult.Inventory)
			}
		})
	}
}

// A repository's inventory file can hold a password, and Ansible shows the line it fails on. Those
// who may read a sync are not always those who may read the repository.
func TestExecute_AnInventoryFileSyncReportsNoSecretValues(t *testing.T) {
	const token = "tok-inventory-0123456789" //nolint:gosec // G101: a test value
	url, ca, _, root := gitServerAt(t, "x-access-token", token)
	work := filepath.Join(root, "work")
	commitIn(t, work, "[web]\nweb-1 ansible_host=web-1.example ansible_password='repo pw 1'\n[web:vars]\ndb_secret = repo-secret-2\n")
	gitIn(t, work, "push", "-q", filepath.Join(root, "repo.git"), "main")
	caPEM, err := os.ReadFile(ca) //nolint:gosec // G304: the test server's CA
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	script := "#!/bin/sh\necho \"[ERROR]: web-1.example 'repo pw 1' repo-secret-2 " + token + "\" >&2\nexit 4\n"
	if err := os.WriteFile(filepath.Join(bin, "ansible-inventory"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
		ContractVersion: runnercontract.Version, JobID: "wi-file", Kind: "inventory_file_sync", InventoryPath: "site.yml",
		Clone:  &runnercontract.CloneSource{URL: url, Branch: "main", Username: "x-access-token", Token: token},
		Mirror: &runnercontract.Mirror{CACertificates: string(caPEM)},
	}}
	srv := api.serve(t)
	res := Execute(t.Context(), executor.NewClient(srv.URL, "job-token", "runner"), "wi-file", Options{WorkRoot: t.TempDir()})
	if res.Status != "failed" || api.complete == nil {
		t.Fatalf("result = %+v, completion = %+v", res, api.complete)
	}
	for where, text := range map[string]string{"output": api.output.String(), "error": api.complete.ErrorMessage} {
		if !strings.Contains(text, "[ERROR]: web-1.example '***' *** ***") {
			t.Errorf("the %s = %s", where, text)
		}
	}
}

// A line without an end holds no more than the API takes, and what surrounds it still arrives.
func TestOutputStream_BoundsALine(t *testing.T) {
	api := &fakeAPI{}
	srv := api.serve(t)
	out := &outputStream{ctx: t.Context(), client: executor.NewClient(srv.URL, "job-token", "runner"), jobID: "wi", mask: &outputmask.Mask{}, last: time.Now()}
	_, _ = out.Write([]byte("before\n"))
	for range 8 {
		_, _ = out.Write([]byte(strings.Repeat("x", 1<<20)))
	}
	_, _ = out.Write([]byte("\nafter\nlast"))
	out.Close(t.Context())
	if got := api.output.String(); got != "before\n"+executor.LongLine+"after\nlast" {
		t.Errorf("sent %d bytes, starting %.80q", len(got), got)
	}
}

func TestOutputStream_FitsTheEncodedOutputBody(t *testing.T) {
	line := strings.Repeat("<", 1<<20) + "\n"
	shortLines := strings.Repeat("inventory diagnostic\n", (4<<20)/len("inventory diagnostic\n")+1)
	for _, tc := range []struct {
		name   string
		writes []string
		want   string
	}{
		{"HTML characters", []string{line, "next\n"}, line + "next\n"},
		{"many short lines in one write", []string{shortLines + "last\n"}, shortLines + "last\n"},
		{"short lines around an oversized line", []string{"before\n" + strings.Repeat("\\", 3<<20) + "\nafter\n"}, "before\n[output was omitted because it exceeded the 4 MiB request limit]\nafter\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var got strings.Builder
			var rejected, placements int
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
				if err != nil {
					rejected++
					w.WriteHeader(http.StatusRequestEntityTooLarge)
					return
				}
				var req runnercontract.JobOutputRequest
				if err := json.Unmarshal(body, &req); err != nil {
					t.Errorf("decoding output: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if req.Placement != nil {
					placements++
					if got.Len() != 0 || req.Placement.Node != "test-node" {
						t.Errorf("placement = %+v after %d output bytes, want test-node on the first request", req.Placement, got.Len())
					}
				}
				got.WriteString(req.Output)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(srv.Close)
			client := executor.NewClient(srv.URL, "job-token", "runner")
			client.SetPlacement(&runnercontract.Placement{Node: "test-node"})
			out := &outputStream{ctx: t.Context(), client: client, jobID: "wi-test", last: time.Now()}
			for _, write := range tc.writes {
				_, _ = io.WriteString(out, write)
			}
			out.Close(t.Context())
			mu.Lock()
			defer mu.Unlock()
			if rejected != 0 || placements != 1 {
				t.Errorf("got %d oversized requests and %d placement reports, want 0 and 1", rejected, placements)
			}
			if got.String() != tc.want {
				t.Errorf("received %d bytes starting %.85q, want %d bytes starting %.85q", got.Len(), got.String(), len(tc.want), tc.want)
			}
		})
	}
}

// What a sync printed is sent while it is quiet, before it writes again or ends, and a secret split
// over two writes stays hidden in it.
func TestOutputStream_SendsWhileTheSyncIsQuiet(t *testing.T) {
	t.Parallel()
	api := &fakeAPI{}
	srv := api.serve(t)
	mask := &outputmask.Mask{}
	mask.Add("s3cret-value")
	out := &outputStream{ctx: t.Context(), client: executor.NewClient(srv.URL, "job-token", "runner"), jobID: "wi", mask: mask, last: time.Now()}
	defer out.Close(t.Context())
	sent := func() string {
		api.mu.Lock()
		defer api.mu.Unlock()
		return api.output.String()
	}
	wait := func(want string) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); sent() != want; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("while the sync is quiet the API has %q, want %q", sent(), want)
			}
		}
	}
	_, _ = out.Write([]byte("cloning\ntoken s3cret"))
	wait("cloning\n")
	_, _ = out.Write([]byte("-value used\n"))
	wait("cloning\ntoken *** used\n")
}
