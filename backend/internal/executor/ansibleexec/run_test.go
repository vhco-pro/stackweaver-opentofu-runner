// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

const (
	testRunnerToken = "swr-runner-token" //nolint:gosec // G101: fixture value, not a credential
	testJobID       = "5d1c9f6e-3b7a-4c58-9e21-7a4f0b6d2c13"
)

// newTestClient returns an executor client whose control plane is the given handler, carrying a
// job token so a test can tell the call used it.
func newTestClient(t *testing.T, controlPlane http.Handler) (*executor.Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(controlPlane)
	t.Cleanup(srv.Close)
	return executor.NewClient(srv.URL, testRunnerToken, "runner-1"), srv
}

func TestAPIEventSink_PostsEventWithRunnerToken(t *testing.T) {
	type seen struct {
		method, path, auth, contentType string
		body                            map[string]any
	}
	var got []seen
	client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		got = append(got, seen{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), body})
		w.WriteHeader(http.StatusOK)
	}))

	sink := apiSink{client: client, jobID: testJobID}
	ev := Event{Event: "galaxy_install_failed", Task: "Galaxy Installation Failed", Stdout: "out\n", Stderr: "ERROR! boom\n", Failed: true}
	if err := sink.Emit(t.Context(), ev); err != nil {
		t.Fatalf("Emit() error = %v", err)
	}

	if len(got) != 1 {
		t.Fatalf("control plane saw %d requests, want 1", len(got))
	}
	req := got[0]
	if req.method != http.MethodPost || req.path != "/api/v2/runner/jobs/"+testJobID+"/events" {
		t.Errorf("request = %s %s, want POST /api/v2/runner/jobs/%s/events", req.method, req.path, testJobID)
	}
	if want := "Bearer " + testRunnerToken; req.auth != want {
		t.Errorf("Authorization = %q, want the runner token %q", req.auth, want)
	}
	if req.contentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", req.contentType)
	}
	wantBody := map[string]any{
		"event":  "galaxy_install_failed",
		"task":   "Galaxy Installation Failed",
		"stdout": "out\n",
		"stderr": "ERROR! boom\n",
		"failed": true,
	}
	if len(req.body) != len(wantBody) {
		t.Errorf("body = %v, want exactly the keys of %v", req.body, wantBody)
	}
	for k, want := range wantBody {
		if req.body[k] != want {
			t.Errorf("body[%q] = %v, want %v", k, req.body[k], want)
		}
	}
}

// The events endpoint caps a request at 1 MiB. Output larger than that must still arrive,
// shortened from the front: the end of ansible-galaxy's output is where the reason is.
func TestAPIEventSink_OversizedOutputKeepsItsTail(t *testing.T) {
	var (
		size int
		body map[string]any
	)
	client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		size = len(raw)
		_ = json.Unmarshal(raw, &body)
		w.WriteHeader(http.StatusOK)
	}))

	const reason = "ERROR! the actual reason is on the last line\n"
	big := strings.Repeat("an early line of progress output é\n", 100_000) + reason // about 3.5 MB
	sink := apiSink{client: client, jobID: testJobID}
	if err := sink.Emit(t.Context(), Event{Event: "galaxy_install_failed", Stdout: big, Stderr: big, Failed: true}); err != nil {
		t.Fatalf("Emit() error = %v", err)
	}

	if size == 0 || size > 1<<20 {
		t.Fatalf("request body is %d bytes, want it to fit the endpoint's 1 MiB cap", size)
	}
	for _, field := range []string{"stdout", "stderr"} {
		got, _ := body[field].(string)
		if !strings.HasSuffix(got, reason) {
			t.Errorf("%s does not end with the tail of the output (ends %q)", field, got[max(0, len(got)-60):])
		}
		if !strings.Contains(got, "of earlier output omitted") {
			t.Errorf("%s carries no marker saying output was omitted (starts %q)", field, got[:min(len(got), 80)])
		}
		if !utf8.ValidString(got) {
			t.Errorf("%s was cut in the middle of a character", field)
		}
	}

	// Output that fits is sent untouched.
	small := "short output\n"
	if err := sink.Emit(t.Context(), Event{Event: "galaxy_install_complete", Stdout: small}); err != nil {
		t.Fatalf("Emit() error = %v", err)
	}
	if got, _ := body["stdout"].(string); got != small {
		t.Errorf("small stdout = %q, want it unchanged", got)
	}
}

func TestAPIEventSink_NonSuccessResponseIsLoggedNotReturned(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "nope", status)
			}))
			sink := apiSink{client: client, jobID: testJobID}
			if err := sink.Emit(t.Context(), Event{Event: "playbook_source", Stdout: "banner\n"}); err != nil {
				t.Errorf("Emit() error = %v, want a rejected event to be logged and the job to carry on", err)
			}
		})
	}
}

func TestAPIEventSink_UnreachableControlPlaneReturnsError(t *testing.T) {
	client := executor.NewClient("http://127.0.0.1:1", testRunnerToken, "runner-1") // nothing listens here
	sink := apiSink{client: client, jobID: testJobID}
	if err := sink.Emit(t.Context(), Event{Event: "playbook_source"}); err == nil {
		t.Error("Emit() error = nil, want the transport failure so the caller can log it")
	}
}

// fakeControlPlane is the slice of the runner control-plane API a job run touches. It
// serves a job's artifacts and playbook snapshot and records the job events posted back.
type fakeControlPlane struct {
	mu sync.Mutex

	artifacts          map[string]any // served as the job's artifacts document
	snapshot           []byte
	snapshotStatus     int // 0 means 200
	unverifiedSnapshot bool
	jobStatus          string        // what the status poll reports; "" means running
	outputDelay        time.Duration // how long each output line takes to be accepted

	// onSnapshot runs when the snapshot is requested, after the executor made its work directory.
	onSnapshot func()

	events                []Event
	artifactsCapabilities string // X-Stackweaver-Runner-Capabilities of the last artifacts request
	snapshotRequests      int
	snapshotAuth          string
	snapshotValidators    []string
	completion            map[string]any // the body of the completion report
	completionBody        []byte         // the same, as it was sent
	outputs               []string       // the output lines streamed
}

func (cp *fakeControlPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/output") {
		time.Sleep(cp.outputDelay)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	switch {
	case strings.HasSuffix(r.URL.Path, "/artifacts"):
		cp.artifactsCapabilities = r.Header.Get("X-Stackweaver-Runner-Capabilities")
		doc := maps.Clone(cp.artifacts)
		if original, ok := doc["playbook_source"].(map[string]any); ok && original["captured_at"] != nil && original["sha256"] == nil && !cp.unverifiedSnapshot {
			source := maps.Clone(original)
			digest := sha256.Sum256(cp.snapshot)
			source["sha256"] = hex.EncodeToString(digest[:])
			source["size_bytes"] = len(cp.snapshot)
			source["validator"] = `"test-capture"`
			doc["playbook_source"] = source
		}
		if _, set := doc["contract_version"]; !set {
			doc["contract_version"] = runnercontract.Version // what the API serves
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(raw)
	case strings.HasSuffix(r.URL.Path, "/playbook-snapshot"):
		cp.snapshotRequests++
		cp.snapshotAuth = r.Header.Get("Authorization")
		cp.snapshotValidators = append(cp.snapshotValidators, r.Header.Get("If-Match"))
		if cp.onSnapshot != nil {
			cp.onSnapshot()
		}
		if cp.snapshotStatus != 0 {
			http.Error(w, `{"errors":[{"status":"404","title":"Not Found","detail":"the playbook has no snapshot yet"}]}`, cp.snapshotStatus)
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(cp.snapshot)
	case strings.HasSuffix(r.URL.Path, "/events"):
		var body struct {
			Event, Task, Stdout, Stderr string
			Failed                      bool
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if !slices.Contains(runnercontract.JobEvents, body.Event) { // as the API answers
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		cp.events = append(cp.events, Event{Event: body.Event, Task: body.Task, Stdout: body.Stdout, Stderr: body.Stderr, Failed: body.Failed})
	case strings.HasSuffix(r.URL.Path, "/status"):
		status := cp.jobStatus
		if status == "" {
			status = "running"
		}
		_, _ = w.Write([]byte(`{"status":"` + status + `"}`))
	case strings.HasSuffix(r.URL.Path, "/complete"):
		cp.completionBody, _ = io.ReadAll(r.Body)
		_ = json.Unmarshal(cp.completionBody, &cp.completion)
	case strings.HasSuffix(r.URL.Path, "/output"):
		var body struct{ Output string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		cp.outputs = append(cp.outputs, body.Output)
	default: // output lines and anything else the run reports
		w.WriteHeader(http.StatusOK)
	}
}

func (cp *fakeControlPlane) recorded() []Event {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return append([]Event(nil), cp.events...)
}

// jobStubs puts a fake ansible-playbook and git first on PATH. ansible-playbook records
// its working directory, the playbook it was handed (path and content), its whole
// environment, its ANSIBLE_* environment, its cloud credential variables and the file the
// GCP one names; git logs its arguments and "clones" by creating a site.yml in the target.
type jobStubs struct {
	dir string
}

const ansiblePlaybookStub = `#!/bin/sh
rec="$(dirname "$0")"
for a in "$@"; do playbook="$a"; done
pwd > "$rec/cwd"
echo "$@" > "$rec/args"
echo "$playbook" > "$rec/playbook_path"
cat "$playbook" > "$rec/playbook_content"
env | sort > "$rec/full_env"
env | grep '^ANSIBLE_' | sort > "$rec/env"
env | grep -E '^(AWS|AZURE|GCE|GCP|GOOGLE|VMWARE)_' | sort > "$rec/cloud_env"
if [ -n "$GOOGLE_APPLICATION_CREDENTIALS" ]; then cat "$GOOGLE_APPLICATION_CREDENTIALS" > "$rec/gcp_credentials"; fi
echo "stub play ok"
if [ -f "$rec/fail" ]; then exit 2; fi
`

// ansibleConfigStub stands in for ansible-config dump: it records its environment and answers what
// the test put in probe.base or probe.connection, and otherwise that nothing is configured.
const ansibleConfigStub = `#!/bin/sh
rec="$(dirname "$0")"
kind=base
case "$*" in *"--type connection"*) kind=connection ;; esac
env | sort > "$rec/probe_env.$kind"
if [ -f "$rec/probe.fail" ]; then cat "$rec/probe.fail" >&2; exit 5; fi
if [ -f "$rec/probe.$kind" ]; then cat "$rec/probe.$kind"; else echo "[]"; fi
`

const gitStub = `#!/bin/sh
rec="$(dirname "$0")"
echo "$@" >> "$rec/git.log"
for a in "$@"; do target="$a"; done
mkdir -p "$target"
echo "from clone" > "$target/site.yml"
`

func newJobStubs(t *testing.T) *jobStubs {
	t.Helper()
	dir := t.TempDir()
	for name, script := range map[string]string{"ansible-playbook": ansiblePlaybookStub, "ansible-config": ansibleConfigStub, "git": gitStub} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
			t.Fatalf("writing %s stub: %v", name, err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return &jobStubs{dir: dir}
}

// appendToPlay adds commands to the ansible-playbook stub.
func (s *jobStubs) appendToPlay(t *testing.T, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, "ansible-playbook"), []byte(ansiblePlaybookStub+script+"\nexit 0\n"), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatalf("writing the ansible-playbook stub: %v", err)
	}
}

// read returns a file the stubs recorded, or "" when the stub never ran.
func (s *jobStubs) read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(s.dir, name)) //nolint:gosec // G304: reads a file the stub wrote into the test's own temp dir
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatalf("reading stub record %s: %v", name, err)
	}
	return strings.TrimRight(string(data), "\n")
}

// raw is read without the end of the file cut off.
func (s *jobStubs) raw(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(s.dir, name)) //nolint:gosec // G304: reads a file the stub wrote into the test's own temp dir
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reading stub record %s: %v", name, err)
	}
	return string(data)
}

// writeTool puts an executable script into dir.
func writeTool(t *testing.T, dir, name, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
}

// testSnapshot packs files into a gzip-compressed tarball, the shape of a playbook snapshot.
func testSnapshot(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		data := []byte(files[name])
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatalf("writing header for %s: %v", name, err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatalf("writing %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("closing tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("closing gzip: %v", err)
	}
	return buf.Bytes()
}

// jobRun is one job run end to end against a fake control plane.
type jobRun struct {
	jobID   string
	workDir string
	// root is the WorkRoot: the job's directory, with its work tree and its secrets, is made in it.
	root   string
	result Result
}

// inSecretDir reports whether path is a file of a job's secret directory under root.
func inSecretDir(root, path string) bool {
	in, err := filepath.Match(filepath.Join(root, "ansible-job-*", "secrets"), filepath.Dir(path))
	return err == nil && in
}

// runJob runs a job through Execute, the way the executor subcommand and the agent do: artifacts,
// the play, the completion report. opts.WorkRoot defaults to a temp dir of the test's own.
func runJob(t *testing.T, cp *fakeControlPlane, opts Options) jobRun {
	t.Helper()
	client, _ := newTestClient(t, cp)
	if opts.WorkRoot == "" {
		opts.WorkRoot = t.TempDir()
	}
	if opts.StatusInterval == 0 {
		opts.StatusInterval = 50 * time.Millisecond
	}
	jobID := uuid.NewString()
	res := Execute(t.Context(), client, Job{ID: jobID}, opts)
	return jobRun{jobID: jobID, workDir: filepath.Join(opts.WorkRoot, "ansible-job-"+jobID, "work"), root: opts.WorkRoot, result: res}
}

// The API hands the playbook-source contract only to a runner that announces it can download
// snapshots, so the executor must say so on its artifacts request.
func TestExecute_AnnouncesSnapshotCapability(t *testing.T) {
	newJobStubs(t)
	cp := &fakeControlPlane{artifacts: map[string]any{"playbook_path": "site.yml", "playbook_content": "- hosts: all\n"}}
	runJob(t, cp, Options{})

	announced := strings.Split(cp.artifactsCapabilities, ",")
	for i := range announced {
		announced[i] = strings.TrimSpace(announced[i])
	}
	if !slices.Contains(announced, "playbook-snapshot") {
		t.Errorf("X-Stackweaver-Runner-Capabilities = %q, want it to list playbook-snapshot", cp.artifactsCapabilities)
	}
}

// The result is reported to the API as the job's completion, a failure with its reason.
func TestExecute_ReportsTheCompletion(t *testing.T) {
	newJobStubs(t)
	cp := &fakeControlPlane{artifacts: map[string]any{"playbook_path": "missing.yml"}}
	run := runJob(t, cp, Options{})

	if run.result.Status != "failed" {
		t.Fatalf("status = %q, want failed for a playbook that does not exist", run.result.Status)
	}
	if cp.completion["status"] != "failed" || !strings.Contains(fmt.Sprint(cp.completion["error_message"]), "Playbook file not found") {
		t.Errorf("completion = %v, want failed with the reason", cp.completion)
	}
}

// recordingTools puts an ansible-playbook and an ansible-galaxy first on PATH that each record, in
// <tool>.args, <tool>.env and <tool>.files, their arguments, their environment and the content of
// every file under root, the job's own directories. <tool>.modes lists the files with their mode.
func recordingTools(t *testing.T, root string) *jobStubs {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
rec="$(dirname "$0")/$(basename "$0")"
printf '%s\n' "$@" >> "$rec.args"
env >> "$rec.env"
cat >> "$rec.stdin"
find '` + root + `' -type f -exec cat {} + >> "$rec.files"
find '` + root + `' -type f -exec stat -c '%a %n' {} + >> "$rec.modes"
echo "$(basename "$0") ok"
`
	for _, tool := range []string{"ansible-playbook", "ansible-galaxy"} {
		if err := os.WriteFile(filepath.Join(dir, tool), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "ansible-config"), []byte(ansibleConfigStub), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return &jobStubs{dir: dir}
}

// credentialJob is a snapshot-backed job with Galaxy requirements and the given machine credential.
func credentialJob(t *testing.T, become bool, credential map[string]any) *fakeControlPlane {
	t.Helper()
	return &fakeControlPlane{
		artifacts: map[string]any{
			"playbook_path":     "site.yml",
			"playbook_source":   map[string]any{"mode": "cached", "commit": "0123456789", "captured_at": time.Now().UTC()},
			"inventory_content": `{"all":{"hosts":{"web-1":{"ansible_host":"web-1.example"}}}}`,
			"extra_vars":        map[string]any{"region": "eu-west"},
			"job_config":        map[string]any{"become_enabled": become},
			"credential":        credential,
		},
		snapshot: testSnapshot(t, map[string]string{"site.yml": "- hosts: all\n", "requirements.yml": "---\ncollections: []\n"}),
	}
}

// flagValue is the argument that follows flag, or "" when the flag is absent.
func flagValue(args []string, flag string) string {
	if i := slices.Index(args, flag); i >= 0 && i+1 < len(args) {
		return args[i+1]
	}
	return ""
}

func TestExecute_WrongPassphraseFailsFirst(t *testing.T) {
	root := t.TempDir()
	tools := recordingTools(t, root)
	cp := credentialJob(t, false, map[string]any{
		"type": "ssh", "ssh_key": sshKey(t, newEd25519(t), "correct horse battery"), "ssh_key_passphrase": "wrong",
	})
	run := runJob(t, cp, Options{WorkRoot: root})

	const want = "The credential's passphrase does not open its SSH key"
	if run.result.Status != "failed" || run.result.ErrorMessage != want || cp.completion["error_message"] != want {
		t.Errorf("result = %+v, completion %v, want failed with %q", run.result, cp.completion, want)
	}
	for _, tool := range []string{"ansible-galaxy", "ansible-playbook"} {
		if ran := tools.read(t, tool+".env"); ran != "" {
			t.Errorf("%s was started", tool)
		}
	}
}

// A row from before the pair was checked can hold a passphrase and no key. The job ends with what to do
// about it, and does not go on with another way to log in.
func TestExecute_PassphraseWithoutAKeyFailsFirst(t *testing.T) {
	for name, credential := range map[string]map[string]any{
		"alone":             {"type": "ssh", "ssh_key_passphrase": "correct horse battery"},
		"beside a password": {"type": "machine-ssh", "password": "ssh-pass-1", "ssh_key_passphrase": "correct horse battery"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			tools := recordingTools(t, root)
			run := runJob(t, credentialJob(t, false, credential), Options{WorkRoot: root})
			const want = "The credential holds a key passphrase but no SSH key. Add the key to the credential, or remove the passphrase from it"
			if run.result.Status != "failed" || run.result.ErrorMessage != want {
				t.Errorf("result = %+v, want failed with %q", run.result, want)
			}
			for _, tool := range []string{"ansible-galaxy", "ansible-playbook"} {
				if tools.read(t, tool+".env") != "" {
					t.Errorf("%s was started", tool)
				}
			}
		})
	}
}

// The key a protected one is unlocked into is another text than the stored one, and is masked as well.
func TestExecute_MasksTheUnlockedKey(t *testing.T) {
	stubs := newJobStubs(t)
	const printsKey = "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = --private-key ] && cat \"$2\" && echo printed; shift; done\n"
	for tool, script := range map[string]string{"ansible-playbook": printsKey, "ansible-galaxy": "#!/bin/sh\n"} {
		if err := os.WriteFile(filepath.Join(stubs.dir, tool), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
			t.Fatal(err)
		}
	}
	cp := credentialJob(t, false, map[string]any{
		"type": "ssh", "ssh_key": sshKey(t, newEd25519(t), "correct horse battery"), "ssh_key_passphrase": "correct horse battery",
	})
	if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	output := strings.Join(cp.outputs, "\n")
	if !strings.Contains(output, "printed") || !strings.Contains(output, "***") {
		t.Fatalf("the key file was not printed: %q", output)
	}
	// Two encodings of a key differ, so look for any line of one.
	if line := regexp.MustCompile(`[A-Za-z0-9+/=]{60,}`).FindString(output); line != "" {
		t.Errorf("the output holds the unlocked key: %q", output)
	}
}

func TestExecute_PassesTheCredentialsBecomeSettings(t *testing.T) {
	for _, become := range []bool{true, false} {
		t.Run(fmt.Sprintf("become enabled %v", become), func(t *testing.T) {
			root := t.TempDir()
			tools := recordingTools(t, root)
			cp := credentialJob(t, become, map[string]any{
				"type": "ssh", "become_user": "app", "become_method": "su", "become_password": "become-pass-1",
			})
			if run := runJob(t, cp, Options{WorkRoot: root}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			args := strings.Split(tools.read(t, "ansible-playbook.args"), "\n")
			if user, method := flagValue(args, "--become-user"), flagValue(args, "--become-method"); user != "app" || method != "su" {
				t.Errorf("arguments %q hold become user %q and method %q, want app and su", args, user, method)
			}
			if got := slices.Contains(args, "--become") || slices.Contains(args, "-b"); got != become {
				t.Errorf("become is switched on: %v, want %v, as the job says", got, become)
			}
			// A variable outranks a play's own keyword, so none may carry the credential's values. The switch
			// that turns the password prompt off (noPrompts) carries none.
			for _, seen := range []string{"ansible-playbook.args", "ansible-playbook.files", "ansible-playbook.env"} {
				if strings.Contains(strings.ToLower(strings.ReplaceAll(tools.read(t, seen), "ANSIBLE_BECOME_ASK_PASS=false", "")), "ansible_become") {
					t.Errorf("%s names an ansible_become variable that neither the inventory nor the job has", seen)
				}
			}
		})
	}

	t.Run("none", func(t *testing.T) {
		root := t.TempDir()
		tools := recordingTools(t, root)
		if run := runJob(t, credentialJob(t, true, map[string]any{"type": "ssh", "username": "deploy"}), Options{WorkRoot: root}); run.result.Status != "completed" {
			t.Fatalf("result = %+v, want completed", run.result)
		}
		if args := tools.read(t, "ansible-playbook.args"); strings.Contains(args, "--become-") {
			t.Errorf("a credential without become settings yields %q", args)
		}
	})
}

func TestExecute_BecomePasswordIsADefault(t *testing.T) {
	for _, become := range []bool{true, false} {
		t.Run(fmt.Sprintf("become enabled %v", become), func(t *testing.T) {
			root := t.TempDir()
			tools := recordingTools(t, root)
			cp := credentialJob(t, become, map[string]any{"type": "ssh", "become_password": "become-pass-1"})
			if run := runJob(t, cp, Options{WorkRoot: root}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			args := strings.Split(tools.read(t, "ansible-playbook.args"), "\n")
			file := flagValue(args, "--become-password-file")
			if !inSecretDir(root, file) {
				t.Fatalf("--become-password-file = %q in %q, want a file of the secret directory", file, args)
			}
			if modes := tools.read(t, "ansible-playbook.modes"); !strings.Contains(modes, "600 "+file) {
				t.Errorf("the password file is not 0600: %s", modes)
			}
			if !strings.Contains(tools.read(t, "ansible-playbook.files"), "become-pass-1") {
				t.Error("no file holds the become password")
			}
			for _, seen := range []string{"ansible-playbook.args", "ansible-playbook.files", "ansible-playbook.env"} {
				if strings.Contains(tools.read(t, seen), "ansible_become_pass") {
					t.Errorf("%s passes the become password as a variable", seen)
				}
			}
			if strings.Contains(strings.Join(args, " "), "become-pass-1") {
				t.Errorf("the arguments hold the become password: %q", args)
			}
			if _, err := os.Stat(file); !os.IsNotExist(err) {
				t.Errorf("the password file is still there after the job (%v)", err)
			}
		})
	}
}

func TestExecute_PassesTheCredentialsPort(t *testing.T) {
	for name, tc := range map[string]struct {
		credential map[string]any
		want       string
	}{
		"a port":  {map[string]any{"type": "ssh", "port": 2222}, "2222"},
		"port 22": {map[string]any{"type": "ssh", "port": 22}, "22"},
		"no port": {map[string]any{"type": "ssh"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			unsetEnv(t, "ANSIBLE_REMOTE_PORT")
			root := t.TempDir()
			tools := recordingTools(t, root)
			if run := runJob(t, credentialJob(t, false, tc.credential), Options{WorkRoot: root}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			got, count := envValue(strings.Split(tools.read(t, "ansible-playbook.env"), "\n"), "ANSIBLE_REMOTE_PORT")
			if got != tc.want || (tc.want == "") != (count == 0) {
				t.Errorf("ANSIBLE_REMOTE_PORT = %q (set %d times), want %q", got, count, tc.want)
			}
			if strings.Contains(tools.read(t, "ansible-playbook.files"), "ansible_port") {
				t.Error("the port is passed as a variable")
			}
		})
	}
}

func TestExecute_PassphraseNeverLeavesTheExecutor(t *testing.T) {
	for _, passphrase := range []string{"correct horse battery", "abc"} {
		t.Run(passphrase, func(t *testing.T) {
			root := t.TempDir()
			tools := recordingTools(t, root)
			cp := credentialJob(t, true, map[string]any{
				"type": "ssh", "ssh_key": sshKey(t, newEd25519(t), passphrase), "ssh_key_passphrase": passphrase, "become_password": "become-pass-1",
			})

			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout := os.Stdout
			os.Stdout = w
			logger.Init("")
			logged := make(chan string)
			go func() {
				text, _ := io.ReadAll(r)
				logged <- string(text)
			}()
			run := runJob(t, cp, Options{WorkRoot: root})
			os.Stdout = stdout
			logger.Init("")
			_ = w.Close()
			seen := map[string]string{"the executor's log": <-logged}

			if run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			for _, tool := range []string{"ansible-galaxy", "ansible-playbook"} {
				for _, record := range []string{"args", "env", "files"} {
					text := tools.read(t, tool+"."+record)
					if text == "" {
						t.Fatalf("%s recorded no %s: this test proves nothing without it", tool, record)
					}
					seen["the "+record+" of "+tool] = text
				}
			}
			if !strings.Contains(seen["the files of ansible-playbook"], "become-pass-1") || !strings.Contains(seen["the executor's log"], "ansible-playbook") {
				t.Fatal("the recorded files or log are not the job's: this test proves nothing without them")
			}
			seen["the output"] = strings.Join(cp.outputs, "\n")
			seen["the events"] = fmt.Sprintf("%+v", cp.recorded())
			seen["the completion"] = fmt.Sprint(cp.completion)
			// As a word of its own: three letters occur by chance inside a key, a digest or an id.
			word := regexp.MustCompile(`(^|[^A-Za-z0-9+/_-])` + regexp.QuoteMeta(passphrase) + `($|[^A-Za-z0-9+/_-])`)
			for where, text := range seen {
				if word.MatchString(text) {
					t.Errorf("%s hold the passphrase", where)
				}
			}
		})
	}
}

func TestExecute_CredentialLineOrder(t *testing.T) {
	const tail = " A play, a host or an inventory that sets its own keeps it.\n"
	for name, tc := range map[string]struct {
		credential map[string]any
		line       string
	}{
		"all three":      {map[string]any{"type": "ssh", "become_user": "app", "become_method": "su", "port": 2222}, "become user app, become method su, port 2222."},
		"only the user":  {map[string]any{"type": "ssh", "become_user": "app"}, "become user app."},
		"only the port":  {map[string]any{"type": "ssh", "port": 2222}, "port 2222."},
		"no default":     {map[string]any{"type": "ssh", "username": "deploy", "become_password": "become-pass-1"}, ""},
		"no credentials": {nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			recordingTools(t, root)
			cp := credentialJob(t, false, tc.credential)
			if tc.credential == nil {
				delete(cp.artifacts, "credential")
			}
			if run := runJob(t, cp, Options{WorkRoot: root}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			events := cp.recorded()
			if len(events) == 0 || !strings.Contains(events[0].Stdout, "0123456") {
				t.Fatalf("the first event is not the commit line: %+v", events)
			}
			if len(events) < 2 || events[1].Event != "ansible_cfg" {
				t.Fatalf("after the commit line come %+v, want the configuration's line", events[1:])
			}
			events = events[2:]
			if tc.line != "" {
				if len(events) == 0 || events[0].Stdout != "Defaults from the machine credential: "+tc.line+tail {
					t.Fatalf("after the configuration's line come %+v, want the line naming %q", events, tc.line)
				}
				events = events[1:]
			}
			if len(events) == 0 || !strings.HasPrefix(events[0].Event, "galaxy_") {
				t.Fatalf("then come %+v, want the Galaxy install's first event", events)
			}
			for _, ev := range events {
				if strings.Contains(ev.Stdout, "machine credential") {
					t.Errorf("another event names the credential's defaults: %+v", ev)
				}
			}
		})
	}
}

// A contract version this executor does not speak is refused before anything runs.
func TestExecute_RefusesAnUnknownContractVersion(t *testing.T) {
	stubs := newJobStubs(t)
	cp := &fakeControlPlane{artifacts: map[string]any{"playbook_path": "site.yml", "playbook_content": "- hosts: all\n", "contract_version": 99}}
	run := runJob(t, cp, Options{})

	if run.result.Status != "failed" || !strings.Contains(run.result.ErrorMessage, "artifacts") {
		t.Errorf("result = %+v, want failed refusing the artifacts", run.result)
	}
	if ran := stubs.read(t, "cwd"); ran != "" {
		t.Errorf("ansible-playbook ran in %q, want nothing run for an unknown contract", ran)
	}
	if !slices.ContainsFunc(cp.outputs, func(o string) bool { return strings.Contains(o, "job contract") }) {
		t.Errorf("outputs = %q, want the refusal written to the job's output (AC72)", cp.outputs)
	}
}

func TestRunAnsiblePlaybook_CachedSnapshot(t *testing.T) {
	stubs := newJobStubs(t)
	capturedAt := time.Date(2026, 10, 11, 8, 15, 0, 0, time.UTC)
	const commit = "0123456789abcdef0123456789abcdef01234567"
	cp := &fakeControlPlane{
		// No vcs object: for a cached playbook with a snapshot the API sends none.
		artifacts: map[string]any{
			"job_id":          "ignored",
			"playbook_path":   "site.yml",
			"project_id":      "7c1d5b0a-2f64-4c1e-9d3a-5e8f7a6b4c21",
			"playbook_source": map[string]any{"mode": "cached", "commit": commit, "captured_at": capturedAt, "size_bytes": 123},
		},
		snapshot: testSnapshot(t, map[string]string{"site.yml": "- hosts: all # from snapshot\n"}),
	}

	run := runJob(t, cp, Options{})

	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	repoDir := filepath.Join(run.workDir, "repo")
	if got, want := stubs.read(t, "playbook_path"), filepath.Join(repoDir, "site.yml"); got != want {
		t.Errorf("ansible-playbook ran %q, want the snapshot's playbook at %q", got, want)
	}
	if got := stubs.read(t, "playbook_content"); got != "- hosts: all # from snapshot" {
		t.Errorf("playbook content = %q, want the snapshot's file", got)
	}
	if got := stubs.read(t, "cwd"); got != repoDir {
		t.Errorf("ansible-playbook ran in %q, want %q", got, repoDir)
	}
	if log := stubs.read(t, "git.log"); log != "" {
		t.Errorf("git was invoked (%q), want no git at all for a cached run with a snapshot", log)
	}
	if cp.snapshotAuth != "Bearer "+testRunnerToken {
		t.Errorf("snapshot request Authorization = %q, want the job's token", cp.snapshotAuth)
	}

	events := cp.recorded()
	want := PlaybookSourceEvent(PlaybookSourceMessage(commit, &capturedAt))
	if len(events) != 2 || events[0] != want || events[1] != ansibleCfgEvent("ansible.cfg: none\n") {
		t.Errorf("events = %+v, want %+v and the configuration's line", events, want)
	}
	if _, err := os.Stat(run.workDir); !os.IsNotExist(err) {
		t.Errorf("the work directory outlived the job (stat error: %v)", err)
	}
}

// The executor never clones (#933, decision 18, AC68): a clone URL in the artifacts, which only an
// old API would send, is not followed, and a job without its snapshot fails rather than fetch its
// files from a VCS host. These cases asserted a clone before the sync work item captured every
// snapshot.
// A fresh-mode playbook is captured at the branch head for each launch and runs from that
// snapshot (#933, decision 18): the executor downloads it, never clones, and the banner says the
// commit was taken at launch rather than from an earlier sync.
func TestRunAnsiblePlaybook_FreshModeRunsTheSnapshotTakenAtLaunch(t *testing.T) {
	stubs := newJobStubs(t)
	capturedAt := time.Date(2026, 10, 26, 9, 0, 0, 0, time.UTC)
	const commit = "fedcba9876543210fedcba9876543210fedcba98"
	cp := &fakeControlPlane{
		artifacts: map[string]any{
			"job_id":          "ignored",
			"playbook_path":   "site.yml",
			"project_id":      "7c1d5b0a-2f64-4c1e-9d3a-5e8f7a6b4c21",
			"playbook_source": map[string]any{"mode": "fresh", "commit": commit, "captured_at": capturedAt, "size_bytes": 99},
		},
		snapshot: testSnapshot(t, map[string]string{"site.yml": "- hosts: all # captured at launch\n"}),
	}

	run := runJob(t, cp, Options{})

	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	if got := stubs.read(t, "playbook_content"); got != "- hosts: all # captured at launch" {
		t.Errorf("playbook content = %q, want the launch snapshot's file", got)
	}
	if log := stubs.read(t, "git.log"); log != "" {
		t.Errorf("git was invoked (%q), want no clone for a fresh-mode run", log)
	}
	events := cp.recorded()
	want := PlaybookSourceEvent(FreshSourceMessage(commit, &capturedAt))
	if len(events) != 2 || events[0] != want || events[1] != ansibleCfgEvent("ansible.cfg: none\n") {
		t.Errorf("events = %+v, want %+v and the configuration's line", events, want)
	}
	if strings.Contains(events[0].Stdout, "cached snapshot") {
		t.Errorf("a fresh-mode run announced a cached snapshot: %q", events[0].Stdout)
	}
}

func TestRunAnsiblePlaybook_NeverClones(t *testing.T) {
	vcsInfo := map[string]any{"repo_url": "https://example.test/acme/playbooks.git", "branch": "main", "repository": "acme/playbooks"}
	for name, artifacts := range map[string]map[string]any{
		"cached without a snapshot": {"playbook_path": "site.yml", "vcs": vcsInfo, "playbook_source": map[string]any{"mode": "cached"}},
		"fresh source mode":         {"playbook_path": "site.yml", "vcs": vcsInfo, "playbook_source": map[string]any{"mode": "fresh"}},
		"no playbook_source":        {"playbook_path": "site.yml", "vcs": vcsInfo},
	} {
		t.Run(name, func(t *testing.T) {
			stubs := newJobStubs(t)
			cp := &fakeControlPlane{artifacts: artifacts}
			run := runJob(t, cp, Options{})
			if run.result.Status != "failed" {
				t.Errorf("result = %+v, want failed without the playbook's snapshot", run.result)
			}
			if log := stubs.read(t, "git.log"); log != "" {
				t.Errorf("git invocations = %q, want none", log)
			}
		})
	}
}

func TestRunAnsiblePlaybook_SnapshotFailuresFailTheJob(t *testing.T) {
	capturedAt := time.Now().UTC()
	tests := []struct {
		name       string
		mutate     func(cp *fakeControlPlane)
		wantPrefix string
	}{
		{"snapshot endpoint answers 404", func(cp *fakeControlPlane) { cp.snapshotStatus = http.StatusNotFound }, "Failed to download playbook snapshot: "},
		{"snapshot is not a gzip tarball", func(cp *fakeControlPlane) { cp.snapshot = []byte("definitely not gzip") }, "Failed to extract playbook snapshot: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubs := newJobStubs(t)
			cp := &fakeControlPlane{
				artifacts: map[string]any{
					"playbook_path":   "site.yml",
					"playbook_source": map[string]any{"mode": "cached", "commit": "abc1234", "captured_at": capturedAt},
				},
			}
			tt.mutate(cp)

			run := runJob(t, cp, Options{})

			if run.result.Status != "failed" || !strings.HasPrefix(run.result.ErrorMessage, tt.wantPrefix) {
				t.Errorf("result = %+v, want failed with an error starting %q", run.result, tt.wantPrefix)
			}
			if ran := stubs.read(t, "cwd"); ran != "" {
				t.Errorf("ansible-playbook ran in %q, want it not to run without a playbook", ran)
			}
			if log := stubs.read(t, "git.log"); log != "" {
				t.Errorf("git was invoked (%q), want no fallback clone", log)
			}
			if events := cp.recorded(); len(events) != 0 {
				t.Errorf("events = %+v, want none when the snapshot could not be prepared", events)
			}
		})
	}
}

// roundTrip answers a request without a network, so a test can let minutes of retries pass at once.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The API answers 500 for a snapshot it cannot read from storage (#1616, AC-08). The executor asks for it
// until its time for the download is over, and then fails the job with the download's failure, not with
// the message that asks for a new run.
func TestExecute_SnapshotDownloadFailure(t *testing.T) {
	stubs := newJobStubs(t)
	cp := &fakeControlPlane{
		artifacts: map[string]any{
			"playbook_path":   "site.yml",
			"playbook_source": map[string]any{"mode": "cached", "commit": "abc1234", "captured_at": time.Now().UTC()},
		},
		snapshot:       testSnapshot(t, map[string]string{"site.yml": "- hosts: all\n"}),
		snapshotStatus: http.StatusInternalServerError,
	}
	transport := http.DefaultTransport
	http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		cp.ServeHTTP(rec, r)
		return rec.Result(), nil
	})
	t.Cleanup(func() { http.DefaultTransport = transport })

	synctest.Test(t, func(t *testing.T) {
		client := executor.NewClient("http://control.example.test", testRunnerToken, "runner-1")
		result := Execute(t.Context(), client, Job{ID: uuid.NewString()}, Options{WorkRoot: t.TempDir(), StatusInterval: time.Minute})
		const want = "Failed to download playbook snapshot: "
		if result.Status != "failed" || !strings.HasPrefix(result.ErrorMessage, want) || strings.Contains(result.ErrorMessage, runnercontract.PlaybookSnapshotRerun) {
			t.Errorf("result = %+v, want failed with an error starting %q", result, want)
		}
	})
	if cp.completion["status"] != "failed" || !strings.HasPrefix(fmt.Sprint(cp.completion["error_message"]), "Failed to download playbook snapshot: ") {
		t.Errorf("completion = %v, want failed with the download's failure", cp.completion)
	}
	if cp.snapshotRequests < 2 {
		t.Errorf("%d snapshot request(s), want the failure retried", cp.snapshotRequests)
	}
	if ran := stubs.read(t, "cwd"); ran != "" {
		t.Errorf("ansible-playbook ran in %q, want it not to run without a playbook", ran)
	}
}

// A cached run whose snapshot carries a requirements.yml: the executor installs it into the job's
// staging dirs through the shared helper, publishes it to the per-project cache, and hands
// ansible-playbook the staged and playbook-local dirs in front of whatever the host already
// resolves.
func TestRunAnsiblePlaybook_InstallsGalaxyRequirements(t *testing.T) {
	stubs := newJobStubs(t)
	galaxy := newGalaxyStub(t)
	t.Setenv("ANSIBLE_COLLECTIONS_PATH", "/opt/site/collections")
	t.Setenv("ANSIBLE_ROLES_PATH", "") // empty counts as unset
	t.Setenv("ANSIBLE_CONFIG", "")

	const projectID = "7c1d5b0a-2f64-4c1e-9d3a-5e8f7a6b4c21"
	capturedAt := time.Date(2026, 10, 11, 8, 15, 0, 0, time.UTC)
	cp := &fakeControlPlane{
		artifacts: map[string]any{
			"playbook_path":     "site.yml",
			"project_id":        projectID,
			"ansible_cfg":       "[galaxy]\n",
			"ansible_cfg_level": "organization",
			"stored_galaxy":     storedHub(),
			"playbook_source":   map[string]any{"mode": "cached", "commit": "abc1234", "captured_at": capturedAt},
		},
		snapshot: testSnapshot(t, map[string]string{
			"site.yml":         "- hosts: all\n",
			"requirements.yml": "---\ncollections: []\n",
		}),
	}
	run := runJob(t, cp, Options{})

	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	var names []string
	for _, ev := range cp.recorded() {
		names = append(names, ev.Event)
	}
	if got, want := strings.Join(names, ","), "playbook_source,ansible_cfg,galaxy_servers,galaxy_install,galaxy_install_complete"; got != want {
		t.Errorf("events = %s, want %s", got, want)
	}

	workDir := run.workDir
	env := strings.Split(stubs.read(t, "env"), "\n")
	// The launcher's home is every job's in this process, so a play gets one of its own, and no
	// plugin path under any home.
	home, _ := envValue(strings.Split(stubs.read(t, "full_env"), "\n"), "HOME")
	if home == "" || home == os.Getenv("HOME") {
		t.Errorf("ansible-playbook ran with HOME %q, want the job's own", home)
	}
	if got, _ := envValue(env, "ANSIBLE_HOME"); got != filepath.Join(home, ".ansible") {
		t.Errorf("ANSIBLE_HOME = %q, want it under the job's home %s", got, home)
	}
	if got, _ := envValue(env, "ANSIBLE_CALLBACK_PLUGINS"); strings.Contains(got, "~") {
		t.Errorf("ANSIBLE_CALLBACK_PLUGINS = %q names a home directory", got)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Errorf("the job's home %s outlived the job (%v)", home, err)
	}
	wantCollections := filepath.Join(workDir, "galaxy", "collections") + ":" + filepath.Join(workDir, "repo", "collections") + ":/opt/site/collections"
	if got, _ := envValue(env, "ANSIBLE_COLLECTIONS_PATH"); got != wantCollections {
		t.Errorf("ansible-playbook saw ANSIBLE_COLLECTIONS_PATH = %q, want %q", got, wantCollections)
	}
	wantRoles := filepath.Join(workDir, "galaxy", "roles") + ":" + filepath.Join(workDir, "repo", "roles") + ":/usr/share/ansible/roles:/etc/ansible/roles"
	if got, _ := envValue(env, "ANSIBLE_ROLES_PATH"); got != wantRoles {
		t.Errorf("ansible-playbook saw ANSIBLE_ROLES_PATH = %q, want %q", got, wantRoles)
	}

	// The install reads the configuration the play reads. The stored servers reach it in its
	// environment (TestExecute_StoredGalaxyServersReachTheInstall).
	playCfg, _ := envValue(env, "ANSIBLE_CONFIG")
	if got := galaxy.lines(t, "config.collection"); !slices.Equal(got, []string{playCfg}) || !inSecretDir(run.root, playCfg) {
		t.Errorf("ansible-galaxy saw ANSIBLE_CONFIG = %q, want the play's %q in the job's secret directory", got, playCfg)
	}

	// The job published nothing: this asserted a per-project warm cache entry before, a cache every
	// job of the project could write, which #933 D7 replaced with the organization's verified,
	// read-only cache (TestRunAnsiblePlaybook_GalaxyWritesNoCache asserts no job writes it).
	_ = projectID
}

// unsetEnv removes a variable for the duration of one test.
func unsetEnv(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		t.Setenv(name, "placeholder") // registers the restore of the original value
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("unsetting %s: %v", name, err)
		}
	}
}

// A repository with no requirements.yml gets no Galaxy staging, so the executor must leave the
// Ansible search paths alone: an environment variable beats ansible.cfg, and setting one would
// silently override a roles_path or collections_path the repository relies on.
func TestRunAnsiblePlaybook_NoGalaxyLeavesAnsiblePathsAlone(t *testing.T) {
	stubs := newJobStubs(t)
	newGalaxyStub(t)
	unsetEnv(t, "ANSIBLE_COLLECTIONS_PATH", "ANSIBLE_ROLES_PATH", "ANSIBLE_CONFIG")
	capturedAt := time.Now().UTC()
	cp := &fakeControlPlane{
		artifacts: map[string]any{
			"playbook_path":   "site.yml",
			"project_id":      "7c1d5b0a-2f64-4c1e-9d3a-5e8f7a6b4c21",
			"playbook_source": map[string]any{"mode": "cached", "commit": "abc1234", "captured_at": capturedAt},
		},
		snapshot: testSnapshot(t, map[string]string{
			"site.yml":    "- hosts: all\n",
			"ansible.cfg": "[defaults]\nroles_path = vendor/roles\n",
		}),
	}

	run := runJob(t, cp, Options{})

	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	env := strings.Split(stubs.read(t, "env"), "\n")
	for _, name := range []string{"ANSIBLE_ROLES_PATH", "ANSIBLE_COLLECTIONS_PATH"} {
		if value, count := envValue(env, name); count != 0 {
			t.Errorf("ansible-playbook saw %s=%q, want it unset so ansible.cfg stays in charge", name, value)
		}
	}
}

// When Galaxy did stage an install, the staged directories go in front of the paths the effective
// ansible.cfg configures, not in place of them.
func TestRunAnsiblePlaybook_GalaxyKeepsPathsFromAnsibleCfg(t *testing.T) {
	stubs := newJobStubs(t)
	newGalaxyStub(t)
	unsetEnv(t, "ANSIBLE_COLLECTIONS_PATH", "ANSIBLE_ROLES_PATH", "ANSIBLE_CONFIG")
	capturedAt := time.Now().UTC()
	cp := &fakeControlPlane{
		artifacts: map[string]any{
			"playbook_path":   "site.yml",
			"project_id":      "7c1d5b0a-2f64-4c1e-9d3a-5e8f7a6b4c21",
			"playbook_source": map[string]any{"mode": "cached", "commit": "abc1234", "captured_at": capturedAt},
		},
		snapshot: testSnapshot(t, map[string]string{
			"site.yml":         "- hosts: all\n",
			"requirements.yml": "---\ncollections: []\n",
			"ansible.cfg":      "[defaults]\nroles_path = vendor/roles:/opt/shared/roles\ncollections_path = vendor/collections\n",
		}),
	}

	run := runJob(t, cp, Options{})
	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}

	repo := filepath.Join(run.workDir, "repo")
	env := strings.Split(stubs.read(t, "env"), "\n")
	wantRoles := filepath.Join(run.workDir, "galaxy", "roles") + ":" + filepath.Join(repo, "roles") + ":" + filepath.Join(repo, "vendor", "roles") + ":/opt/shared/roles"
	if got, _ := envValue(env, "ANSIBLE_ROLES_PATH"); got != wantRoles {
		t.Errorf("ANSIBLE_ROLES_PATH = %q, want %q", got, wantRoles)
	}
	wantCollections := filepath.Join(run.workDir, "galaxy", "collections") + ":" + filepath.Join(repo, "collections") + ":" + filepath.Join(repo, "vendor", "collections")
	if got, _ := envValue(env, "ANSIBLE_COLLECTIONS_PATH"); got != wantCollections {
		t.Errorf("ANSIBLE_COLLECTIONS_PATH = %q, want %q", got, wantCollections)
	}
}

// Cancelling a job must reach the preparation steps too. A Galaxy install that hangs would
// otherwise hold the launcher's slot until it gave up on its own.
func TestRunAnsiblePlaybook_CancelledDuringGalaxyInstall(t *testing.T) {
	stubs := newJobStubs(t)
	newGalaxyStub(t).hang(t)

	capturedAt := time.Now().UTC()
	cp := &fakeControlPlane{
		jobStatus: "canceled",
		artifacts: map[string]any{
			"playbook_path":   "site.yml",
			"playbook_source": map[string]any{"mode": "cached", "commit": "abc1234", "captured_at": capturedAt},
		},
		snapshot: testSnapshot(t, map[string]string{"site.yml": "- hosts: all\n", "requirements.yml": "---\ncollections: []\n"}),
	}

	start := time.Now()
	run := runJob(t, cp, Options{})

	if run.result.Status != "canceled" {
		t.Errorf("result = %+v, want canceled", run.result)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Errorf("the cancelled job held the executor for %s, want the hung install stopped promptly", elapsed)
	}
	if ran := stubs.read(t, "cwd"); ran != "" {
		t.Errorf("ansible-playbook ran in %q, want a cancelled job not to reach the play", ran)
	}
	if cp.completion["status"] != "canceled" {
		t.Errorf("completion = %v, want canceled reported", cp.completion)
	}
}

// A job writes no cache: the launcher's copy of the organization's cache is read-only to it, and
// the install is staged in the job's own directory whatever its project. This test asserted that a
// job without a usable project id published nothing to the shared per-project cache; that cache is
// gone (#933, D7), so the assertion is now that no job writes the cache it is given.
func TestRunAnsiblePlaybook_GalaxyWritesNoCache(t *testing.T) {
	newJobStubs(t)
	newGalaxyStub(t)
	capturedAt := time.Now().UTC()
	for _, projectID := range []string{"", "../../etc", "7c1d5b0a-2f64-4c1e-9d3a-5e8f7a6b4c21"} {
		t.Run("project_id="+projectID, func(t *testing.T) {
			cp := &fakeControlPlane{
				artifacts: map[string]any{
					"playbook_path":   "site.yml",
					"project_id":      projectID,
					"playbook_source": map[string]any{"mode": "cached", "commit": "abc1234", "captured_at": capturedAt},
				},
				snapshot: testSnapshot(t, map[string]string{"site.yml": "- hosts: all\n", "requirements.yml": "---\ncollections: []\n"}),
			}
			cache := t.TempDir()

			if run := runJob(t, cp, Options{CacheDir: cache}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			entries, err := os.ReadDir(cache)
			if err != nil {
				t.Fatalf("reading cache dir: %v", err)
			}
			if len(entries) != 0 {
				t.Errorf("the job wrote %d entries into the cache it reads", len(entries))
			}
		})
	}
}

// A job whose container or pod is told to stop, which nobody canceled, fails with that reason.
func TestExecute_AnInterruptedJobIsNotCanceled(t *testing.T) {
	newJobStubs(t)
	galaxy := newGalaxyStub(t)
	galaxy.hang(t)
	capturedAt := time.Now().UTC()
	cp := &fakeControlPlane{
		artifacts: map[string]any{
			"playbook_path":   "site.yml",
			"playbook_source": map[string]any{"mode": "cached", "commit": "abc1234", "captured_at": capturedAt},
		},
		snapshot: testSnapshot(t, map[string]string{"site.yml": "- hosts: all\n", "requirements.yml": "---\ncollections: []\n"}),
	}
	client, _ := newTestClient(t, cp)
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	workRoot := t.TempDir()
	done := make(chan struct{})
	var res Result
	go func() {
		defer close(done)
		res = Execute(ctx, client, Job{ID: uuid.NewString()}, Options{WorkRoot: workRoot, StatusInterval: 50 * time.Millisecond})
	}()
	defer func() {
		stop()
		<-done
	}()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for len(galaxy.lines(t, "calls.log")) == 0 {
		select {
		case <-tick.C:
		case <-done:
			t.Fatalf("the executor returned %+v before starting Galaxy", res)
		case <-ctx.Done():
			t.Fatal("the Galaxy install did not start")
		}
	}
	stop()
	<-done
	if res.Status != "failed" || cp.completion["status"] != "failed" || !strings.Contains(fmt.Sprint(cp.completion["error_message"]), "interrupted") {
		t.Errorf("result %+v, completion %v; want a failure that says it was interrupted", res, cp.completion)
	}
}

// kerberosCacheStub is an ansible-playbook that records its ticket cache and leaves a file in it,
// then ends as the test asks: by itself, with a failure, or not until it is stopped.
const kerberosCacheStub = `#!/bin/sh
rec="$(dirname "$0")"
echo "$KRB5CCNAME" > "$rec/krb5ccname"
stat -c %a "${KRB5CCNAME#DIR:}" > "$rec/mode"
echo ticket > "${KRB5CCNAME#DIR:}/tkt" && touch "$rec/wrote"
if [ -f "$rec/fail" ]; then exit 2; fi
if [ -f "$rec/hang" ]; then exec sleep 60; fi
`

// Every job's play keeps its Kerberos tickets in a cache of its own in the job's secret directory,
// whatever cache the launcher or the image names, and the tickets are gone when the job has ended.
func TestPlayEnv_KerberosCache(t *testing.T) {
	t.Setenv("KRB5CCNAME", "FILE:/tmp/krb5cc_of_the_launcher")
	root := t.TempDir()
	seen := map[string]string{}
	for _, tc := range []struct{ marker, status string }{{"", "completed"}, {"fail", "failed"}, {"hang", "canceled"}} {
		t.Run(tc.status, func(t *testing.T) {
			stubs := newJobStubs(t)
			if err := os.WriteFile(filepath.Join(stubs.dir, "ansible-playbook"), []byte(kerberosCacheStub), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
				t.Fatalf("writing the stub: %v", err)
			}
			if tc.marker != "" {
				if err := os.WriteFile(filepath.Join(stubs.dir, tc.marker), nil, 0o600); err != nil {
					t.Fatalf("writing the stub's marker: %v", err)
				}
			}
			cp := &fakeControlPlane{artifacts: map[string]any{"playbook_path": "adhoc.yml", "playbook_content": "- hosts: all\n"}}
			if tc.status == "canceled" {
				// The job is canceled once its play has a ticket.
				go func() {
					for t.Context().Err() == nil {
						if _, err := os.Stat(filepath.Join(stubs.dir, "wrote")); err == nil {
							cp.mu.Lock()
							cp.jobStatus = "canceled"
							cp.mu.Unlock()
							return
						}
						time.Sleep(20 * time.Millisecond)
					}
				}()
			}

			run := runJob(t, cp, Options{WorkRoot: root})

			if run.result.Status != tc.status {
				t.Fatalf("result = %+v, want %s", run.result, tc.status)
			}
			name := stubs.read(t, "krb5ccname")
			dir, isDir := strings.CutPrefix(name, "DIR:")
			if !isDir || !inSecretDir(root, dir) {
				t.Fatalf("the play's KRB5CCNAME = %q, want a directory cache in the job's secret directory", name)
			}
			if mode := stubs.read(t, "mode"); mode != "700" {
				t.Errorf("the ticket cache has mode %s, want 700", mode)
			}
			if _, err := os.Stat(filepath.Join(stubs.dir, "wrote")); err != nil {
				t.Fatalf("the play could not write a ticket into its cache: %v", err)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the ticket cache %s is there after the job ended (%v)", dir, err)
			}
			if other, used := seen[dir]; used {
				t.Errorf("the %s and the %s job had the same ticket cache %s", other, tc.status, dir)
			}
			seen[dir] = tc.status
		})
	}
}

// A line too long for the API is replaced by a note, and the lines after it still arrive.
func TestStreamWriterBoundsALine(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req runnercontract.JobOutputRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		got = append(got, req.Output)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	w := &streamWriter{client: executor.NewClient(srv.URL, "tok", "r1"), jobID: "j", stream: "stdout"}
	for range 32 {
		_, _ = w.Write([]byte(strings.Repeat("x", 1<<20)))
	}
	_, _ = w.Write([]byte("\nnext\nlast"))
	w.flush()
	if len(got) != 3 || !strings.Contains(got[0], "omitted") || got[1] != "next\n" || got[2] != "last" {
		t.Errorf("sent %d lines, the first %.80q; want a note, next and last", len(got), got)
	}
}

func TestStreamWriterFitsTheEncodedOutputBody(t *testing.T) {
	var mu sync.Mutex
	var got []string
	var rejected int
	client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var req runnercontract.JobOutputRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
			rejected++
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		got = append(got, req.Output)
		w.WriteHeader(http.StatusOK)
	}))
	w := &streamWriter{client: client, jobID: testJobID, stream: "stdout"}
	event := `{"_event":"v2_runner_on_ok","hosts":{"localhost":{"action":"debug","msg":"` + strings.Repeat("<", 1<<20) + `"}}}` + "\n"
	_, _ = io.WriteString(w, event)
	// Every backslash needs another byte in the request, even with HTML escaping disabled.
	_, _ = io.WriteString(w, strings.Repeat(`\`, 3<<20)+"\n")
	_, _ = io.WriteString(w, "next\n")
	mu.Lock()
	defer mu.Unlock()
	if rejected != 0 {
		t.Errorf("the API rejected %d output requests with HTTP 413", rejected)
	}
	if len(got) != 3 || got[0] != event || !strings.Contains(got[1], "omitted") || got[2] != "next\n" {
		t.Errorf("received %d lines, want the original task result, an omission notice and the next line", len(got))
	}
}

// limitStub is an ansible-playbook that ends as the test asks: with a failure, or not until it is
// stopped.
const limitStub = `#!/bin/sh
rec="$(dirname "$0")"
if [ -f "$rec/hang" ]; then echo started; exec sleep 60; fi
if [ -f "$rec/succeed" ]; then echo one; echo two; exit 0; fi
printf 'fatal: the task failed'
exit 2
`

// The executor's own timer runs from the start of the play. When it ends the play, the completion says
// so with the flag and phase the API classifies by (#1618, D2, AC-03); a play that fails and a job that
// was canceled carry neither. What counts is what ended the play, not how long its output then takes
// to reach the API.
func TestExecute_ReportsAPlayTimeout(t *testing.T) {
	for _, c := range []struct {
		name, jobStatus string
		hang            bool
		seconds         int
		outputDelay     time.Duration
		status          string
		timedOut        bool
	}{
		{"the play runs past the limit", "", true, 2, 0, "failed", true},
		{"the play runs past the limit and its output is slow", "", true, 1, 1500 * time.Millisecond, "failed", true},
		{"the play fails within it", "", false, 30, 0, "failed", false},
		{"the play fails within it and its output is slow", "", false, 1, 1500 * time.Millisecond, "failed", false},
		{"the job is canceled", "canceled", true, 30, 0, "canceled", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubs := newJobStubs(t)
			if err := os.WriteFile(filepath.Join(stubs.dir, "ansible-playbook"), []byte(limitStub), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
				t.Fatal(err)
			}
			if c.hang {
				if err := os.WriteFile(filepath.Join(stubs.dir, "hang"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cp := &fakeControlPlane{jobStatus: c.jobStatus, outputDelay: c.outputDelay, artifacts: map[string]any{
				"playbook_path": "site.yml", "playbook_content": "- hosts: all\n", "job_config": map[string]any{"timeout_seconds": c.seconds},
			}}
			runJob(t, cp, Options{})
			wantPhase := any(nil)
			if c.timedOut {
				wantPhase = "play"
			}
			if got := cp.completion; got["status"] != c.status || (got["timed_out"] == true) != c.timedOut || got["timeout_phase"] != wantPhase {
				t.Errorf("completion = %v, want %s with timed_out %t and phase %v", got, c.status, c.timedOut, wantPhase)
			}
		})
	}
}

// A play that succeeded within the limit is a successful job, also when the end of its output did not
// reach the API before the wait for it was cut off.
func TestExecute_ASlowOutputDoesNotFailAPlay(t *testing.T) {
	stubs := newJobStubs(t)
	if err := os.WriteFile(filepath.Join(stubs.dir, "ansible-playbook"), []byte(limitStub), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stubs.dir, "succeed"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The stub's line is held past the 1 second limit and the 10 seconds the executor then waits, but
	// the client gives a line up after 10 seconds, so two lines are needed to outlast both.
	cp := &fakeControlPlane{outputDelay: 6 * time.Second, artifacts: map[string]any{
		"playbook_path": "site.yml", "playbook_content": "- hosts: all\n", "job_config": map[string]any{"timeout_seconds": 1},
	}}
	runJob(t, cp, Options{})
	if got := cp.completion; got["status"] != "completed" || got["timed_out"] == true {
		t.Errorf("completion = %v, want completed", got)
	}
}

// vaultPlaybookStub stands in for ansible-playbook. It records its arguments, one per NUL-ended record,
// and for each vault the mode of the password file it is handed and whether that file holds the password
// expected for the label. It compares digests, so no password is written outside the file under test.
const vaultPlaybookStub = `#!/bin/sh
rec="$(dirname "$0")"
printf '%s\0' "$@" > "$rec/argv"
check() { # label file expected-digest
  want="$(cat "$rec/expected/$3")"
  got="$(sha256sum < "$2" | cut -d' ' -f1)"
  if [ "$got" = "$want" ]; then match=match; else match=differs; fi
  echo "$1|$(stat -c %a "$2")|$match|$2" >> "$rec/vaults"
}
n=0
for a in "$@"; do
  case "$a" in
    --vault-id=*) v="${a#--vault-id=}"; check "${v%%@*}" "${v#*@}" "$n"; n=$((n+1)) ;;
  esac
done
if [ -n "$ANSIBLE_VAULT_PASSWORD_FILE" ]; then check "" "$ANSIBLE_VAULT_PASSWORD_FILE" unlabelled; fi
`

// Each labelled vault reaches the play as one --vault-id=<label>@<file> argument, so a label that starts
// with a dash is not read as an option (#1284, D1).
func TestExecute_PassesOneVaultIDPerLabel(t *testing.T) {
	stubs := newJobStubs(t)
	if err := os.WriteFile(filepath.Join(stubs.dir, "ansible-playbook"), []byte(vaultPlaybookStub), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatal(err)
	}
	// The expected passwords' digests, in the order the stub meets the vaults.
	if err := os.Mkdir(filepath.Join(stubs.dir, "expected"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, password := range map[string]string{"0": "prod-password", "1": "dev-password", "unlabelled": "plain-password"} {
		digest := sha256.Sum256([]byte(password))
		if err := os.WriteFile(filepath.Join(stubs.dir, "expected", name), []byte(hex.EncodeToString(digest[:])), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cp := &fakeControlPlane{artifacts: map[string]any{
		"playbook_path":    "site.yml",
		"playbook_content": "- hosts: all\n",
		"vaults": []map[string]any{
			{"vault_id": "prod", "password": "prod-password"},
			{"vault_id": "-dev", "password": "dev-password"},
			{"password": "plain-password"},
		},
	}}

	run := runJob(t, cp, Options{})

	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	var labels []string
	for argument := range strings.SplitSeq(stubs.read(t, "argv"), "\x00") {
		if value, ok := strings.CutPrefix(argument, "--vault-id="); ok {
			label, _, _ := strings.Cut(value, "@")
			labels = append(labels, label)
		} else if strings.HasPrefix(argument, "--vault-id") {
			t.Errorf("argument %q passes a label apart from its option", argument)
		}
	}
	if want := []string{"prod", "-dev"}; !slices.Equal(labels, want) {
		t.Errorf("the --vault-id= arguments name the labels %q, want %q", labels, want)
	}
	var seen []string
	for line := range strings.SplitSeq(stubs.read(t, "vaults"), "\n") {
		fields := strings.SplitN(line, "|", 4)
		if len(fields) != 4 {
			t.Fatalf("the stub recorded %q", line)
		}
		seen = append(seen, strings.Join(fields[:3], " "))
		if !inSecretDir(run.root, fields[3]) {
			t.Errorf("%s is not in the job's secret directory", fields[3])
		}
		if _, err := os.Stat(fields[3]); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s outlived the job (stat error %v)", fields[3], err)
		}
	}
	if want := []string{"prod 600 match", "-dev 600 match", " 600 match"}; !slices.Equal(seen, want) {
		t.Errorf("the play was handed the vaults %q, want %q", seen, want)
	}
}

// An ad hoc command arrives with its generated playbook inline and no snapshot. Its dry run is the wire
// type adhoc_check, which adds --check to that playbook's run; diff mode adds -D to either (#1400,
// AC-01, AC-03).
func TestExecute_AdHocCheckModeAddsTheFlag(t *testing.T) {
	const play = "- hosts: all\n  tasks:\n    - name: ad hoc\n      action: !unsafe \"ping\"\n"
	for _, c := range []struct {
		jobType     string
		diff, check bool
	}{
		{"adhoc", false, false},
		{"adhoc", true, false},
		{"adhoc_check", false, true},
		{"adhoc_check", true, true},
	} {
		t.Run(fmt.Sprintf("%s with diff mode %t", c.jobType, c.diff), func(t *testing.T) {
			stubs := newJobStubs(t)
			cp := &fakeControlPlane{artifacts: map[string]any{
				"playbook_path": "adhoc.yml", "playbook_content": play,
				"job_config": map[string]any{"job_type": c.jobType, "forks": 5, "diff_mode": c.diff},
			}}
			if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			if got := stubs.read(t, "playbook_content"); got != strings.TrimRight(play, "\n") {
				t.Errorf("the play run is %q, want the generated one", got)
			}
			args := strings.Fields(stubs.read(t, "args"))
			if got := slices.Contains(args, "--check"); got != c.check {
				t.Errorf("args %q carry --check: %t, want %t", args, got, c.check)
			}
			if got := slices.Contains(args, "-D"); got != c.diff {
				t.Errorf("args %q carry -D: %t, want %t", args, got, c.diff)
			}
		})
	}
}

// requireAnsiblePlaybook skips a test that needs the real ansible-playbook on a host without it. The
// job image's run sets REQUIRE_ANSIBLE_GALAXY, where a missing program fails.
func requireAnsiblePlaybook(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		if os.Getenv("REQUIRE_ANSIBLE_GALAXY") != "" {
			t.Fatalf("finding ansible-playbook: %v", err)
		}
		t.Skip("needs ansible-playbook on PATH; run this test binary in the Ansible job image")
	}
}

// publishingJob is a job that runs tasks, YAML at the indentation of a play's task list, on localhost.
func publishingJob(t *testing.T, tasks string) *fakeControlPlane {
	t.Helper()
	return publishingJobWith(t, map[string]any{}, tasks)
}

// publishingJobWith is publishingJob for a job whose artifacts also have members.
func publishingJobWith(t *testing.T, members map[string]any, tasks string) *fakeControlPlane {
	t.Helper()
	members["inventory_content"] = `{"all": {"hosts": {"localhost": {"ansible_connection": "local"}}}}`
	return nestedPlaybookJob(t, members, map[string]string{"playbooks/x/site.yml": "- hosts: localhost\n  gather_facts: false\n  tasks:\n" + tasks})
}

// reportedArtifacts are the members of the completion that report what the play published, as sent.
func reportedArtifacts(t *testing.T, cp *fakeControlPlane) (artifacts string, dropped int) {
	t.Helper()
	var body struct {
		Artifacts        json.RawMessage `json:"artifacts"`
		ArtifactsDropped int             `json:"artifacts_dropped"`
	}
	if err := json.Unmarshal(cp.completionBody, &body); err != nil {
		t.Fatalf("reading the completion %q: %v", cp.completionBody, err)
	}
	return string(body.Artifacts), body.ArtifactsDropped
}

// setStatsResult is the result a line of the output reports for a set_stats task on localhost, nil for any
// other line.
func setStatsResult(line string) map[string]json.RawMessage {
	var event struct {
		Event string                                `json:"_event"`
		Hosts map[string]map[string]json.RawMessage `json:"hosts"`
	}
	if json.Unmarshal([]byte(line), &event) != nil || event.Event != "v2_runner_on_ok" || !strings.Contains(string(event.Hosts["localhost"]["action"]), "set_stats") {
		return nil
	}
	return event.Hosts["localhost"]
}

// TestExecute_CollectsSetStats runs the real set_stats: the completion carries what Ansible aggregated
// for the run, and publishing puts nothing into the job's events.
func TestExecute_CollectsSetStats(t *testing.T) {
	t.Parallel()
	requireAnsiblePlaybook(t)
	const published = "PUBLISHED-4711"
	const publish = `    - ansible.builtin.set_stats: {data: {n: 1}}
    - ansible.builtin.set_stats: {data: {n: 2}, aggregate: true}
    - ansible.builtin.set_stats: {data: {big: 9007199254740993, nested: {a: [1, {b: true}]}, text: "` + published + `"}}
    - ansible.builtin.set_stats: {per_host: true, data: {mine: only}}
`
	const want = `{"big":9007199254740993,"n":3,"nested":{"a":[1,{"b":true}]},"text":"` + published + `"}`
	const marked = `    - ansible.builtin.set_stats: {data: {_ansible_no_log: true, token: "` + published + `"}}
`
	for _, tt := range []struct {
		name, tasks, status, want string
		// tellers is how many lines may hold the published text: the result of the task that published it.
		tellers int
	}{
		{"what Ansible aggregated", publish, "completed", want, 1},
		{"a play that fails after publishing", publish + "    - ansible.builtin.fail: {}\n", "failed", want, 1},
		{"a play that publishes nothing", "    - ansible.builtin.debug: {msg: hello}\n", "completed", "", 0},
		{"marked as not to be logged", marked, "completed", `{"_ansible_no_log":true,"token":"` + published + `"}`, 0},
		{
			"marked, in a loop",
			"    - ansible.builtin.set_stats: {data: {_ansible_no_log: true, token: \"{{ item }}\"}, aggregate: false}\n      loop: [" + published + "]\n",
			"completed", `{"_ansible_no_log":true,"token":"` + published + `"}`, 0,
		},
		{
			// A play of its own shares the environment, and its publication is not the job's.
			"a play inside the play",
			`    - ansible.builtin.copy: {dest: "{{ playbook_dir }}/inner.yml", content: "[{hosts: localhost, gather_facts: false, tasks: [{ansible.builtin.set_stats: {data: {inner: 1}}}]}]"}
    - ansible.builtin.command: {cmd: "ansible-playbook -i localhost, -c local {{ playbook_dir }}/inner.yml"}
`,
			"completed", "", 0,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cp := publishingJob(t, tt.tasks)
			if run := runJob(t, cp, Options{}); run.result.Status != tt.status {
				t.Fatalf("result = %+v, want %s; output:\n%s", run.result, tt.status, strings.Join(cp.outputs, "\n"))
			}
			if got, dropped := reportedArtifacts(t, cp); got != tt.want || dropped != 0 {
				t.Errorf("completion reports artifacts %s and %d dropped bytes, want %s and none", got, dropped, tt.want)
			}
			tellers, recaps, results := 0, 0, 0
			for _, line := range cp.outputs {
				if result := setStatsResult(line); result != nil && strings.HasPrefix(tt.name, "marked") {
					results++
					for name := range result {
						if !slices.Contains([]string{"action", "changed", "failed", "skipped"}, name) {
							t.Errorf("the event of the marked task holds %q of its result: %s", name, line)
						}
					}
				}
				if strings.Contains(line, published) {
					tellers++
				}
				if strings.Contains(line, `"_event":"v2_playbook_on_stats"`) && strings.HasPrefix(line, "{") {
					recaps++
					if !strings.Contains(line, `"custom_stats":{},"global_custom_stats":{}`) {
						t.Errorf("the statistics event holds published data: %s", line)
					}
				}
			}
			if tellers != tt.tellers {
				t.Errorf("%d output lines hold the published text, want %d", tellers, tt.tellers)
			}
			if recaps == 0 {
				t.Error("the job reported no statistics event, so this proves nothing")
			}
			if strings.HasPrefix(tt.name, "marked") && results == 0 {
				t.Error("the job reported no event of the marked task, so this proves nothing")
			}
			if events := fmt.Sprint(cp.recorded()); strings.Contains(events, published) {
				t.Errorf("the executor's own events hold the published text: %s", events)
			}
		})
	}
}

// TestExecute_ArtifactsWithAKnownSecret is a play that publishes a sensitive variable of its job again
// and does not mark it: the completion marks it, with every value as the play wrote it.
func TestExecute_ArtifactsWithAKnownSecret(t *testing.T) {
	t.Parallel()
	requireAnsiblePlaybook(t)
	const secret = "KNOWN_SECRET_4711"
	publish := func(data string) string {
		return "    - ansible.builtin.set_stats: {data: " + data + "}\n      no_log: true\n"
	}
	for _, tt := range []struct{ name, tasks, want string }{
		{"as a value", publish(`{token: "{{ api_token }}", build: 17}`), `{"_ansible_no_log":true,"build":17,"token":"` + secret + `"}`},
		{"inside a nested value", publish(`{a: [{b: "Bearer {{ api_token }}"}]}`), `{"_ansible_no_log":true,"a":[{"b":"Bearer ` + secret + `"}]}`},
		{"as a number", publish(`{pin: "{{ [pin | int] }}"}`), `{"_ansible_no_log":true,"pin":[90210417]}`}, // in a list, as Ansible before 2.19 makes a lone number text
		{"with the marker off", publish(`{_ansible_no_log: false, token: "{{ api_token }}"}`), `{"_ansible_no_log":true,"token":"` + secret + `"}`},
		{"a secret as the marker", publish(`{_ansible_no_log: "{{ api_token }}", build: 17}`), `{"_ansible_no_log":true,"build":17}`},
		{"a secret inside the marker", publish(`{_ansible_no_log: {a: ["{{ api_token }}"]}, build: 17}`), `{"_ansible_no_log":true,"build":17}`},
		{"in one of two publications", publish(`{token: "{{ api_token }}"}`) + publish("{build: 17}"), `{"_ansible_no_log":true,"build":17,"token":"` + secret + `"}`},
		{"a short one", publish(`{code: "{{ code }}"}`), `{"_ansible_no_log":true,"code":"q7"}`},
		{"a short one inside a text", publish(`{a: "code {{ code }}"}`), `{"_ansible_no_log":true,"a":"code q7"}`},
		{"a yes or no", publish(`{flag: "{{ enabled }}"}`), `{"_ansible_no_log":true,"flag":true}`},
		{"no secret", publish("{build: 17}"), `{"build":17}`},
		{"no secret, with the marker off", publish("{_ansible_no_log: false, build: 17}"), `{"build":17}`},
		{"a yes or no as the marker, off", publish(`{_ansible_no_log: "{{ off }}", build: 17}`), `{"build":17}`},
		{"the marker off alone", publish("{_ansible_no_log: false}"), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cp := publishingJobWith(t, map[string]any{
				"extra_vars":        map[string]any{"api_token": secret, "pin": "90210417", "code": "q7", "enabled": true, "off": false},
				"secret_extra_vars": []string{"api_token", "pin", "code", "enabled", "off"},
			}, tt.tasks)
			if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed; output:\n%s", run.result, strings.Join(cp.outputs, "\n"))
			}
			if got, dropped := reportedArtifacts(t, cp); got != tt.want || dropped != 0 {
				t.Errorf("completion reports artifacts %s and %d dropped bytes, want %s and none", got, dropped, tt.want)
			}
			if output := strings.Join(cp.outputs, "\n"); strings.Contains(output, secret) {
				t.Errorf("the output holds the secret: %s", output)
			}
		})
	}
}

// TestExecute_ArtifactsWithASecretName is a play that publishes under a name that holds a sensitive value
// of its job. No name is stored sealed, so the completion leaves out that member and keeps the others.
func TestExecute_ArtifactsWithASecretName(t *testing.T) {
	t.Parallel()
	requireAnsiblePlaybook(t)
	const secret = "KNOWN_SECRET_4711"
	for _, tt := range []struct {
		name, data, want string
		partial          bool // a member is left out
	}{
		{"the name", `"{{ {api_token: 1} }}"`, "", true},
		{"part of the name", `"{{ {'for_' ~ api_token ~ 'x': 1, 'build': 17} }}"`, `{"build":17}`, true},
		{"marked by the play", `"{{ {'_ansible_no_log': true, api_token: 1, 'build': 17} }}"`, `{"_ansible_no_log":true,"build":17}`, true},
		{"nothing left but the marker", `"{{ {'_ansible_no_log': true, api_token: 1} }}"`, "", true},
		{"a nested name", `{a: "{{ {api_token: 1} }}", build: 17}`, `{"build":17}`, true},
		{"beside a secret value", `"{{ {api_token: 1, 'token': api_token} }}"`, `{"_ansible_no_log":true,"token":"` + secret + `"}`, true},
		{"a secret value under its name", `{a: "{{ {api_token: api_token} }}", build: 17}`, `{"build":17}`, true},
		{"a short secret", `"{{ {'user_' ~ code: 1, 'build': 17} }}"`, `{"build":17}`, true},
		{"a short secret inside a word", `"{{ {'build' ~ code: 1, 'build': 17} }}"`, `{"build":17}`, true},
		{"one digit inside a nested name", `{hash: {sha1: abc}, build: 17}`, `{"build":17}`, true},
		{"a yes or no inside a word", `{construed: 17, build: 17}`, `{"build":17}`, true},
		{"the marker off", `"{{ {'_ansible_no_log': false, api_token: 1, 'build': 17} }}"`, `{"build":17}`, true},
		{"nothing left but the marker off", `"{{ {'_ansible_no_log': false, api_token: 1} }}"`, "", true},
		{"no secret", `{build: 17, port: {b: 2}}`, `{"build":17,"port":{"b":2}}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cp := publishingJobWith(t, map[string]any{
				"extra_vars":        map[string]any{"api_token": secret, "code": "q7", "digit": "1", "enabled": true},
				"secret_extra_vars": []string{"api_token", "code", "digit", "enabled"},
			}, "    - ansible.builtin.set_stats: {data: "+tt.data+"}\n      no_log: true\n")
			if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed; output:\n%s", run.result, strings.Join(cp.outputs, "\n"))
			}
			wantDropped := 0
			if tt.partial {
				wantDropped = runnercontract.ArtifactsSecretName
			}
			if artifacts, dropped := reportedArtifacts(t, cp); artifacts != tt.want || dropped != wantDropped {
				t.Errorf("completion reports artifacts %s and %d dropped bytes, want %s and %d", artifacts, dropped, tt.want, wantDropped)
			}
			reported := string(cp.completionBody) + strings.Join(cp.outputs, "\n") + fmt.Sprint(cp.recorded())
			if strings.Contains(strings.ReplaceAll(reported, `"token":"`+secret+`"`, ""), secret) || strings.Contains(reported, "user_q7") || strings.Contains(reported, "buildq7") {
				t.Errorf("the job reports a secret name: %s", reported)
			}
		})
	}
	// The marker's own name is Stackweaver's, whatever a secret of the job is.
	t.Run("a secret that is part of the marker", func(t *testing.T) {
		cp := publishingJobWith(t, map[string]any{"extra_vars": map[string]any{"level": "log"}, "secret_extra_vars": []string{"level"}},
			"    - ansible.builtin.set_stats: {data: {_ansible_no_log: true, n: 1}}\n")
		runJob(t, cp, Options{})
		if got, dropped := reportedArtifacts(t, cp); got != `{"_ansible_no_log":true,"n":1}` || dropped != 0 {
			t.Errorf("completion reports artifacts %s and %d dropped bytes, want the publication", got, dropped)
		}
	})
}

// callbackResults puts a program before the real ansible-playbook that keeps a copy of its output, and
// returns what reads the results the output callback told in it.
func callbackResults(t *testing.T) func() []string {
	t.Helper()
	real, err := exec.LookPath("ansible-playbook")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	output := filepath.Join(dir, "output")
	script := "#!/bin/bash\nset -o pipefail\n'" + real + "' \"$@\" | tee -a '" + output + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "ansible-playbook"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the program must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() (results []string) {
		t.Helper()
		raw, err := os.ReadFile(output) //nolint:gosec // G304: the test's own file
		if err != nil {
			t.Fatalf("reading the play's output: %v", err)
		}
		for line := range strings.Lines(string(raw)) {
			if result, told := artifactsResult(strings.TrimSpace(line)); told {
				results = append(results, result)
			}
		}
		return results
	}
}

// TestExecute_ArtifactsNotWritten is a callback that cannot store what the play published. It says so
// itself, and a play that published nothing needs no file.
func TestExecute_ArtifactsNotWritten(t *testing.T) {
	requireAnsiblePlaybook(t)
	const publish = "    - ansible.builtin.set_stats: {data: {n: 1}}\n"
	place := func(script string) string {
		return `    - ansible.builtin.shell: {cmd: "rm -f \"{{ inventory_dir }}/artifacts.json\"; ` + script + `"}` + "\n"
	}
	full, directory := place(`ln -s /dev/full \"{{ inventory_dir }}/artifacts.json\"`), place(`mkdir \"{{ inventory_dir }}/artifacts.json\"`)
	for _, tt := range []struct {
		name, tasks string
		dropped     int
		told        []string // what the callback itself says, before the executor makes anything of it
	}{
		{"a full disk", publish + full, runnercontract.ArtifactsSizeUnknown, []string{"failed"}},
		{"a file that can be neither opened nor removed", publish + directory, runnercontract.ArtifactsSizeUnknown, []string{"failed"}},
		{"nothing published, a full disk", full, 0, nil},
		{"nothing published, no file possible", directory, 0, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			told := callbackResults(t)
			cp := publishingJob(t, tt.tasks)
			if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed; output:\n%s", run.result, strings.Join(cp.outputs, "\n"))
			}
			if artifacts, dropped := reportedArtifacts(t, cp); artifacts != "" || dropped != tt.dropped {
				t.Errorf("completion reports artifacts %q and %d dropped bytes, want none and %d", artifacts, dropped, tt.dropped)
			}
			if got := told(); !slices.Equal(got, tt.told) {
				t.Errorf("the callback says %q, want %q", got, tt.told)
			}
			output := strings.Join(cp.outputs, "\n")
			if !strings.Contains(output, `"_event":"v2_playbook_on_stats"`) {
				t.Error("the play reported no recap")
			}
			if strings.Contains(output, artifactsEvent) {
				t.Errorf("the output holds what the callback tells the executor: %s", output)
			}
		})
	}
}

// TestExecute_ArtifactsWritten counts what the callback writes: a text whose characters are few and whose
// encoding is over what the executor reads is not written at all.
func TestExecute_ArtifactsWritten(t *testing.T) {
	requireAnsiblePlaybook(t)
	for _, tt := range []struct {
		name, data string
		kept       bool
	}{
		{"six bytes a character", `{blob: "{{ '\u0001' * 100000 }}"}`, false},
		{"long numbers", `{list: "{{ [10 ** 4000] * 1000 }}"}`, false},
		{"a small one", `{n: 1}`, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			count := filepath.Join(t.TempDir(), "count")
			cp := publishingJob(t, "    - ansible.builtin.set_stats: {data: "+tt.data+"}\n      no_log: true\n"+
				`    - ansible.builtin.shell: {cmd: "rm -f \"{{ inventory_dir }}/artifacts.json\"; mkfifo \"{{ inventory_dir }}/artifacts.json\"; (timeout 60 cat \"{{ inventory_dir }}/artifacts.json\" | wc -c > `+count+`.part; mv `+count+`.part `+count+`) > /dev/null 2>&1 &"}`+"\n")
			if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed; output:\n%s", run.result, strings.Join(cp.outputs, "\n"))
			}
			if tt.kept {
				var raw []byte
				for range 100 {
					if raw, _ = os.ReadFile(count); len(raw) > 0 { //nolint:gosec // G304: the test's own file
						break
					}
					time.Sleep(50 * time.Millisecond)
				}
				if got := strings.TrimSpace(string(raw)); got != "7" {
					t.Errorf("the callback wrote %q bytes, want 7, so the other cases prove nothing", got)
				}
				return
			}
			// The reader still waits for a writer, or has read nothing.
			if raw, err := os.ReadFile(count); err == nil && strings.TrimSpace(string(raw)) != "0" { //nolint:gosec // G304: the test's own file
				t.Errorf("the callback wrote %s bytes, want none", raw)
			}
			if artifacts, dropped := reportedArtifacts(t, cp); artifacts != "" || dropped != runnercontract.MaxArtifactsFileBytes+1 {
				t.Errorf("completion reports %d bytes of artifacts and %d dropped, want a size over what is read", len(artifacts), dropped)
			}
		})
	}
}

// TestExecute_ArtifactLimits is what a play publishes beyond the limits: the completion says how large
// it was and does not carry it, and the job ends as it would have.
func TestExecute_ArtifactLimits(t *testing.T) {
	requireAnsiblePlaybook(t)
	nested := func(lists int) string { // in an object, which is one level more
		return "    - ansible.builtin.set_stats: {data: {deep: " + strings.Repeat("[", lists) + "1" + strings.Repeat("]", lists) + "}}\n"
	}
	for _, tt := range []struct {
		name, tasks string
		kept        bool
	}{
		{"70 KiB", "    - ansible.builtin.set_stats: {data: {blob: \"{{ 'x' * 71680 }}\"}}\n", false},
		{"20 MB in one value", "    - ansible.builtin.set_stats: {data: {blob: \"{{ 'x' * 20000000 }}\"}}\n", false},
		{"a hundred thousand values", "    - ansible.builtin.set_stats: {data: {list: \"{{ range(100000) | list }}\"}}\n", false},
		{"nested 16 deep", nested(15), true},
		{"nested 17 deep", nested(16), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cp := publishingJob(t, tt.tasks)
			if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed; output:\n%s", run.result, strings.Join(cp.outputs, "\n"))
			}
			artifacts, dropped := reportedArtifacts(t, cp)
			if tt.kept != (artifacts != "") || tt.kept != (dropped == 0) {
				t.Errorf("completion reports %d bytes of artifacts and %d dropped, want kept %t", len(artifacts), dropped, tt.kept)
			}
			if dropped > runnercontract.MaxArtifactsFileBytes+1 {
				t.Errorf("completion reports %d dropped bytes, more than the executor reads", dropped)
			}
		})
	}
	// The end of the output can be lost, and the callback's result with it. What it wrote is still there.
	for _, tt := range []struct {
		name, script, want string
		dropped            int
	}{
		{"a file", `printf '{"_ansible_no_log":"x","n":1}' > "$STACKWEAVER_ARTIFACTS_FILE"`, `{"_ansible_no_log":true,"n":1}`, 0},
		{"half a file", `printf '{"a":' > "$STACKWEAVER_ARTIFACTS_FILE"`, "", 5},
		{"an empty file", `: > "$STACKWEAVER_ARTIFACTS_FILE"`, "", runnercontract.ArtifactsSizeUnknown},
		{"a huge file", `head -c 20000000 /dev/zero > "$STACKWEAVER_ARTIFACTS_FILE"`, "", runnercontract.MaxArtifactsFileBytes + 1},
		{"no file", `:`, "", 0},
	} {
		t.Run("without a result, "+tt.name, func(t *testing.T) {
			newJobStubs(t).appendToPlay(t, tt.script)
			cp := &fakeControlPlane{artifacts: map[string]any{"playbook_path": "site.yml", "playbook_content": "- hosts: all\n"}}
			if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			if artifacts, dropped := reportedArtifacts(t, cp); artifacts != tt.want || dropped != tt.dropped {
				t.Errorf("completion reports artifacts %q and %d dropped bytes, want %q and %d", artifacts, dropped, tt.want, tt.dropped)
			}
		})
	}
	// What no play can make the callback write: the file is only as trusted as the play beside it.
	for name, script := range map[string]string{
		"an array":       `printf '[1]' > "$STACKWEAVER_ARTIFACTS_FILE"`,
		"no JSON":        `printf '{"a":' > "$STACKWEAVER_ARTIFACTS_FILE"`,
		"a huge file":    `head -c 20000000 /dev/zero > "$STACKWEAVER_ARTIFACTS_FILE"`,
		"another's file": `printf '{"a":1}' > "$STACKWEAVER_ARTIFACTS_FILE.other"; ln -sf "$STACKWEAVER_ARTIFACTS_FILE.other" "$STACKWEAVER_ARTIFACTS_FILE"`,
		"a pipe":         `rm "$STACKWEAVER_ARTIFACTS_FILE"; mkfifo "$STACKWEAVER_ARTIFACTS_FILE"`,
		"no file":        `rm "$STACKWEAVER_ARTIFACTS_FILE"`,
	} {
		t.Run(name, func(t *testing.T) {
			newJobStubs(t).appendToPlay(t, script+"\necho '{\"_event\":\""+artifactsEvent+"\",\"result\":\"stored\"}'")
			cp := &fakeControlPlane{artifacts: map[string]any{"playbook_path": "site.yml", "playbook_content": "- hosts: all\n"}}
			if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v, want completed", run.result)
			}
			if artifacts, dropped := reportedArtifacts(t, cp); artifacts != "" || dropped <= 0 {
				t.Errorf("completion reports artifacts %q and %d dropped bytes, want none and a size", artifacts, dropped)
			}
		})
	}
}

// A job whose inventory Ansible cannot parse fails before any task runs, with Ansible's message,
// instead of warning and running against no hosts (#1274, D5, AC-09). The setting is the one the
// sync executor sets for ansible-inventory, and neither the executor's environment nor a tool
// variable can turn it back off: the last value of a duplicated key is the one os/exec keeps.
func TestPlayEnvFailsOnAnUnparsedInventory(t *testing.T) {
	t.Setenv("ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED", "false")
	for name, toolEnv := range map[string][]string{
		"no tool variables":            nil,
		"a tool variable turns it off": {"ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED=false"},
	} {
		t.Run(name, func(t *testing.T) {
			stage := testStage(t, t.TempDir())
			stage.tool = toolEnv
			env, _, msg := playEnv(t.Context(), &runnercontract.AnsibleArtifacts{}, stage, "", cfgSettings{})
			if msg != "" {
				t.Fatal(msg)
			}
			if got := envLookup(env, "ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED"); got != "true" {
				t.Errorf("ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED = %q, want true", got)
			}
			if got := envLookup(env, "ANSIBLE_INVENTORY_ENABLED"); got != "yaml" {
				t.Errorf("ANSIBLE_INVENTORY_ENABLED = %q, want yaml", got)
			}
		})
	}
}

// A job's inventory is the JSON the platform writes, and Ansible reads it as that alone, whatever readers the
// repository's ansible.cfg turns on. An ansible-playbook that a task starts keeps every reader for its own
// inventory.
func TestExecute_ReadsTheJobsInventoryAsJSON(t *testing.T) {
	requireAnsiblePlaybook(t)
	slice := func(more string) string {
		return `{"all":{"children":{"web":null}},"web":{"hosts":{"web-1":{"ansible_connection":"local","rack":"rack-of-web-1"` + more + `}}}}`
	}
	const debug = "    - ansible.builtin.debug: {msg: \"ran on {{ inventory_hostname }}\"}\n"
	const inner = `    - ansible.builtin.copy: {dest: "{{ playbook_dir }}/hosts.ini", content: "[g]\nfrom-ini ansible_connection=local\n"}
    - ansible.builtin.copy: {dest: "{{ playbook_dir }}/inner.yml", content: "[{hosts: g, gather_facts: false, tasks: [{ansible.builtin.debug: {msg: 'inner {{ '{{' }} inventory_hostname }}'}}]}]"}
    - ansible.builtin.command: {cmd: "ansible-playbook -i {{ playbook_dir }}/hosts.ini -i {{ playbook_dir }}/missing {{ playbook_dir }}/inner.yml"}
`
	number := strings.Repeat("1", 4301) // one digit more than Python reads
	for name, tc := range map[string]struct{ cfg, inventory, tasks, want string }{
		"an ansible.cfg without the YAML reader": {"[inventory]\nenable_plugins = host_list, script, auto, ini\n", slice(""), debug, "ran on web-1"},
		"an ansible.cfg with a cloud plugin":     {"[inventory]\nenable_plugins = amazon.aws.aws_ec2\n", slice(""), debug, "ran on web-1"},
		"an inventory Ansible cannot read":       {"", slice(`,"deep":` + strings.Repeat(`{"a":`, 1500) + "1" + strings.Repeat("}", 1500)), debug, ""},
		"a number Ansible cannot read":           {"", slice(`,"n":` + number), debug, ""},
		"such a number over several lines":       {"", strings.ReplaceAll(slice(`,"n":`+number), ",", ",\n"), debug, ""},
		"a play that starts Ansible itself":      {"", slice(""), inner, "inner from-ini"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"playbooks/x/site.yml": "- hosts: all\n  gather_facts: false\n  tasks:\n" + tc.tasks}
			if tc.cfg != "" {
				files["ansible.cfg"] = tc.cfg
			}
			cp := nestedPlaybookJob(t, map[string]any{"inventory_content": tc.inventory}, files)
			run := runJob(t, cp, Options{})
			output := strings.Join(cp.outputs, "\n")
			if stopped := run.result.Status == "failed" && strings.Contains(output+run.result.ErrorMessage, "failed to parse inventory"); stopped != (tc.want == "") {
				t.Errorf("result = %+v, want a failure with Ansible's message only for an inventory it cannot read", run.result)
			}
			if !strings.Contains(output, tc.want) || (tc.want == "" && strings.Contains(output, "ran on ")) {
				t.Errorf("want %q in the output, and no task when it is empty:\n%.900s", tc.want, output)
			}
			if strings.Contains(output, "rack-of-web-1") {
				t.Errorf("want only what the tasks print in the output:\n%.900s", output)
			}
		})
	}
}

// An event names a host by a name a host can have: at most 253 characters, no line break and no brace.
func TestExecute_EventsNameHosts(t *testing.T) {
	requireAnsiblePlaybook(t)
	for name, host := range map[string]string{
		"too long": strings.Repeat("h", 254), "a brace": "h{1}", "a line break": "h\n1", "a usual name": "web_1.example-2",
	} {
		t.Run(name, func(t *testing.T) {
			// The task fails on its host, so that its result has a message.
			tasks, err := json.Marshal([]any{
				map[string]any{"hosts": "localhost", "gather_facts": false, "tasks": []any{map[string]any{
					"ansible.builtin.add_host": map[string]any{"name": "{{ item }}", "groups": "added", "ansible_connection": "local"}, "no_log": true,
					"loop": []string{"{{ added }}", "{{ added }}{"},
				}}},
				map[string]any{"hosts": "added", "gather_facts": false, "tasks": []any{map[string]any{
					"ansible.builtin.fail": map[string]any{"msg": "on {{ inventory_hostname }}"},
				}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			cp := nestedPlaybookJob(t, map[string]any{
				"inventory_content": `{"all":{"hosts":{"localhost":{"ansible_connection":"local"}}}}`, "extra_vars": map[string]any{"added": host},
			}, map[string]string{"playbooks/x/site.yml": string(tasks)})
			run := runJob(t, cp, Options{})
			quoted, _ := json.Marshal(host)
			named, replaced := 0, 0
			var recap struct {
				Stats map[string]struct {
					Failures int `json:"failures"`
				} `json:"stats"`
			}
			for _, line := range cp.outputs {
				if strings.Contains(line, `"_event":"v2_runner_on_failed"`) || strings.Contains(line, `"_event":"v2_playbook_on_stats"`) {
					named += strings.Count(line, string(quoted)+":")
					replaced += strings.Count(line, `"(invalid host name `)
					if name != "a usual name" && strings.Contains(line, strings.Trim(string(quoted), `"`)) {
						t.Errorf("want only names a host can have in the event: %.400s", line)
					}
				}
			}
			// The recap counts each host, the added one and its neighbor, whose name always holds a brace.
			if err := json.Unmarshal([]byte(run.result.Recap), &recap); err != nil || len(recap.Stats) != 3 {
				t.Errorf("the recap counts %d hosts (%v), want 3", len(recap.Stats), err)
			}
			wantNamed, wantReplaced := 0, 4
			if name == "a usual name" {
				wantNamed, wantReplaced = 2, 2
			}
			if named != wantNamed || replaced != wantReplaced {
				t.Errorf("the failures and the recap name the host %d times and replace a name %d times, want %d and %d", named, replaced, wantNamed, wantReplaced)
			}
		})
	}
}

func TestExecute_WritesExtraVarsNumbersAsSent(t *testing.T) {
	stubs := newJobStubs(t)
	stubs.appendToPlay(t, `
for arg in "$@"; do
	case "$arg" in
		@*) cat "${arg#@}" > "$rec/extra_vars.json";;
	esac
done
`)
	const extraVars = `{"nested":{"values":[9007199254740993,1.0,0.1234567890123456789,1.230e-5,"9007199254740993",null,true]}}`
	cp := &fakeControlPlane{artifacts: map[string]any{
		"playbook_path":    "adhoc.yml",
		"playbook_content": "- hosts: all\n  tasks: []\n",
		"job_config":       map[string]any{"job_type": "adhoc"},
		"extra_vars":       json.RawMessage(extraVars),
	}}
	if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	if got := stubs.raw(t, "extra_vars.json"); got != extraVars {
		t.Errorf("extra_vars.json = %s, want %s", got, extraVars)
	}
}
