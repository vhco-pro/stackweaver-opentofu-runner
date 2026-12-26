// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The sync executor's clone holds the connection's credential in memory only (#933, D2, decision
// 18, AC68): a minted token and a Generic Git long-lived token reach git through a one-shot
// GIT_ASKPASS helper, and an SSH deploy key through GIT_SSH_COMMAND on a memory-backed file with
// the pinned host key. The credential is in no argument list, no environment and no file of the
// job's filesystem.

package syncexec

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/cgi" //nolint:gosec // G504: the test serves git over HTTP on this host only
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// envFakeSSH turns the test binary into a stand-in ssh that records what it was given.
const envFakeSSH = "SYNCEXEC_TEST_FAKE_SSH"

func TestMain(m *testing.M) {
	if IsAskpass() {
		os.Exit(AskpassMain(os.Args[1:]))
	}
	if out := os.Getenv(envFakeSSH); out != "" {
		os.Exit(fakeSSH(out, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// sshRecord is what the stand-in ssh saw.
type sshRecord struct {
	Args       []string `json:"args"`
	Key        string   `json:"key"`
	KnownHosts string   `json:"known_hosts"`
}

func fakeSSH(out string, args []string) int {
	rec := sshRecord{Args: args}
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-i" && i+1 < len(args):
			data, _ := os.ReadFile(args[i+1]) //nolint:gosec // G703: the stand-in ssh reads what it was handed
			rec.Key = string(data)
		case args[i] == "-o" && i+1 < len(args) && strings.HasPrefix(args[i+1], "UserKnownHostsFile="):
			data, _ := os.ReadFile(strings.TrimPrefix(args[i+1], "UserKnownHostsFile=")) //nolint:gosec // G703: as above
			rec.KnownHosts = string(data)
		}
	}
	raw, _ := json.Marshal(rec)       //nolint:errchkjson // a struct of strings
	_ = os.WriteFile(out, raw, 0o600) //nolint:gosec // G703: the test names the file
	return 255
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...) //nolint:gosec,noctx // G204: the test runs git on its own repository
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t", "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// gitServer serves a bare repository over HTTPS behind basic authentication, as a VCS host does.
func gitServer(t *testing.T, user, token string) (url, caFile, commit string) {
	t.Helper()
	url, caFile, commit, _ = gitServerAt(t, user, token)
	return url, caFile, commit
}

// gitServerAt is gitServer that also returns the directory it serves from: root/work is the
// repository the first commit was made in and root/repo.git the bare repository served, so a test
// can push more history after the server is up.
func gitServerAt(t *testing.T, user, token string) (url, caFile, commit, root string) {
	t.Helper()
	root = t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o750); err != nil {
		t.Fatal(err)
	}
	gitIn(t, work, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(work, "site.yml"), []byte("- hosts: all\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, work, "add", "site.yml")
	gitIn(t, work, "commit", "-q", "-m", "first")
	gitIn(t, root, "clone", "-q", "--bare", work, "repo.git")
	head, err := exec.Command("git", "-C", work, "rev-parse", "HEAD").Output() //nolint:gosec,noctx // G204: as above
	if err != nil {
		t.Fatal(err)
	}
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	backend := &cgi.Handler{Path: gitPath, Args: []string{"http-backend"}, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != user || p != token {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	caFile = filepath.Join(root, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL + "/repo.git", caFile, strings.TrimSpace(string(head)), root
}

// noFileHolds fails when any file under dir contains secret.
func noFileHolds(t *testing.T, dir, secret string) {
	t.Helper()
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !info.Mode().IsRegular() {
			return nil
		}
		if data, err := os.ReadFile(path); err == nil && bytes.Contains(data, []byte(secret)) { //nolint:gosec // G304: a walk of the test's own directory
			t.Errorf("%s holds the credential", path)
		}
		return nil
	})
}

func newTestCloner(t *testing.T, secretDir string, env ...string) (*cloner, *[][]string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The clone passes ssh none of its environment, so the stand-in is told on its command line.
	ssh := exe
	for _, kv := range env {
		if strings.HasPrefix(kv, envFakeSSH+"=") {
			ssh = kv + " " + exe
		}
	}
	var seen [][]string
	c := &cloner{
		askpass: exe, ssh: ssh, secretDir: secretDir,
		env: append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}, env...),
		observe: func(args, env []string) {
			seen = append(seen, args, env)
		},
	}
	return c, &seen
}

func TestClone_TokenThroughOneShotAskpass(t *testing.T) {
	for name, user := range map[string]string{
		"a minted installation token":    "x-access-token",
		"a Generic Git long-lived token": "deploy-bot",
	} {
		t.Run(name, func(t *testing.T) {
			const token = "tok-9f8e7d6c5b4a39281706" //nolint:gosec // G101: a test value
			url, ca, commit := gitServer(t, user, token)
			work, secrets := t.TempDir(), t.TempDir()
			c, seen := newTestCloner(t, secrets, "GIT_SSL_CAINFO="+ca)

			var log bytes.Buffer
			got, err := c.clone(t.Context(), &runnercontract.CloneSource{URL: url, Branch: "main", Username: user, Token: token}, filepath.Join(work, "repo"), &log)
			if err != nil {
				t.Fatalf("clone: %v\n%s", err, log.String())
			}
			if got != commit {
				t.Errorf("clone resolved %s, want %s", got, commit)
			}
			for _, list := range *seen {
				if slices.ContainsFunc(list, func(s string) bool { return strings.Contains(s, token) }) {
					t.Errorf("the token is in an argument list or the environment: %v", list)
				}
			}
			noFileHolds(t, work, token)
			noFileHolds(t, secrets, token)
			if _, err := os.Stat(filepath.Join(work, "repo", "site.yml")); err != nil {
				t.Errorf("the clone has no site.yml: %v", err)
			}

			// The server is not open: a wrong token is refused.
			if _, err := c.clone(t.Context(), &runnercontract.CloneSource{URL: url, Branch: "main", Username: user, Token: "wrong"}, filepath.Join(work, "again"), &log); err == nil {
				t.Error("a clone with a wrong token succeeded")
			}
		})
	}
}

func TestClone_SSHKeyOnAMemoryFileWithAPinnedHostKey(t *testing.T) {
	const key = "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret-deploy-key-material\n-----END OPENSSH PRIVATE KEY-----"
	const knownHosts = "git.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePinnedHostKey\n"
	work, secrets := t.TempDir(), t.TempDir()
	record := filepath.Join(t.TempDir(), "ssh.json")
	c, seen := newTestCloner(t, secrets, envFakeSSH+"="+record)

	_, err := c.clone(t.Context(), &runnercontract.CloneSource{URL: "git@git.example.test:acme/playbooks.git", Branch: "main", SSHPrivateKey: key, KnownHosts: knownHosts}, filepath.Join(work, "repo"), &bytes.Buffer{})
	if err == nil {
		t.Fatal("the clone through the stand-in ssh succeeded")
	}
	raw, readErr := os.ReadFile(record) //nolint:gosec // G304: the test's own record
	if readErr != nil {
		t.Fatalf("ssh was not run: %v (clone error %v)", readErr, err)
	}
	var rec sshRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(rec.Key) != key || rec.KnownHosts != knownHosts {
		t.Errorf("ssh read key %q and known hosts %q, want the connection's", rec.Key, rec.KnownHosts)
	}
	if !slices.Contains(rec.Args, "StrictHostKeyChecking=yes") || slices.Contains(rec.Args, "StrictHostKeyChecking=no") {
		t.Errorf("ssh ran with %v, want the host key pinned", rec.Args)
	}
	for _, list := range append(*seen, rec.Args) {
		if slices.ContainsFunc(list, func(s string) bool { return strings.Contains(s, "secret-deploy-key-material") }) {
			t.Errorf("the key is in an argument list or the environment: %v", list)
		}
	}
	noFileHolds(t, work, "secret-deploy-key-material")
	noFileHolds(t, secrets, "secret-deploy-key-material")

	// Without the pinned host key there is no clone at all.
	if _, err := c.clone(t.Context(), &runnercontract.CloneSource{URL: "git@git.example.test:acme/playbooks.git", SSHPrivateKey: key}, filepath.Join(work, "x"), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "pinned host key") {
		t.Errorf("an SSH clone without a pinned host key = %v, want it refused", err)
	}
}

func TestClone_RefusesURLsAndBranchesGitWouldParseAsOptions(t *testing.T) {
	c, _ := newTestCloner(t, t.TempDir())
	for _, src := range []runnercontract.CloneSource{
		{URL: "https://oauth2:tok@gitlab.com/acme/repo.git"}, //nolint:gosec // G101: a refused test value
		{URL: "--upload-pack=touch /tmp/x"},
		{URL: "https://gitlab.com/acme/repo.git", Branch: "--upload-pack=evil"},
		{URL: "ext::sh -c touch% /tmp/pwned"},
	} {
		if _, err := c.clone(t.Context(), &src, filepath.Join(t.TempDir(), "r"), &bytes.Buffer{}); err == nil {
			t.Errorf("cloned %+v", src)
		}
	}
}

// gitHost is a VCS host of the tests: smart HTTPS Git for several repositories, which records every
// request it gets and the credential it carried.
type gitHost struct {
	t      *testing.T
	root   string
	addr   string // host:port
	caFile string

	mu        sync.Mutex
	log       []gitRequest
	tokens    map[string]string // repository to the token it takes, user x-access-token; absent is public
	redirects map[string]string // repository to the base URL its requests are redirected to
	hangs     map[string]bool   // repositories whose requests get no answer until git gives up
}

// gitRequest is one request a gitHost got.
type gitRequest struct {
	Repo   string // org/name, without .git
	User   string
	Token  string
	Header http.Header
}

const gitHostUser = "x-access-token"

func newGitHost(t *testing.T) *gitHost {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	h := &gitHost{t: t, root: t.TempDir(), tokens: map[string]string{}, redirects: map[string]string{}, hangs: map[string]bool{}}
	backend := &cgi.Handler{Path: gitPath, Args: []string{"http-backend"}, Env: []string{"GIT_PROJECT_ROOT=" + filepath.Join(h.root, "served"), "GIT_HTTP_EXPORT_ALL=1"}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		repo := strings.TrimPrefix(r.URL.Path, "/")
		for _, suffix := range []string{"/info/refs", "/git-upload-pack", "/HEAD", ".git"} {
			repo = strings.TrimSuffix(repo, suffix)
		}
		user, token, _ := r.BasicAuth()
		h.mu.Lock()
		h.log = append(h.log, gitRequest{Repo: repo, User: user, Token: token, Header: r.Header.Clone()})
		want, private := h.tokens[repo]
		redirect, hang := h.redirects[repo], h.hangs[repo]
		h.mu.Unlock()
		if hang {
			<-r.Context().Done()
			return
		}
		if redirect != "" {
			http.Redirect(w, r, redirect+r.URL.RequestURI(), http.StatusMovedPermanently) //nolint:gosec // G710: a redirect to the test's own second server
			return
		}
		if private && (user != gitHostUser || token != want) {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	h.addr = srv.Listener.Addr().String()
	h.caFile = filepath.Join(h.root, "ca.pem")
	if err := os.WriteFile(h.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

// url is the HTTPS address of the repository org/name.
func (h *gitHost) url(repo string) string { return "https://" + h.addr + "/" + repo + ".git" }

func (h *gitHost) workDir(repo string) string { return filepath.Join(h.root, "work", repo) }

// git runs git in the work directory of a repository and returns its output.
func (h *gitHost) git(repo string, args ...string) string {
	h.t.Helper()
	cmd := exec.Command("git", args...) //nolint:gosec,noctx // G204: the test runs git on its own repository
	cmd.Dir = h.workDir(repo)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + h.root, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		h.t.Fatalf("git %v in %s: %v\n%s", args, repo, err, out)
	}
	return strings.TrimSpace(string(out))
}

// commit writes files to the repository, making it when it does not exist, records gitlinks (path to
// commit) in it, serves the result on its main branch and returns the commit.
func (h *gitHost) commit(repo string, files, gitlinks map[string]string) string {
	h.t.Helper()
	work, served := h.workDir(repo), filepath.Join(h.root, "served", repo+".git")
	if _, err := os.Stat(work); err != nil {
		for _, dir := range []string{work, filepath.Dir(served)} {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				h.t.Fatal(err)
			}
		}
		h.git(repo, "init", "-q", "-b", "main")
		h.git(repo, "init", "-q", "--bare", "-b", "main", served)
	}
	for name, content := range files {
		path := filepath.Join(work, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			h.t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			h.t.Fatal(err)
		}
		h.git(repo, "add", "-f", "--", name)
	}
	for path, commit := range gitlinks {
		h.git(repo, "update-index", "--add", "--cacheinfo", "160000,"+commit+","+path)
	}
	h.git(repo, "commit", "-q", "--allow-empty", "-m", "change")
	h.git(repo, "push", "-q", served, "HEAD:main")
	return h.git(repo, "rev-parse", "HEAD")
}

// linkGitmodules commits a symbolic link to target as the repository's .gitmodules. Git refuses to add
// one, so the tree is written as someone who means harm would write it.
func (h *gitHost) linkGitmodules(repo, target string) {
	h.t.Helper()
	list := filepath.Join(h.workDir(repo), ".git", "link")
	if err := os.WriteFile(list, []byte(target), 0o600); err != nil {
		h.t.Fatal(err)
	}
	blob := h.git(repo, "hash-object", "-w", list)
	tree := h.git(repo, "ls-tree", "HEAD") + "\n120000 blob " + blob + "\t.gitmodules\n"
	cmd := exec.Command("git", "mktree") //nolint:noctx // the test runs git on its own repository
	cmd.Dir, cmd.Stdin = h.workDir(repo), strings.NewReader(tree)
	id, err := cmd.Output()
	if err != nil {
		h.t.Fatal(err)
	}
	commit := h.git(repo, "commit-tree", "-p", "HEAD", "-m", "link", strings.TrimSpace(string(id)))
	h.git(repo, "push", "-q", filepath.Join(h.root, "served", repo+".git"), commit+":main")
}

// serveAlso serves the repository repo under a second path too, given without the .git suffix that
// requests are told apart by.
func (h *gitHost) serveAlso(repo, path string) {
	h.t.Helper()
	if err := os.Symlink(filepath.Join(h.root, "served", repo+".git"), filepath.Join(h.root, "served", path)); err != nil && !errors.Is(err, os.ErrExist) {
		h.t.Fatal(err)
	}
}

// requests returns what the host was asked so far, of one repository or, for "", of all.
func (h *gitHost) requests(repo string) []gitRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	var found []gitRequest
	for _, r := range h.log {
		if repo == "" || r.Repo == repo {
			found = append(found, r)
		}
	}
	return found
}

// lfsPointer is a Git LFS pointer file.
const lfsPointer = "version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 12345\n"

// ambientGit configures Git in the process environment and its home as a hostile or careless machine
// would, and returns the variables a launcher could pass on and the file a hook would write.
func ambientGit(t *testing.T, a, b *gitHost) (env []string, hooked string) {
	t.Helper()
	home, hooks := t.TempDir(), t.TempDir()
	hooked = filepath.Join(t.TempDir(), "hooked")
	write := func(path, content string, mode os.FileMode) {
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(hooks, "post-checkout"), "#!/bin/sh\ntouch '"+hooked+"'\n", 0o700)
	write(filepath.Join(home, ".gitconfig"), `[url "https://`+b.addr+`/"]
	insteadOf = https://`+a.addr+`/
[credential]
	helper = "!f() { echo username=`+gitHostUser+`; echo password=ambient-token; }; f"
[core]
	hooksPath = `+hooks+`
[filter "lfs"]
	smudge = sed s/^/rewritten/
	clean = cat
	required = true
`, 0o600)
	write(filepath.Join(home, ".netrc"), "machine 127.0.0.1 login "+gitHostUser+" password ambient-token\n", 0o600)
	for name, value := range map[string]string{ //nolint:gosec // G101: test values
		"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, "xdg"),
		"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.extraHeader", "GIT_CONFIG_VALUE_0": "X-Ambient: ambient-header",
		"GIT_TEMPLATE_DIR": home, "SSH_ASKPASS": "/bin/false", "STACKWEAVER_RUN_ENV_PASSTHROUGH": "GIT_CONFIG_COUNT",
	} {
		t.Setenv(name, value)
	}
	return os.Environ(), hooked
}

// assertAmbientUnused fails when a request carried something ambientGit configured, or when its hook ran.
func assertAmbientUnused(t *testing.T, a, b *gitHost, hooked string) {
	t.Helper()
	if got := b.requests(""); len(got) != 0 {
		t.Errorf("the host of the URL rewrite got %d requests, want none", len(got))
	}
	for _, r := range a.requests("") {
		if r.Token == "ambient-token" || r.Header.Get("X-Ambient") != "" {
			t.Errorf("a request for %s carried the machine's credential or header: %+v", r.Repo, r)
		}
	}
	if _, err := os.Stat(hooked); err == nil {
		t.Error("the machine's post-checkout hook ran")
	}
}

func TestSubmodules_ClosedGitConfiguration(t *testing.T) {
	a, b := newGitHost(t), newGitHost(t)
	files := map[string]string{"site.yml": "- hosts: all\n", ".gitattributes": "*.bin filter=lfs\n", "big.bin": lfsPointer}
	want := a.commit("org/main", files, nil)
	b.commit("org/main", files, nil)
	a.tokens["org/main"] = "parent-token"
	env, hooked := ambientGit(t, a, b)
	c, _ := newTestCloner(t, t.TempDir(), append(env, "GIT_SSL_CAINFO="+a.caFile)...)

	repo := filepath.Join(t.TempDir(), "repo")
	var log bytes.Buffer
	got, err := c.clone(t.Context(), &runnercontract.CloneSource{URL: a.url("org/main"), Branch: "main", Username: gitHostUser, Token: "parent-token"}, repo, &log)
	if err != nil {
		t.Fatalf("clone: %v\n%s", err, log.String())
	}
	if got != want {
		t.Errorf("clone resolved %s, want %s", got, want)
	}
	assertAmbientUnused(t, a, b, hooked)
	if data, err := os.ReadFile(filepath.Join(repo, "big.bin")); err != nil || string(data) != lfsPointer { //nolint:gosec // G304: the test's own clone
		t.Errorf("the pointer file reads %q (%v), want it unchanged", data, err)
	}

	// Without a credential of its own the clone fails; the machine's is not tried.
	if _, err := c.clone(t.Context(), &runnercontract.CloneSource{URL: a.url("org/main"), Branch: "main"}, filepath.Join(t.TempDir(), "again"), &log); err == nil {
		t.Error("a clone without a token succeeded on a private repository")
	}
	assertAmbientUnused(t, a, b, hooked)
}
