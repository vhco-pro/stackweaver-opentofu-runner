// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

const parentToken = "parent-token"

// captureAPI is the API of one work item: its artifacts, its token route for submodules and what the
// executor delivered.
type captureAPI struct {
	arts runnercontract.WorkItemArtifacts
	// grants are the tokens the token route issues, by repository; it refuses every other.
	grants map[string]string
	// root is the directory the capture makes its own in. Beside it is outside, which belongs to someone
	// else.
	root, outside string
	// stopped, when set, says whether the work item was canceled.
	stopped func() bool

	mu       sync.Mutex
	asked    []string // repositories a token was asked for
	output   strings.Builder
	snapshot []byte
	manifest *runnercontract.CaptureManifest // of the upload
	complete runnercontract.JobCompleteRequest
}

func (f *captureAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.HasSuffix(r.URL.Path, "/artifacts"):
		_ = json.NewEncoder(w).Encode(f.arts) //nolint:gosec,errchkjson // G117: a test credential
	case strings.HasSuffix(r.URL.Path, "/status"):
		status := "running"
		if f.stopped != nil && f.stopped() {
			status = "canceled"
		}
		_, _ = fmt.Fprintf(w, `{"status":%q}`, status)
	case strings.HasSuffix(r.URL.Path, "/output"):
		var req runnercontract.JobOutputRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.output.WriteString(req.Output)
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	case r.URL.Path == "/api/v2/runner/work-items/wi-1/submodule-tokens":
		var req runnercontract.SubmoduleTokenRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.asked = append(f.asked, req.Repository)
		token, ok := f.grants[req.Repository]
		if home, err := url.Parse(f.arts.Clone.URL); err != nil || req.Host != home.Host {
			ok = false
		}
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, `{"errors":[{"status":"403","title":"Forbidden","code":%q}]}`, runnercontract.ErrorCodeSubmoduleRefused)
			return
		}
		_ = json.NewEncoder(w).Encode(runnercontract.SubmoduleToken{Username: gitHostUser, Token: token}) //nolint:gosec,errchkjson // G117: a test credential
	case strings.HasSuffix(r.URL.Path, "/snapshot"):
		body, _ := io.ReadAll(r.Body)
		size, _ := strconv.Atoi(r.Header.Get(runnercontract.HeaderSnapshotManifestSize))
		f.snapshot = body[:len(body)-size]
		f.manifest, _ = runnercontract.DecodeCaptureManifest(body[len(body)-size:])
		_, _ = io.WriteString(w, `{"status":"stored"}`)
	case strings.HasSuffix(r.URL.Path, "/complete"):
		_ = json.NewDecoder(r.Body).Decode(&f.complete)
		_, _ = io.WriteString(w, `{"status":"completed"}`)
	default:
		http.NotFound(w, r)
	}
}

// newCapture is the API of a playbook capture of the repository org/main on host a, its submodules
// included, with a token of its own for each of the private repositories.
func newCapture(a *gitHost, private ...string) *captureAPI {
	ca, err := os.ReadFile(a.caFile)
	if err != nil {
		a.t.Fatal(err)
	}
	f := &captureAPI{grants: map[string]string{}, arts: runnercontract.WorkItemArtifacts{
		ContractVersion: runnercontract.Version, JobID: "wi-1", Kind: models.WorkItemPlaybookSnapshot, PlaybookPath: "site.yml",
		Clone:  &runnercontract.CloneSource{URL: a.url("org/main"), Branch: "main", Username: gitHostUser, Token: parentToken, Submodules: true},
		Mirror: &runnercontract.Mirror{CACertificates: string(ca)},
	}}
	f.root = a.t.TempDir()
	f.outside = filepath.Join(f.root, "outside")
	if err := os.MkdirAll(filepath.Join(f.outside, "shared"), 0o750); err != nil {
		a.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.outside, "keep"), []byte("keep"), 0o600); err != nil {
		a.t.Fatal(err)
	}
	a.tokens["org/main"] = parentToken
	for _, repo := range private {
		a.tokens[repo] = "token-of-" + repo
		f.grants[repo+".git"] = "token-of-" + repo
	}
	return f
}

// run executes the work item and returns its outcome and the files of the archive it uploaded. It
// fails the test when anything was left or written outside the capture's own directory.
func (f *captureAPI) run(t *testing.T) (res Result, files map[string]string) {
	t.Helper()
	return f.runWithContext(t, t.Context())
}

func (f *captureAPI) runWithContext(t *testing.T, ctx context.Context) (res Result, files map[string]string) {
	t.Helper()
	srv := httptest.NewServer(f)
	defer srv.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	interval := time.Minute
	if f.stopped != nil {
		interval = 20 * time.Millisecond
	}
	res = Execute(ctx, executor.NewClient(srv.URL, "job-token", "runner-1"), "wi-1", Options{WorkRoot: f.root, StatusInterval: interval, Askpass: exe})
	left := map[string]string{}
	if err := filepath.WalkDir(f.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == f.root {
			return err
		}
		name, err := filepath.Rel(f.root, path)
		if err == nil && d.Type().IsRegular() {
			var content []byte
			content, err = os.ReadFile(path) //nolint:gosec // G304: a path this test made
			left[name] = string(content)
			return err
		}
		left[name] = d.Type().String()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"outside": "d---------", "outside/keep": "keep", "outside/shared": "d---------"}; !maps.Equal(left, want) {
		t.Errorf("beside its own directory the capture left %v, want %v", left, want)
	}
	if f.snapshot == nil {
		return res, nil
	}
	gz, err := gzip.NewReader(bytes.NewReader(f.snapshot))
	if err != nil {
		t.Fatal(err)
	}
	files = map[string]string{}
	for tr := tar.NewReader(gz); ; {
		hdr, err := tr.Next()
		if err == io.EOF {
			return res, files
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeReg {
			data, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			files[hdr.Name] = string(data)
		}
	}
}

// said is everything the capture told a person or the API.
func (f *captureAPI) said() string {
	raw, _ := json.Marshal(f.complete) //nolint:errchkjson // a struct of strings
	return f.output.String() + string(raw)
}

// mustFail fails the test unless the capture failed with a message holding every one of want, and
// published nothing.
func (f *captureAPI) mustFail(t *testing.T, want ...string) {
	t.Helper()
	res, _ := f.run(t)
	if res.Status != "failed" || f.snapshot != nil {
		t.Fatalf("the capture ended %s with an archive of %d bytes, want it failed and nothing published", res.Status, len(f.snapshot))
	}
	if f.complete.WorkResult != nil && f.complete.WorkResult.Manifest != nil {
		t.Errorf("the failed capture reports the manifest %+v", f.complete.WorkResult.Manifest)
	}
	for _, text := range want {
		if !strings.Contains(res.ErrorMessage, text) {
			t.Errorf("the failure reads %q, want it to say %q", res.ErrorMessage, text)
		}
	}
}

// gitmodules is a .gitmodules file with one entry per path, in the order of the paths.
func gitmodules(urls map[string]string) string {
	var b strings.Builder
	for _, path := range slices.Sorted(maps.Keys(urls)) {
		fmt.Fprintf(&b, "[submodule %q]\n\tpath = %s\n\turl = %s\n", path, path, urls[path])
	}
	return b.String()
}

// superproject commits org/main with one submodule at roles/shared.
func superproject(a *gitHost, url, commit string) string {
	return a.commit("org/main", map[string]string{
		"site.yml": "- hosts: all\n", ".gitmodules": gitmodules(map[string]string{"roles/shared": url}),
	}, map[string]string{"roles/shared": commit})
}

func TestSubmodules_ClonedAtTheRecordedCommit(t *testing.T) {
	t.Parallel()
	a := newGitHost(t)
	common := a.commit("org/common", map[string]string{"common.yml": "common 1"}, nil)
	a.commit("org/common", map[string]string{"common.yml": "common 2"}, nil)
	a.commit("org/common", map[string]string{"common.yml": "common 3"}, nil)
	shared := a.commit("org/shared", map[string]string{
		"tasks/main.yml": "shared 1", ".gitmodules": gitmodules(map[string]string{"vars/common": "../common.git"}),
	}, map[string]string{"vars/common": common})
	a.commit("org/shared", map[string]string{"tasks/main.yml": "shared 2"}, nil)
	a.commit("org/shared", map[string]string{"tasks/main.yml": "shared 3"}, nil)

	host, _, _ := strings.Cut(a.addr, ":")
	for name, url := range map[string]string{
		"an absolute address":   a.url("org/shared"),
		"a relative address":    "../shared.git",
		"an address of ssh":     "git@" + host + ":org/shared.git",
		"an ssh:// address":     "ssh://git@" + host + "/org/shared.git",
		"a relative to an org":  "../../org/shared.git",
		"without a .git suffix": "../shared",
	} {
		t.Run(name, func(t *testing.T) {
			superproject(a, url, shared)
			f := newCapture(a, "org/shared", "org/common")
			f.grants["org/shared"] = f.grants["org/shared.git"]
			if name == "without a .git suffix" {
				a.serveAlso("org/shared", "org/shared")
			}
			res, files := f.run(t)
			if res.Status != "completed" {
				t.Fatalf("the capture ended %s: %s\n%s", res.Status, res.ErrorMessage, f.output.String())
			}
			if got := files["roles/shared/tasks/main.yml"]; got != "shared 1" {
				t.Errorf("the submodule's file reads %q, want the recorded commit's", got)
			}
			if got := files["roles/shared/vars/common/common.yml"]; got != "common 1" {
				t.Errorf("the nested submodule's file reads %q, want the recorded commit's", got)
			}
			for file := range files {
				if strings.Contains(file, ".git/") {
					t.Errorf("the archive holds %s", file)
				}
			}
		})
	}

	t.Run("a public repository with a private submodule", func(t *testing.T) {
		superproject(a, "../shared.git", shared)
		f := newCapture(a, "org/shared", "org/common")
		delete(a.tokens, "org/main") // the first clone never asks for its credential
		if res, files := f.run(t); res.Status != "completed" || files["roles/shared/tasks/main.yml"] != "shared 1" {
			t.Errorf("the capture ended %s: %s", res.Status, res.ErrorMessage)
		}
	})
	t.Run("a commit the submodule's repository does not have", func(t *testing.T) {
		superproject(a, "../shared.git", strings.Repeat("12", 20))
		newCapture(a, "org/shared").mustFail(t, "`roles/shared`", "does not have the commit")
	})
}

// As many submodules as a capture clones, at long paths, are all recorded.
func TestSubmodules_LongPaths(t *testing.T) {
	t.Parallel()
	a := newGitHost(t)
	child := a.commit("org/child", map[string]string{"x.yml": "x"}, nil)
	urls, gitlinks := map[string]string{}, map[string]string{}
	for range runnercontract.MaxSubmodules {
		var parts []string
		for range 3 {
			parts = append(parts, rand.Text()+rand.Text()+rand.Text()+rand.Text())
		}
		path := strings.Join(parts, "/")
		urls[path], gitlinks[path] = "../child.git", child
	}
	a.commit("org/main", map[string]string{"site.yml": "- hosts: all\n", ".gitmodules": gitmodules(urls)}, gitlinks)
	f := newCapture(a, "org/child")
	res, _ := f.run(t)
	if res.Status != "completed" || f.manifest == nil {
		t.Fatalf("the capture ended %s with the manifest %v: %s", res.Status, f.manifest, res.ErrorMessage)
	}
	var recorded []string
	for _, s := range f.manifest.Submodules {
		recorded = append(recorded, s.Path)
	}
	if want := slices.Sorted(maps.Keys(urls)); !slices.Equal(recorded, want) {
		t.Errorf("the manifest lists %d submodules, want the %d of the repository", len(recorded), len(want))
	}
}

func TestSubmodules_OneTokenPerRepository(t *testing.T) {
	a := newGitHost(t)
	common := a.commit("org/common", map[string]string{"common.yml": "common 1"}, nil)
	shared := a.commit("org/shared", map[string]string{
		"tasks/main.yml": "shared 1", ".gitmodules": gitmodules(map[string]string{"vars/common": "../common.git"}),
	}, map[string]string{"vars/common": common})
	superproject(a, "../shared.git", shared)

	f := newCapture(a, "org/shared", "org/common")
	if res, _ := f.run(t); res.Status != "completed" {
		t.Fatalf("the capture ended %s: %s", res.Status, res.ErrorMessage)
	}
	if want := []string{"org/shared.git", "org/common.git"}; !slices.Equal(f.asked, want) {
		t.Errorf("tokens were asked for %v, want %v", f.asked, want)
	}
	used := map[string]bool{}
	for _, r := range a.requests("") {
		if r.Token == "" {
			continue // git asks without a credential first
		}
		if r.Token != a.tokens[r.Repo] {
			t.Errorf("a request for %s carried %q", r.Repo, r.Token)
		}
		used[r.Repo] = true
	}
	if len(used) != 3 {
		t.Errorf("credentials were used for %v, want the three repositories", used)
	}
	if said := f.said(); strings.Contains(said, "token-of-") || strings.Contains(said, parentToken) {
		t.Errorf("the capture's output holds a token:\n%s", said)
	}

	t.Run("a repository the API refuses", func(t *testing.T) {
		a := newGitHost(t)
		superproject(a, "../secret.git", a.commit("org/secret", map[string]string{"x": "x"}, nil))
		f := newCapture(a)
		a.tokens["org/secret"] = parentToken // even where the parent's token would do
		f.mustFail(t, "Submodule `roles/shared` (`"+a.addr+"/org/secret`) cannot be read through this repository's connection. Install or grant the connection on that repository, or make it available to this project.")
		if got := a.requests("org/secret"); len(got) != 0 {
			t.Errorf("the refused repository's path got %d requests, want none", len(got))
		}
	})
}

func TestSubmodules_HostRule(t *testing.T) {
	setup := func(t *testing.T) (a, b *gitHost, f *captureAPI) {
		a, b = newGitHost(t), newGitHost(t)
		child := b.commit("org/shared", map[string]string{"tasks/main.yml": "from b"}, nil)
		superproject(a, b.url("org/shared"), child)
		return a, b, newCapture(a)
	}
	unasked := func(t *testing.T, f *captureAPI) {
		t.Helper()
		if len(f.asked) != 0 {
			t.Errorf("a token was asked for %v, want none for another host", f.asked)
		}
	}
	t.Run("another host", func(t *testing.T) {
		a, b, f := setup(t)
		f.mustFail(t, "Submodule `roles/shared` is on `"+b.addr+"`. Submodules must be on `"+a.addr+"`.")
		if got := b.requests(""); len(got) != 0 {
			t.Errorf("the other host got %d requests, want none", len(got))
		}
		unasked(t, f)
	})
	t.Run("another host than the listed one", func(t *testing.T) {
		a, b, f := setup(t)
		// A name alone means port 443, so it does not admit another service of that machine.
		f.arts.Clone.SubmodulePublicHosts = []string{"127.0.0.1", "git.example.test"}
		f.mustFail(t, "Submodules must be on `"+a.addr+"` or on one of: `127.0.0.1, git.example.test`.")
		if got := b.requests(""); len(got) != 0 {
			t.Errorf("the other host got %d requests, want none", len(got))
		}
	})
	t.Run("a listed host", func(t *testing.T) {
		_, b, f := setup(t)
		f.arts.Clone.SubmodulePublicHosts = []string{b.addr}
		res, files := f.run(t)
		if res.Status != "completed" || files["roles/shared/tasks/main.yml"] != "from b" {
			t.Fatalf("the capture ended %s: %s", res.Status, res.ErrorMessage)
		}
		for _, r := range b.requests("") {
			if r.Header.Get("Authorization") != "" {
				t.Errorf("the listed host got a credential: %+v", r)
			}
		}
		unasked(t, f)
	})
	t.Run("a listed host that asks for a credential", func(t *testing.T) {
		_, b, f := setup(t)
		b.tokens["org/shared"] = parentToken
		f.arts.Clone.SubmodulePublicHosts = []string{b.addr}
		f.mustFail(t, "`roles/shared`", "not found or cannot be read")
		for _, r := range b.requests("") {
			if r.Header.Get("Authorization") != "" {
				t.Errorf("the listed host got a credential: %+v", r)
			}
		}
	})
	t.Run("a redirect to another host", func(t *testing.T) {
		a, b := newGitHost(t), newGitHost(t)
		child := b.commit("org/shared", map[string]string{"tasks/main.yml": "from b"}, nil)
		a.commit("org/shared", map[string]string{"tasks/main.yml": "from a"}, nil)
		superproject(a, "../shared.git", child)
		a.redirects["org/shared"] = "https://" + b.addr
		newCapture(a, "org/shared").mustFail(t, "`roles/shared`", "not found or cannot be read")
		if got := b.requests(""); len(got) != 0 {
			t.Errorf("the host of the redirect got %d requests, want none", len(got))
		}
	})
	t.Run("a redirect of the repository itself", func(t *testing.T) {
		a, b := newGitHost(t), newGitHost(t)
		for _, h := range []*gitHost{a, b} {
			h.commit("org/main", map[string]string{"site.yml": "- hosts: all\n"}, nil)
		}
		f := newCapture(a)
		a.redirects["org/main"] = "https://" + b.addr
		f.mustFail(t)
		if got := b.requests(""); len(got) != 0 {
			t.Errorf("the host of the redirect got %d requests, want none", len(got))
		}
	})
}

func TestSubmodules_Refusals(t *testing.T) {
	const unsupportedAddress = "Submodule `roles/shared` has an unsupported address format. Use an HTTPS address, or one relative to the repository's own."
	type repo struct {
		modules  string            // .gitmodules
		gitlinks []string          // paths that record the child's commit
		links    map[string]string // symbolic links, by path
	}
	entry := func(path, url string) string {
		return fmt.Sprintf("[submodule %q]\n\tpath = %s\n\turl = %s\n", path+url, path, url)
	}
	many := repo{}
	for i := range runnercontract.MaxSubmodules + 1 {
		path := fmt.Sprintf("roles/r%02d", i)
		many.gitlinks, many.modules = append(many.gitlinks, path), many.modules+entry(path, "../child.git")
	}
	for name, tc := range map[string]struct {
		repo repo
		want string
	}{
		"a gitlink without an entry":       {repo{gitlinks: []string{"roles/shared"}}, "`roles/shared` has no entry in .gitmodules"},
		"a gitlink beside another entry":   {repo{gitlinks: []string{"roles/shared", "roles/other"}, modules: entry("roles/other", "../child.git")}, "`roles/shared` has no entry in .gitmodules"},
		"an entry without a gitlink":       {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "../child.git") + entry("roles/gone", "../child.git")}, "`roles/gone`"},
		"two entries for one path":         {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "../child.git") + entry("roles/shared", "../other.git")}, "`roles/shared` has more than one entry"},
		"an entry with two addresses":      {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "../child.git") + "\turl = ../other.git\n"}, "`roles/shared`"},
		"an entry without an address":      {repo{gitlinks: []string{"roles/shared"}, modules: "[submodule \"x\"]\n\tpath = roles/shared\n"}, "`roles/shared`"},
		"a path outside the repository":    {repo{gitlinks: []string{"roles/shared"}, modules: entry("../outside", "../child.git")}, "`../outside` is not a path inside the repository"},
		"an absolute path":                 {repo{gitlinks: []string{"roles/shared"}, modules: entry("/tmp/outside", "../child.git")}, "`/tmp/outside` is not a path inside the repository"},
		"a path to someone else's files":   {repo{gitlinks: []string{"roles/shared"}, modules: entry("../../outside/shared", "../child.git")}, "`../../outside/shared` is not a path inside the repository"},
		"an absolute path to them":         {repo{gitlinks: []string{"roles/shared"}, modules: entry("OUTSIDE/shared", "../child.git")}, "/shared` is not a path inside the repository"},
		"a symbolic link to them":          {repo{gitlinks: []string{"roles/shared"}, links: map[string]string{"link": "OUTSIDE"}, modules: entry("link/shared", "../child.git")}, "`link/shared` passes through a symbolic link"},
		"a link to them in a path's place": {repo{gitlinks: []string{"Roles/shared"}, links: map[string]string{"roles": "OUTSIDE"}, modules: entry("Roles/shared", "../child.git")}, "`Roles/shared` passes through a symbolic link"},
		"a path in .git":                   {repo{gitlinks: []string{"roles/shared"}, modules: entry(".git/modules/x", "../child.git")}, "`.git/modules/x` is not a path inside the repository"},
		"a path in .git by another name":   {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/.GIT/x", "../child.git")}, "`roles/.GIT/x` is not a path inside the repository"},
		"paths that differ in case":        {repo{gitlinks: []string{"roles/shared", "roles/Shared"}, modules: entry("roles/shared", "../child.git") + entry("roles/Shared", "../child.git")}, "collides with"},
		"paths that differ in form":        {repo{gitlinks: []string{"roles/\u00e9", "roles/e\u0301"}, modules: entry("roles/\u00e9", "../child.git") + entry("roles/e\u0301", "../child.git")}, "collides with"},
		"a path in another submodule":      {repo{gitlinks: []string{"roles/shared", "Roles/Shared/x"}, modules: entry("roles/shared", "../child.git") + entry("Roles/Shared/x", "../child.git")}, "collides with"},
		"a path through a symbolic link":   {repo{gitlinks: []string{"roles/shared"}, links: map[string]string{"link": "roles"}, modules: entry("link/shared", "../child.git")}, "`link/shared` passes through a symbolic link"},
		"a link that differs in case":      {repo{gitlinks: []string{"roles/shared"}, links: map[string]string{"Roles": "/tmp"}, modules: entry("roles/shared", "../child.git")}, "`roles/shared` passes through a symbolic link"},
		".gitmodules as a symbolic link":   {repo{gitlinks: []string{"roles/shared"}, links: map[string]string{".gitmodules": "site.yml"}}, ".gitmodules"},
		"an address with a password":       {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "https://user:pw-canary@HOST/org/child.git")}, "`roles/shared` has an address with a user name or a password"},
		"an ssh address with a password":   {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "ssh://git:pw-canary@127.0.0.1/org/child.git")}, "`roles/shared`"},
		"a file address":                   {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "file://LOCAL_REPO")}, unsupportedAddress},
		"a local path":                     {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "LOCAL_REPO")}, unsupportedAddress},
		"an ext address":                   {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "ext::sh -c id")}, unsupportedAddress},
		"a git address":                    {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "git://HOST/org/child.git")}, unsupportedAddress},
		"an http address":                  {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "http://HOST/org/child.git")}, unsupportedAddress},
		"an option in place of an address": {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "--upload-pack=id")}, unsupportedAddress},
		"an address above the host":        {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "../../../../child.git")}, "`roles/shared`"},
		"an address with dot segments":     {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "https://HOST/org/allowed/../child.git")}, "`roles/shared`"},
		"an address with encoded dots":     {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "https://HOST/org/allowed/%2e%2e/child.git")}, "`roles/shared`"},
		"an address with encoded slashes":  {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "https://HOST/org%2fchild.git")}, "`roles/shared`"},
		"ssh on another host":              {repo{gitlinks: []string{"roles/shared"}, modules: entry("roles/shared", "git@git.example.test:org/child.git")}, "is on `git.example.test`"},
		"one submodule too many":           {many, "more than 32 submodules"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newGitHost(t)
			f := newCapture(a, "org/child")
			child := a.commit("org/child", map[string]string{"x.yml": "x"}, nil)
			files, gitlinks := map[string]string{"site.yml": "- hosts: all\n"}, map[string]string{}
			if tc.repo.modules != "" {
				bareRepo := filepath.Join(a.root, "served", "org", "child.git")
				files[".gitmodules"] = strings.NewReplacer("HOST", a.addr, "OUTSIDE", f.outside, "LOCAL_REPO", bareRepo).Replace(tc.repo.modules)
			}
			for _, path := range tc.repo.gitlinks {
				gitlinks[path] = child
			}
			for path, target := range tc.repo.links {
				a.commit("org/main", nil, nil)
				if path == ".gitmodules" {
					continue // git add refuses it
				}
				if err := os.Symlink(strings.ReplaceAll(target, "OUTSIDE", f.outside), filepath.Join(a.workDir("org/main"), path)); err != nil {
					t.Fatal(err)
				}
				a.git("org/main", "add", "--", path)
			}
			a.commit("org/main", files, gitlinks)
			if target := tc.repo.links[".gitmodules"]; target != "" {
				a.linkGitmodules("org/main", target)
			}
			f.mustFail(t, tc.want)
			if got := a.requests("org/child"); len(got) != 0 || len(f.asked) != 0 {
				t.Errorf("the refused submodule caused %d requests and %d token requests, want none", len(got), len(f.asked))
			}
			if said := f.said(); strings.Contains(said, "pw-canary") {
				t.Errorf("the capture's output holds the address's password:\n%s", said)
			}
		})
	}

	t.Run("a fourth level", func(t *testing.T) {
		a := newGitHost(t)
		next := a.commit("org/level4", map[string]string{"x.yml": "x"}, nil)
		for level := 3; level >= 1; level-- {
			next = a.commit(fmt.Sprintf("org/level%d", level), map[string]string{
				".gitmodules": gitmodules(map[string]string{"sub": fmt.Sprintf("../level%d.git", level+1)}),
			}, map[string]string{"sub": next})
		}
		superproject(a, "../level1.git", next)
		newCapture(a, "org/level1", "org/level2", "org/level3", "org/level4").mustFail(t, "`roles/shared/sub/sub/sub`", "deeper than 3 levels")
		if got := a.requests("org/level4"); len(got) != 0 {
			t.Errorf("the submodule of the fourth level got %d requests, want none", len(got))
		}
	})
}

func TestSubmodules_Budget(t *testing.T) {
	// Other capture tests read these package limits, so keep this test serial.
	a := newGitHost(t)
	random := make([]byte, 3<<20)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	big := a.commit("org/big", map[string]string{"data.bin": string(random)}, nil)
	many := map[string]string{}
	for i := range 40 {
		many[fmt.Sprintf("d/%02d.yml", i)] = "x"
	}
	wide := a.commit("org/wide", many, nil)

	t.Run("bytes", func(t *testing.T) {
		limit := playbookCheckoutLimit
		playbookCheckoutLimit = 2 << 20
		t.Cleanup(func() { playbookCheckoutLimit = limit })
		superproject(a, "../big.git", big)
		newCapture(a, "org/big").mustFail(t, "the repository and its submodules are larger than 2 MiB once checked out")
	})
	t.Run("entries", func(t *testing.T) {
		limit := executor.ExtractLimits.Entries
		executor.ExtractLimits.Entries = 30
		t.Cleanup(func() { executor.ExtractLimits.Entries = limit })
		superproject(a, "../wide.git", wide)
		newCapture(a, "org/wide").mustFail(t, "the repository and its submodules", "more than 30 files, directories and links")
	})
	t.Run("submodules that fit one by one", func(t *testing.T) {
		limit := playbookCheckoutLimit
		playbookCheckoutLimit = 4 << 20
		t.Cleanup(func() { playbookCheckoutLimit = limit })
		for _, tc := range []struct {
			paths  []string
			status string
		}{{[]string{"a"}, "completed"}, {[]string{"b"}, "completed"}, {[]string{"a", "b"}, "failed"}} {
			b := newGitHost(t)
			urls, gitlinks := map[string]string{}, map[string]string{}
			for _, path := range tc.paths {
				urls[path] = "../" + path + ".git"
				gitlinks[path] = b.commit("org/"+path, map[string]string{"data.bin": path + string(random)}, nil)
			}
			b.commit("org/main", map[string]string{"site.yml": "- hosts: all\n", ".gitmodules": gitmodules(urls)}, gitlinks)
			f := newCapture(b, "org/a", "org/b")
			if tc.status == "failed" {
				f.mustFail(t, "the repository and its submodules are larger than 4 MiB once checked out")
				if got := f.asked; !slices.Equal(got, []string{"org/a.git", "org/b.git"}) {
					t.Errorf("tokens were asked for %v, want both submodules fetched", got)
				}
			} else if res, _ := f.run(t); res.Status != tc.status {
				t.Errorf("%v ended %s: %s", tc.paths, res.Status, res.ErrorMessage)
			}
		}
	})
	t.Run("a file", func(t *testing.T) {
		limit := executor.ExtractLimits.PerFile
		executor.ExtractLimits.PerFile = 2 << 20
		t.Cleanup(func() { executor.ExtractLimits.PerFile = limit })
		superproject(a, "../big.git", big)
		newCapture(a, "org/big").mustFail(t, "roles/shared/data.bin is 3 MiB", "2 MiB")
	})
	t.Run("the repository alone", func(t *testing.T) {
		limit := playbookCheckoutLimit
		playbookCheckoutLimit = 2 << 20
		t.Cleanup(func() { playbookCheckoutLimit = limit })
		b := newGitHost(t)
		b.commit("org/main", map[string]string{"site.yml": "- hosts: all\n", "data.bin": string(random)}, nil)
		newCapture(b).mustFail(t, "larger than 2 MiB once checked out")
	})
}

// What Git stores counts for the whole capture, also what a fetch wrote after it was last looked at
// (#1628, D5).
func TestFetchGit_StoredData(t *testing.T) {
	// Other fetch tests read these package limits, so keep this test serial.
	overhead, look := fetchOverhead, fetchLook
	fetchOverhead, fetchLook = 0, time.Hour
	t.Cleanup(func() { fetchOverhead, fetchLook = overhead, look })
	a := newGitHost(t)
	random := make([]byte, 3<<20)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	a.commit("org/big", map[string]string{"data.bin": string(random)}, nil)
	fetch := func(c *cloner, dir string) error {
		_, err := c.fetchGit(t.Context(), gitRemote{}, "", dir, io.Discard, "clone", "-q", "--no-checkout", "--", a.url("org/big"), dir)
		return err
	}
	for _, tc := range []struct {
		name  string
		limit int64
		fails int // the fetch that must fail, counted from 1
	}{{"one repository", 2 << 20, 1}, {"two that fit one by one", 5 << 20, 2}, {"two that fit", 7 << 20, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			c := &cloner{env: []string{"PATH=" + os.Getenv("PATH"), "GIT_SSL_CAINFO=" + a.caFile}, budget: &checkoutBudget{limitBytes: tc.limit, limitEntries: 100}}
			for i := range 2 {
				err := fetch(c, filepath.Join(t.TempDir(), "repo"))
				_, limited := errors.AsType[checkoutLimitError](err)
				if i+1 == tc.fails {
					if !limited {
						t.Errorf("fetch %d ended with %v, want the limit", i+1, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("fetch %d: %v", i+1, err)
				}
			}
		})
	}
}

func TestClone_HistoryExceedsStoredDataLimit(t *testing.T) {
	// Use a server protocol that refuses a shallow fetch of an unadvertised commit.
	config, limit, overhead := gitConfig, playbookCheckoutLimit, fetchOverhead
	gitConfig = append(slices.Clone(config), "-c", "protocol.version=0")
	playbookCheckoutLimit, fetchOverhead = 1<<20, 0
	t.Cleanup(func() {
		gitConfig, playbookCheckoutLimit, fetchOverhead = config, limit, overhead
	})
	a := newGitHost(t)
	want := a.commit("org/main", map[string]string{"site.yml": "- hosts: all\n"}, nil)
	history := make([]byte, 2<<20)
	if _, err := rand.Read(history); err != nil {
		t.Fatal(err)
	}
	a.commit("org/main", map[string]string{"old.bin": string(history)}, nil)
	a.git("org/main", "rm", "old.bin")
	a.commit("org/main", nil, nil)

	f := newCapture(a)
	f.arts.Clone.Commit = want
	t.Run("branch", func(t *testing.T) {
		f.mustFail(t, "the host refused to fetch the single commit", "fetching the history of main", "Git's data")
	})
	t.Run("observed tag", func(t *testing.T) {
		const ref = "refs/tags/v1.0.0"
		// The tag moved after the API observed it. The observed commit is only in its history.
		a.git("org/main", "tag", "v1.0.0")
		a.git("org/main", "push", filepath.Join(a.root, "served", "org", "main.git"), ref)
		src := *f.arts.Clone
		src.Branch, src.FetchRef = "v1.0.0", ref
		src.CheckAddress, src.PrivateHost = true, true
		src.CACertificate = f.arts.Mirror.CACertificates
		c, _ := newTestCloner(t, t.TempDir())
		c.budget = &checkoutBudget{limitBytes: playbookCheckoutLimit}
		var out lockedLog
		_, err := c.clone(t.Context(), &src, filepath.Join(t.TempDir(), "repo"), &out)
		if _, limited := errors.AsType[checkoutLimitError](err); !limited {
			t.Fatalf("tag capture returned %v, want the Git data limit error", err)
		}
		message := "fetching the history of " + ref + " after the host refused to fetch the single commit " + want
		if !strings.Contains(err.Error(), message) {
			t.Errorf("the failure reads %q, want it to say %q", err, message)
		}
	})
}

// A capture that ends while a submodule's host does not answer publishes nothing and leaves nothing.
func TestSubmodules_InterruptedFetch(t *testing.T) {
	t.Parallel()
	const returnLimit = 20 * time.Second
	hang := func(ctx context.Context) { <-ctx.Done() }
	setup := func(t *testing.T) (*gitHost, *captureAPI) {
		a := newGitHost(t)
		superproject(a, "../shared.git", a.commit("org/shared", map[string]string{"x.yml": "x"}, nil))
		a.hangs["org/shared"] = hang
		return a, newCapture(a, "org/shared")
	}
	check := func(t *testing.T, ctx context.Context, a *gitHost, f *captureAPI, status, message string) {
		t.Helper()
		res, _ := f.runWithContext(t, ctx)
		if res.Status != status || !strings.Contains(res.ErrorMessage, message) || f.snapshot != nil {
			t.Errorf("the capture ended %s (%s) with an archive of %d bytes, want it %s and nothing published", res.Status, res.ErrorMessage, len(f.snapshot), status)
		}
		if len(a.requests("org/shared")) == 0 {
			t.Error("the capture ended before it asked the submodule's host")
		}
	}
	t.Run("canceled", func(t *testing.T) {
		a, f := setup(t)
		f.stopped = func() bool { return len(a.requests("org/shared")) > 0 }
		start := time.Now()
		check(t, t.Context(), a, f, "canceled", "stopped")
		if took := time.Since(start); took > returnLimit {
			t.Errorf("the canceled capture ended after %s", took)
		}
	})
	t.Run("out of time", func(t *testing.T) {
		a, f := setup(t)
		guard, cancelGuard := context.WithTimeoutCause(t.Context(), time.Minute, errors.New("capture test watchdog expired"))
		defer cancelGuard()
		ctx, expire := context.WithCancelCause(guard)
		defer expire(nil)
		requestedAt := make(chan time.Time, 1)
		// Start the fetch deadline when the host receives the request.
		a.hangs["org/shared"] = func(request context.Context) {
			select {
			case requestedAt <- time.Now():
			default:
			}
			timer := time.AfterFunc(3*time.Second, func() { expire(context.DeadlineExceeded) })
			defer timer.Stop()
			<-request.Done()
		}
		check(t, ctx, a, f, "failed", executor.ErrInterrupted.Error())
		if cause := context.Cause(ctx); cause != context.DeadlineExceeded {
			t.Fatalf("the capture ended with context cause %v, want the stalled fetch deadline", cause)
		}
		if took := time.Since(<-requestedAt); took > returnLimit {
			t.Errorf("the capture ended %s after the submodule request", took)
		}
	})
	t.Run("work item time limit", func(t *testing.T) {
		a := newGitHost(t)
		a.hangs["org/main"] = hang
		f := newCapture(a)
		f.arts.TimeoutSeconds = 3
		f.mustFail(t, "exceeded its time limit of 3s")
	})
}
