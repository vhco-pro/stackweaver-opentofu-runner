// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
)

func TestExecuteRepositoryComparison(t *testing.T) {
	t.Parallel()
	const token = "comparison-fixture-secret"
	server := gitfixture.NewHTTPS(t)
	server.Protect("git", token)
	repo := gitfixture.NewRepo(t, server.Root, "r.git")
	gitIn(t, repo.Bare, "config", "uploadpack.allowFilter", "true")
	base := repo.Commit(map[string]*string{"old": text("rename"), "gone": text("delete"), "restored": text("keep")})
	repo.Commit(map[string]*string{"restored": text("change")})
	head := repo.Commit(map[string]*string{"old": nil, "new": text("rename"), "gone": nil, "restored": text("keep"), " \né� ": text("new")}) //nolint:gocritic // the filename exercises preservation of whitespace
	empty := repo.Commit(nil)
	for _, tt := range []struct {
		name, base, head, result, reason string
		paths                            []string
	}{
		{"net diff", base, head, "complete", "", []string{" \né� ", "gone", "new", "old"}},
		{"empty diff", head, empty, "complete", "", nil},
		{"missing head", base, strings.Repeat("a", 40), "unknown", "head_not_found", nil},
		{"unreachable base", strings.Repeat("a", 40), head, "unknown", "base_not_reachable", nil},
		{"base is newer than head", empty, head, "unknown", "base_not_reachable", nil},
		{"author with a token across the limit", empty, "", "complete", "", nil},
		{"extracting a secret in a path", empty, "", "unknown", "server", nil},
		{"invalid Unicode", empty, "", "unknown", "unrepresentable_path", nil},
		{"submodule", empty, "", "unknown", "submodule_changed", nil},
		{"redirect", base, head, "unknown", "server", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := len(server.Requests())
			head := tt.head
			wantAuthor := "Ada"
			switch tt.name {
			case "author with a token across the limit":
				author := strings.Repeat("x", runnercontract.ComparisonMaxAuthorBytes-10) + token
				repo.Git("commit", "--allow-empty", "--author="+author+" <ada@example.test>", "-qm", "Update files")
				repo.Git("push", "origin", "main")
				head = repo.Git("rev-parse", "HEAD")
				wantAuthor = ""
			case "extracting a secret in a path":
				head = repo.Commit(map[string]*string{token: text("x")})
			case "invalid Unicode":
				head = repo.Commit(map[string]*string{token: nil, "invalid-\xff": text("x")})
			case "submodule":
				repo.Commit(map[string]*string{"invalid-\xff": nil})
				repo.Git("update-index", "--add", "--cacheinfo", "160000,"+base+",nested")
				repo.Git("commit", "-qm", "add submodule")
				repo.Git("push", "origin", "HEAD")
				head = repo.Git("rev-parse", "HEAD")
			}
			second := gitfixture.NewHTTPS(t)
			if tt.name == "redirect" {
				server.Before(func(w http.ResponseWriter, r *http.Request) bool {
					http.Redirect(w, r, second.Address+r.URL.RequestURI(), http.StatusTemporaryRedirect) //nolint:gosec // the second test server must receive no redirected request
					return true
				})
			}
			var arts runnercontract.WorkItemArtifacts
			if err := json.Unmarshal([]byte(`{"comparison":{"base_commit":"`+tt.base+`","head_commit":"`+head+`"}}`), &arts); err != nil {
				t.Fatal(err)
			}
			arts.ContractVersion, arts.Kind, arts.JobID = runnercontract.Version, "repository_comparison", "wi-comparison"
			arts.Clone = &runnercontract.CloneSource{
				URL: server.Address + "/r.git", Branch: "main", Username: "git", Token: token,
				CheckAddress: true, PrivateHost: true, CACertificate: server.CA + second.CA,
			}
			api := &fakeAPI{arts: arts}
			root := t.TempDir()
			result := Execute(t.Context(), executor.NewClient(api.serve(t).URL, "job-token", "runner"), arts.JobID, Options{WorkRoot: root})
			if result.Status != "completed" || api.complete == nil {
				t.Fatalf("comparison ended %q: %s", result.Status, result.ErrorMessage)
			}
			wire, err := json.Marshal(api.complete.WorkResult)
			if err != nil {
				t.Fatal(err)
			}
			var report struct {
				Comparison struct {
					Result, Reason, Author string
					Paths                  []string
				}
			}
			if err := json.Unmarshal(wire, &report); err != nil {
				t.Fatal(err)
			}
			got := report.Comparison
			if hasPaths := strings.Contains(string(wire), `"paths":`); hasPaths != (tt.result == "complete") {
				t.Errorf("comparison paths field presence = %v for %q", hasPaths, tt.result)
			}
			if got.Result != tt.result || got.Reason != tt.reason || !slices.Equal(got.Paths, tt.paths) {
				t.Fatalf("report = %+v, want %s %s %q", got, tt.result, tt.reason, tt.paths)
			}
			if tt.result == "complete" && got.Author != wantAuthor {
				t.Errorf("comparison author length = %d, want %d", len(got.Author), len(wantAuthor))
			}
			if strings.Contains(string(wire)+api.output.String(), arts.Clone.Token) {
				t.Error("the credential reached the comparison report or log")
			}
			if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
				t.Errorf("work root still holds %v, error %v", entries, err)
			}
			if len(second.Requests()) != 0 {
				t.Error("the redirect was followed")
			}
			posts := 0
			for _, request := range server.Requests()[before:] {
				if request.Method == http.MethodPost {
					posts++
				}
			}
			want := 2 // version 2 sends one ls-refs and one fetch per Git fetch.
			switch tt.reason {
			case "base_not_reachable", "head_not_found":
				want = 4
			}
			if tt.name == "redirect" {
				want = 0
			}
			if posts != want {
				t.Errorf("upload-pack POST requests = %d, want %d", posts, want)
			}
		})
	}
}

func TestComparisonDeepensOnThePinnedAddress(t *testing.T) {
	t.Parallel()
	server := gitfixture.NewHTTPS(t)
	repo := gitfixture.NewRepo(t, server.Root, "r.git")
	base := repo.Commit(map[string]*string{"change": text("before")})
	head := repo.Commit(map[string]*string{"change": text("after")})
	tree := repo.Git("rev-parse", "HEAD^{tree}")
	for range 1022 {
		head = repo.Git("commit-tree", tree, "-p", head, "-m", "step")
	}
	repo.Git("push", "origin", head+":refs/heads/main")
	src := &runnercontract.CloneSource{
		URL:    "https://" + gitfixture.Name + ":" + strconv.Itoa(server.Port) + "/r.git",
		Branch: "main", CheckAddress: true, PrivateHost: true, CACertificate: server.CA,
	}
	dns := &answers{sets: [][]string{{"127.0.0.1"}, {"192.0.2.1"}}}
	cl, _ := newTestCloner(t, t.TempDir())
	cl.resolver = dns
	arts := &runnercontract.WorkItemArtifacts{Clone: src, Comparison: &runnercontract.ComparisonRequest{BaseCommit: base, HeadCommit: head}}
	got := cl.compare(t.Context(), src, arts.Comparison, t.TempDir(), newSyncMask(arts))
	if got.Result != "complete" || !slices.Equal(got.Paths, []string{"change"}) || dns.calls != 1 {
		t.Fatalf("comparison %+v after %d lookups", got, dns.calls)
	}
	posts := 0
	for _, req := range server.Requests() {
		if req.Method == http.MethodPost {
			posts++
		}
	}
	if posts != 4 {
		t.Errorf("upload-pack received %d POSTs, want two Git fetches", posts)
	}
	advanced := repo.Git("commit-tree", tree, "-p", head, "-m", "advanced")
	repo.Git("push", "origin", advanced+":refs/heads/main")
	dns.calls = 0
	got = cl.compare(t.Context(), src, arts.Comparison, t.TempDir(), newSyncMask(arts))
	if got.Reason != "base_not_reachable" || dns.calls != 1 {
		t.Errorf("comparison after the branch advanced = %+v after %d lookups", got, dns.calls)
	}

	src.PrivateHost = false
	dns.calls = 0
	before := len(server.Requests())
	got = cl.compare(t.Context(), src, arts.Comparison, t.TempDir(), newSyncMask(arts))
	if got.Reason != "address_refused" || len(server.Requests()) != before {
		t.Errorf("private address comparison = %+v, requests = %d", got, len(server.Requests())-before)
	}
}

func TestComparisonPathBudgets(t *testing.T) {
	const rawHeader = ":100644 100644 deadbeef deadbeef M\x00"
	for _, tt := range []struct {
		name, path string
		count      int
	}{
		{"path count", "file", runnercontract.ComparisonMaxPaths},
		{"decoded bytes", strings.Repeat("x", runnercontract.ComparisonMaxPathBytes), runnercontract.ComparisonMaxListBytes / runnercontract.ComparisonMaxPathBytes},
		{"JSON bytes", strings.Repeat("\x01", runnercontract.ComparisonMaxPathBytes), ((2 << 20) - 4096) / (6*runnercontract.ComparisonMaxPathBytes + 3)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			p := &comparisonPaths{stop: stop}
			record := []byte(rawHeader + tt.path + "\x00")
			for range tt.count {
				_, _ = p.Write(record)
				if ctx.Err() != nil {
					t.Fatalf("the budget stopped at %d paths", len(p.paths))
				}
			}
			_, _ = p.Write(record)
			if p.reason != "too_many_files" || ctx.Err() == nil || len(p.paths) != tt.count {
				t.Fatalf("the writer kept %d paths and returned %q", len(p.paths), p.reason)
			}
		})
	}
}

// expiringContext reaches its deadline when expired is closed.
type expiringContext struct {
	context.Context
	expired chan struct{}
}

func (c *expiringContext) Done() <-chan struct{} { return c.expired }

func (c *expiringContext) Err() error {
	select {
	case <-c.expired:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

func TestComparisonStopsWhenFetchExceedsBudget(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		server := gitfixture.NewHTTPS(t)
		// The deadline passes when the host has the request, so a slow start of Git cannot use it up.
		ctx := &expiringContext{Context: t.Context(), expired: make(chan struct{})}
		var once sync.Once
		server.Before(func(w http.ResponseWriter, r *http.Request) bool {
			once.Do(func() { close(ctx.expired) })
			<-r.Context().Done()
			return true
		})
		cl, _ := newTestCloner(t, t.TempDir())
		src := &runnercontract.CloneSource{URL: server.Address + "/r", Branch: "main", CheckAddress: true, PrivateHost: true, CACertificate: server.CA}
		commit := strings.Repeat("a", 40)
		got := cl.compare(ctx, src, &runnercontract.ComparisonRequest{BaseCommit: commit, HeadCommit: commit}, t.TempDir(), nil)
		if got.Reason != "timeout" {
			t.Fatalf("stalled fetch = %+v", got)
		}
	})
	t.Run("disk", func(t *testing.T) {
		git, err := exec.LookPath("git")
		if err != nil {
			t.Fatal(err)
		}
		bin := t.TempDir()
		stub := fmt.Sprintf("#!/bin/sh\nfor arg do\n  if [ \"$arg\" = fetch ]; then\n    truncate -s %d .git/objects/oversize\n    exit $?\n  fi\ndone\nexec %s \"$@\"\n", comparisonDiskLimit+1, shellQuote(git))
		if err := os.WriteFile(filepath.Join(bin, "git"), []byte(stub), 0o700); err != nil { //nolint:gosec // G306: an executable fixture
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		cl, _ := newTestCloner(t, t.TempDir())
		src := &runnercontract.CloneSource{URL: "https://127.0.0.1/r", Branch: "main", CheckAddress: true, PrivateHost: true}
		commit := strings.Repeat("a", 40)
		got := cl.compare(t.Context(), src, &runnercontract.ComparisonRequest{BaseCommit: commit, HeadCommit: commit}, t.TempDir(), nil)
		if got.Reason != "too_large" {
			t.Fatalf("fetch over disk budget = %+v", got)
		}
	})
}
