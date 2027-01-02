// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// recordingSink captures every job event the shared helpers emit, in order.
type recordingSink struct {
	events []Event
	err    error
}

func (s *recordingSink) Emit(_ context.Context, ev Event) error {
	s.events = append(s.events, ev)
	return s.err
}

func (s *recordingSink) names() []string {
	names := make([]string, 0, len(s.events))
	for _, ev := range s.events {
		names = append(names, ev.Event)
	}
	return names
}

// galaxyStub is a fake ansible-galaxy placed first on PATH. Every requirements install appends
// "<kind> <requirements file> <install dir>" to calls.log and the listing of the install dir as it
// was BEFORE the install to seen.<kind>, then drops a marker into the install dir the way a real
// install would. It also appends the ANSIBLE_CONFIG it was run with to config.<kind> and its
// ANSIBLE_GALAXY_SERVER_LIST to server_list.<kind>. An install from the organization's cache
// (collection tarballs, or the cached-roles.yml list) appends "<kind> <files> <install dir>" to
// cached.log instead and lays the content out as ansible-galaxy would. A file named "fail" in the
// stub dir makes the collection requirements step exit non-zero, "fail_roles" the role requirements
// step, "fail_cached" the cached step;
// "installs" lists "namespace name version [git]" lines the requirements step installs with a
// MANIFEST.json and, unless marked git, the source metadata ansible-galaxy writes for a collection
// from a Galaxy server, and "roles" lists "name version" lines it installs with their install info.
type galaxyStub struct {
	dir string
}

const galaxyStubScript = `#!/bin/sh
dir="$(dirname "$0")"
echo "$*" >> "$dir/args.log"
kind="$1"; shift; shift
req=""; dest=""; files=""
while [ $# -gt 0 ]; do
  case "$1" in
    -r) req="$2"; shift ;;
    -p) dest="$2"; shift ;;
    --*) ;;
    *) files="$files $1" ;;
  esac
  shift
done
if [ -n "$files" ] || [ "$(basename "$req")" = "cached-roles.yml" ]; then
  echo "$kind${files:- $req} $dest" >> "$dir/cached.log"
  if [ -f "$dir/fail_cached" ]; then echo "ERROR! cached install failed"; exit 1; fi
  for f in $files; do mkdir -p "$dest/cached_$(basename "$f" .tar.gz)"; done
  [ -n "$req" ] && mkdir -p "$dest/cached_roles"
  exit 0
fi
echo "$kind $req $dest" >> "$dir/calls.log"
ls "$dest" 2>/dev/null | tr '\n' ' ' >> "$dir/seen.$kind"
echo >> "$dir/seen.$kind"
echo "${ANSIBLE_CONFIG:-}" >> "$dir/config.$kind"
env | sort > "$dir/env.$kind"
cat "${ANSIBLE_CONFIG:-/dev/null}" >> "$dir/config_content.$kind" 2>/dev/null
echo "${ANSIBLE_GALAXY_SERVER_LIST:-}" >> "$dir/server_list.$kind"
cp "$req" "$dir/req.$kind" 2>/dev/null
if [ -f "$dir/hang" ]; then
  exec sleep 30
fi
if [ "$kind" = "collection" ] && [ -f "$dir/fail" ]; then
  echo "ERROR! stub collection install failed"
  exit 1
fi
if [ "$kind" = "role" ] && [ -f "$dir/fail_roles" ]; then
  echo "ERROR! stub role install failed"
  exit 1
fi
if [ "$kind" = "collection" ] && [ -f "$dir/installs" ]; then
  while read -r ns name version src; do
    mkdir -p "$dest/ansible_collections/$ns/$name"
    printf '{"collection_info":{"namespace":"%s","name":"%s","version":"%s"}}' "$ns" "$name" "$version" > "$dest/ansible_collections/$ns/$name/MANIFEST.json"
    if [ "$src" != "git" ]; then
      mkdir -p "$dest/ansible_collections/$ns.$name-$version.info"
      echo "server: https://galaxy.ansible.com/api/" > "$dest/ansible_collections/$ns.$name-$version.info/GALAXY.yml"
    fi
  done < "$dir/installs"
fi
if [ "$kind" = "role" ] && [ -f "$dir/roles" ]; then
  while read -r name version; do
    mkdir -p "$dest/$name/meta"
    printf 'install_date: today\nversion: %s\n' "$version" > "$dest/$name/meta/.galaxy_install_info"
  done < "$dir/roles"
fi
mkdir -p "$dest/stub_$kind"
echo "stub $kind install ok"
`

func newGalaxyStub(t *testing.T) *galaxyStub {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ansible-galaxy"), []byte(galaxyStubScript), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
		t.Fatalf("writing ansible-galaxy stub: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return &galaxyStub{dir: dir}
}

func (s *galaxyStub) failCollections(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, "fail"), nil, 0o600); err != nil {
		t.Fatalf("arming stub failure: %v", err)
	}
}

func (s *galaxyStub) lines(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(s.dir, name)) //nolint:gosec // G304: reads a file the stub wrote into the test's own temp dir
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("reading stub file %s: %v", name, err)
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

func writeRequirements(t *testing.T, playbookDir string, rel ...string) {
	t.Helper()
	for _, r := range rel {
		path := filepath.Join(playbookDir, r)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("creating %s: %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte("---\ncollections: []\n"), 0o600); err != nil {
			t.Fatalf("writing %s: %v", path, err)
		}
	}
}

// A repository without a requirements file stages nothing, and the helper says so with
// empty directories. This test asserted the project's warm cache paths before: with one
// search path rule for both runners, nothing reads the warm cache for a job that declared
// no requirements, so the helper reports what it staged and nothing else. Empty is also
// how both runners tell that there is nothing to put on the search path.
func TestInstallGalaxyRequirements_NoFile(t *testing.T) {
	stub := newGalaxyStub(t)
	sink := &recordingSink{}
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: t.TempDir()}

	collections, roles, err := InstallGalaxyRequirements(t.Context(), sink, in)
	if err != nil {
		t.Fatalf("InstallGalaxyRequirements() error = %v", err)
	}
	if collections != "" {
		t.Errorf("collections dir = %q, want empty: nothing was staged", collections)
	}
	if roles != "" {
		t.Errorf("roles dir = %q, want empty: nothing was staged", roles)
	}
	if len(sink.events) != 0 {
		t.Errorf("events = %v, want none without a requirements file", sink.names())
	}
	if calls := stub.lines(t, "calls.log"); calls != nil {
		t.Errorf("ansible-galaxy invoked %v, want no invocation", calls)
	}
}

func TestInstallGalaxyRequirements_Success(t *testing.T) {
	newGalaxyStub(t)
	sink := &recordingSink{}
	playbookDir := t.TempDir()
	writeRequirements(t, playbookDir, "requirements.yml")
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir}

	collections, roles, err := InstallGalaxyRequirements(t.Context(), sink, in)
	if err != nil {
		t.Fatalf("InstallGalaxyRequirements() error = %v", err)
	}
	if want := filepath.Join(in.JobDir, "galaxy", "collections"); collections != want {
		t.Errorf("collections dir = %q, want the job staging dir %q", collections, want)
	}
	if want := filepath.Join(in.JobDir, "galaxy", "roles"); roles != want {
		t.Errorf("roles dir = %q, want the job staging dir %q", roles, want)
	}

	// The event rows are the user-visible contract: both runner paths must emit exactly
	// these values, so they are asserted verbatim.
	want := []Event{
		{Event: "galaxy_install", Task: "Installing Galaxy Requirements", Stdout: "Installing collections/roles from requirements.yml\n"},
		{Event: "galaxy_install_complete", Task: "Galaxy Requirements Installed", Stdout: "stub collection install ok\n\nstub role install ok\n"},
	}
	if len(sink.events) != len(want) {
		t.Fatalf("events = %v, want %d events", sink.names(), len(want))
	}
	for i := range want {
		if sink.events[i] != want[i] {
			t.Errorf("event %d = %+v, want %+v", i, sink.events[i], want[i])
		}
	}

	// Nothing is published anywhere: a job never writes a cache another job reads (#933, D7). The
	// test asserted the project's warm cache before; that cache was writable by every job of the
	// project, which D7 replaces with the organization's verified, read-only cache.
	if entries, _ := os.ReadDir(playbookDir); len(entries) != 1 {
		t.Errorf("the install wrote into the playbook repository: %d entries", len(entries))
	}
}

func TestInstallGalaxyRequirements_CollectionInstallFails(t *testing.T) {
	stub := newGalaxyStub(t)
	stub.failCollections(t)
	sink := &recordingSink{}
	playbookDir := t.TempDir()
	writeRequirements(t, playbookDir, "requirements.yml")
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{}}

	_, _, err := InstallGalaxyRequirements(t.Context(), sink, in)
	if err == nil {
		t.Fatal("InstallGalaxyRequirements() error = nil, want the collection install failure")
	}
	if len(in.Cache.Manifest) != 0 {
		t.Errorf("a failed install reported %+v", in.Cache.Manifest)
	}

	if got, want := sink.names(), []string{"galaxy_install", "galaxy_install_failed"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("events = %v, want %v", got, want)
	}
	failed := sink.events[1]
	wantFailed := Event{
		Event:  "galaxy_install_failed",
		Task:   "Galaxy Installation Failed",
		Stderr: "ERROR! stub collection install failed\n",
		Failed: true,
	}
	if failed != wantFailed {
		t.Errorf("failure event = %+v, want %+v", failed, wantFailed)
	}

	if calls := stub.lines(t, "calls.log"); len(calls) != 1 {
		t.Errorf("ansible-galaxy invocations = %v, want the collection step only", calls)
	}
}

// Each job's install starts from an empty staging directory: no job seeds another, because a job
// writes no cache another job reads (#933, D7). This test asserted the opposite before, the second
// install seeded from the first one's publish into the project's warm cache; D7 replaced that
// writable cache with the organization's verified, read-only one, whose seeding the tests below
// assert.
func TestInstallGalaxyRequirements_SecondInstallStartsEmpty(t *testing.T) {
	stub := newGalaxyStub(t)
	playbookDir := t.TempDir()
	writeRequirements(t, playbookDir, "requirements.yml")

	for range 2 {
		in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir}
		if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
			t.Fatalf("InstallGalaxyRequirements() error = %v", err)
		}
	}
	var collectionCalls int
	for _, c := range stub.lines(t, "calls.log") {
		if strings.HasPrefix(c, "collection ") {
			collectionCalls++
		}
	}
	if collectionCalls != 2 {
		t.Fatalf("collection installs = %d, want 2", collectionCalls)
	}
	for _, seen := range stub.lines(t, "seen.collection") {
		if strings.TrimSpace(seen) != "" {
			t.Errorf("a collection install started with %q in staging, want an empty dir", seen)
		}
	}
}

func TestInstallGalaxyRequirements_SinkErrorDoesNotFailInstall(t *testing.T) {
	newGalaxyStub(t)
	sink := &recordingSink{err: errors.New("event store unavailable")}
	playbookDir := t.TempDir()
	writeRequirements(t, playbookDir, "requirements.yml")
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir}

	if _, _, err := InstallGalaxyRequirements(t.Context(), sink, in); err != nil {
		t.Fatalf("InstallGalaxyRequirements() error = %v, want an event failure to be logged and ignored", err)
	}
	if len(sink.events) != 2 {
		t.Errorf("events attempted = %v, want both install events", sink.names())
	}
}

// cacheReader serves entries from a blob route and counts what it served.
func cacheReader(t *testing.T, blobs map[string][]byte) (*executor.Cache, *int) {
	t.Helper()
	served := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := blobs[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		served++
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return &executor.Cache{Client: executor.NewClient(srv.URL, "job-token", "runner")}, &served
}

func cachedEntry(kind runnercontract.CacheKind, name, version string, body []byte) runnercontract.CacheEntryRef {
	sum := sha256.Sum256(body)
	hexSum := hex.EncodeToString(sum[:])
	return runnercontract.CacheEntryRef{
		CacheEntry: runnercontract.CacheEntry{Kind: kind, Name: name, Version: version, SHA256: hexSum},
		Path:       "/api/v2/runner/jobs/job-1/blob/cache/" + string(kind) + "/" + hexSum,
	}
}

// What the organization's verified cache holds is installed from it first, offline and without
// dependency resolution, and the job output says so before the requirements install the rest
// (#933, D7, AC33).
func TestInstallGalaxyRequirements_InstallsFromTheVerifiedCacheFirst(t *testing.T) {
	stub := newGalaxyStub(t)
	playbookDir := t.TempDir()
	writeFile(t, playbookDir, "requirements.yml", "collections:\n  - name: ansible.posix\n    version: 2.2.2\nroles:\n  - name: geerlingguy.pip\n    version: 3.0.3\n")
	posix := cachedEntry(runnercontract.CacheKindCollection, "ansible.posix", "2.2.2", []byte("posix tarball"))
	role := cachedEntry(runnercontract.CacheKindRole, "geerlingguy.pip", "3.0.3@0123456789abcdef0123456789abcdef01234567", []byte("pip role archive"))
	reader, served := cacheReader(t, map[string][]byte{posix.Path: []byte("posix tarball"), role.Path: []byte("pip role archive")})
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{posix, role}}}
	sink := &recordingSink{}

	if _, _, err := InstallGalaxyRequirements(t.Context(), sink, in); err != nil {
		t.Fatal(err)
	}
	if *served != 2 {
		t.Errorf("served %d cache entries, want the collection and the role", *served)
	}
	cached := stub.lines(t, "cached.log")
	if len(cached) != 2 || !strings.HasPrefix(cached[0], "collection ") || !strings.Contains(cached[0], "ansible-posix-2.2.2.tar.gz") || !strings.HasPrefix(cached[1], "role ") {
		t.Errorf("cached installs = %q", cached)
	}
	if got := strings.Join(sink.names(), ","); got != "galaxy_cache_seeded,galaxy_install,galaxy_install_complete" {
		t.Fatalf("events = %s, want the cache install announced first", got)
	}
	want := Event{Event: "galaxy_cache_seeded", Task: "Galaxy cache reused", Stdout: "Installed 1 collection, 1 role from the organization's verified cache\n"}
	if sink.events[0] != want {
		t.Errorf("seeded event = %+v, want %+v", sink.events[0], want)
	}
}

// collectionTarball builds a collection as ansible-galaxy does, with the collections it needs.
func collectionTarball(t *testing.T, dependencies string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	manifest := `{"collection_info":{"dependencies":` + dependencies + `}}`
	if err := tw.WriteHeader(&tar.Header{Name: "MANIFEST.json", Mode: 0o644, Size: int64(len(manifest))}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, manifest); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// ansible-galaxy does not look at the dependencies of a collection that is already installed. A
// cached collection is therefore used only when the cache supplies what it needs as well.
func TestInstallGalaxyRequirements_ACachedCollectionComesWithItsDependencies(t *testing.T) {
	const needsB, needsC, needsNothing = `{"acme.b":">=1.0.0"}`, `{"acme.c":"*"}`, `{}`
	for _, tt := range []struct {
		name   string
		cached map[string]string
		want   []string
	}{
		{"a dependency the cache does not supply", map[string]string{"a": needsB}, nil},
		{"a dependency the cache supplies", map[string]string{"a": needsB, "b": needsNothing}, []string{"acme-a-1.0.0", "acme-b-1.0.0"}},
		{"a dependency whose own dependency is missing", map[string]string{"a": needsB, "b": needsC, "d": needsNothing}, []string{"acme-d-1.0.0"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stub := newGalaxyStub(t)
			playbookDir := t.TempDir()
			blobs := map[string][]byte{}
			var entries []runnercontract.CacheEntryRef
			requirements := "collections:\n"
			for _, name := range []string{"a", "b", "d"} {
				dependencies, ok := tt.cached[name]
				if !ok {
					continue
				}
				body := collectionTarball(t, dependencies)
				entry := cachedEntry(runnercontract.CacheKindCollection, "acme."+name, "1.0.0", body)
				// Collections without dependencies have the same bytes here, so each gets its own path.
				entry.Path += "-" + name
				blobs[entry.Path] = body
				entries = append(entries, entry)
				requirements += "  - name: acme." + name + "\n    version: 1.0.0\n"
			}
			writeFile(t, playbookDir, "requirements.yml", requirements)
			reader, _ := cacheReader(t, blobs)
			in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{Reader: reader, Entries: entries}}
			if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, line := range stub.lines(t, "cached.log") {
				for field := range strings.FieldsSeq(line) {
					if strings.HasSuffix(field, ".tar.gz") {
						got = append(got, strings.TrimSuffix(filepath.Base(field), ".tar.gz"))
					}
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("installed from the cache = %q, want %q", got, tt.want)
			}
			if calls := stub.lines(t, "calls.log"); len(calls) == 0 {
				t.Error("the requirements were not installed from their sources")
			}
		})
	}
}

// An entry that does not verify is never installed: the requirements install it from its source.
func TestInstallGalaxyRequirements_AnAlteredEntryIsLeftToItsSource(t *testing.T) {
	stub := newGalaxyStub(t)
	playbookDir := t.TempDir()
	writeRequirements(t, playbookDir, "requirements.yml")
	posix := cachedEntry(runnercontract.CacheKindCollection, "ansible.posix", "2.2.2", []byte("the verified tarball"))
	reader, _ := cacheReader(t, map[string][]byte{posix.Path: []byte("a substituted tarball")})
	sink := &recordingSink{}
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{posix}}}
	if _, _, err := InstallGalaxyRequirements(t.Context(), sink, in); err != nil {
		t.Fatal(err)
	}
	if cached := stub.lines(t, "cached.log"); cached != nil {
		t.Errorf("an entry that does not verify was installed: %q", cached)
	}
	if slices.Contains(sink.names(), "galaxy_cache_seeded") {
		t.Errorf("events = %v, want no seeded event when nothing came from the cache", sink.names())
	}
}

// What the requirements installed beyond the cache is reported for the populator: Galaxy
// collections and roles by name and version, and a git source pinned to a full commit; what came
// from the cache is not reported again.
func TestInstallGalaxyRequirements_ReportsWhatItInstalledBeyondTheCache(t *testing.T) {
	stub := newGalaxyStub(t)
	writeFile(t, stub.dir, "installs", "ansible posix 2.2.2\ncommunity general 9.4.0\n")
	writeFile(t, stub.dir, "roles", "geerlingguy.docker 7.4.1\n")
	playbookDir := t.TempDir()
	const commit = "0123456789abcdef0123456789abcdef01234567"
	writeFile(t, playbookDir, "requirements.yml", "collections:\n  - name: ansible.posix\n    version: 2.2.2\n  - community.general\n  - name: https://github.com/example/c.git\n    type: git\n    version: "+commit+"\nroles:\n  - geerlingguy.docker\n")
	posix := cachedEntry(runnercontract.CacheKindCollection, "ansible.posix", "2.2.2", []byte("posix"))
	reader, _ := cacheReader(t, map[string][]byte{posix.Path: []byte("posix")})
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{posix}}}
	if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range in.Cache.Manifest {
		got[string(e.Kind)+" "+e.Name+" "+e.Version] = true
	}
	want := map[string]bool{
		"collection community.general 9.4.0":             true,
		"role geerlingguy.docker 7.4.1":                  true,
		"git https://github.com/example/c.git " + commit: true,
	}
	if len(got) != len(want) {
		t.Errorf("manifest = %v, want %v", got, want)
	}
	for k := range want {
		if !got[k] {
			t.Errorf("manifest lacks %q: %v", k, got)
		}
	}
}

// A git source pinned to a commit the cache holds installs from its verified archive: the
// requirements the install runs point it at the archive's directory.
func TestInstallGalaxyRequirements_CachedGitSourceInstallsFromItsArchive(t *testing.T) {
	stub := newGalaxyStub(t)
	playbookDir := t.TempDir()
	const commit = "0123456789abcdef0123456789abcdef01234567"
	writeFile(t, playbookDir, "requirements.yml", "collections:\n  - name: https://github.com/example/c.git\n    type: git\n    version: "+commit+"\n")
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	// git archive writes the commit as a global PAX comment.
	if err := tw.WriteHeader(&tar.Header{Name: "pax_global_header", Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": commit}}); err != nil {
		t.Fatal(err)
	}
	_ = tw.WriteHeader(&tar.Header{Name: "source/galaxy.yml", Mode: 0o644, Size: 8, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("name: c\n"))
	_ = tw.Close()
	_ = gz.Close()
	git := cachedEntry(runnercontract.CacheKindGit, "https://github.com/example/c.git", commit, archive.Bytes())
	reader, _ := cacheReader(t, map[string][]byte{git.Path: archive.Bytes()})
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{git}}}
	if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
		t.Fatal(err)
	}
	req := strings.Join(stub.lines(t, "req.collection"), "\n")
	if !strings.Contains(req, "type: dir") || strings.Contains(req, "github.com") || !strings.Contains(req, filepath.Join(in.JobDir, "galaxy", "cached")) {
		t.Errorf("the requirements installed were %q, want the git source pointed at its cached archive", req)
	}
	if len(in.Cache.Manifest) != 0 {
		t.Errorf("a git source from the cache was reported: %+v", in.Cache.Manifest)
	}
}

func TestInstallGalaxyRequirements_CachedGitLinkFallsBackToGit(t *testing.T) {
	stub := newGalaxyStub(t)
	playbookDir := t.TempDir()
	const commit = "0123456789abcdef0123456789abcdef01234567"
	const repo = "https://github.com/example/c.git"
	writeFile(t, playbookDir, "requirements.yml", "collections:\n  - name: "+repo+"\n    type: git\n    version: "+commit+"\n")

	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	for _, entry := range []struct {
		header tar.Header
		body   string
	}{
		{tar.Header{Name: "pax_global_header", Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": commit}}, ""},
		{tar.Header{Name: "source/galaxy.yml", Mode: 0o644, Size: 8, Typeflag: tar.TypeReg}, "name: c\n"},
		{tar.Header{Name: "source/plugins/modules/implementation.py", Mode: 0o644, Size: 7, Typeflag: tar.TypeReg}, "# code\n"},
		{tar.Header{Name: "source/plugins/modules/example.py", Linkname: "implementation.py", Mode: 0o777, Typeflag: tar.TypeSymlink}, ""},
	} {
		if err := tw.WriteHeader(&entry.header); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}

	git := cachedEntry(runnercontract.CacheKindGit, repo, commit, archive.Bytes())
	reader, _ := cacheReader(t, map[string][]byte{git.Path: archive.Bytes()})
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{git}}}
	sink := &recordingSink{}
	if _, _, err := InstallGalaxyRequirements(t.Context(), sink, in); err != nil {
		t.Fatal(err)
	}
	req := strings.Join(stub.lines(t, "req.collection"), "\n")
	if !strings.Contains(req, "type: git") || !strings.Contains(req, repo) || !strings.Contains(req, commit) {
		t.Errorf("installed from %q, want the original pinned Git requirement", req)
	}
	if slices.Contains(sink.names(), "galaxy_cache_seeded") {
		t.Error("the archive with a symbolic link was reported as a verified cache hit")
	}
}

func TestInstallGalaxyRequirements_OversizedCachedGitFileFallsBackToGit(t *testing.T) {
	stub := newGalaxyStub(t)
	playbookDir := t.TempDir()
	const commit = "0123456789abcdef0123456789abcdef01234567"
	const repo = "https://github.com/example/c.git"
	writeFile(t, playbookDir, "requirements.yml", "collections:\n  - name: "+repo+"\n    type: git\n    version: "+commit+"\n")

	var archive bytes.Buffer
	gz, err := gzip.NewWriterLevel(&archive, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "source/data", Mode: 0o644, Size: 256<<20 + 1, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1<<20)
	for range 256 {
		if _, err := tw.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tw.Write([]byte("!")); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}

	git := cachedEntry(runnercontract.CacheKindGit, repo, commit, archive.Bytes())
	reader, _ := cacheReader(t, map[string][]byte{git.Path: archive.Bytes()})
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{git}}}
	sink := &recordingSink{}
	if _, _, err := InstallGalaxyRequirements(t.Context(), sink, in); err != nil {
		t.Fatal(err)
	}
	req := strings.Join(stub.lines(t, "req.collection"), "\n")
	if !strings.Contains(req, "type: git") || !strings.Contains(req, repo) || !strings.Contains(req, commit) {
		t.Errorf("installed from %q, want the original pinned Git requirement", req)
	}
	if slices.Contains(sink.names(), "galaxy_cache_seeded") {
		t.Error("the incomplete archive was reported as a verified cache hit")
	}
}

// hang makes every ansible-galaxy invocation block, the way a git requirement on an
// unreachable host does.
func (s *galaxyStub) hang(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, "hang"), nil, 0o600); err != nil {
		t.Fatalf("arming stub hang: %v", err)
	}
}

// shortGalaxyDeadline shrinks the install deadline for one test.
func shortGalaxyDeadline(t *testing.T, d time.Duration) {
	t.Helper()
	old := galaxyInstallTimeout
	galaxyInstallTimeout = d
	t.Cleanup(func() { galaxyInstallTimeout = old })
}

// A requirement that never finishes must not hold a runner slot for ever: the install
// is stopped at its deadline and reported as failed with the reason.
func TestInstallGalaxyRequirements_HungInstallIsStoppedAtTheDeadline(t *testing.T) {
	stub := newGalaxyStub(t)
	stub.hang(t)
	shortGalaxyDeadline(t, 300*time.Millisecond)
	sink := &recordingSink{}
	playbookDir := t.TempDir()
	writeRequirements(t, playbookDir, "requirements.yml")
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir}

	start := time.Now()
	_, _, err := InstallGalaxyRequirements(t.Context(), sink, in)
	if err == nil || !strings.Contains(err.Error(), "did not finish within") {
		t.Fatalf("InstallGalaxyRequirements() error = %v, want one naming the deadline", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("the hung install held on for %s, want it stopped at the 300ms deadline", elapsed)
	}
	if got := strings.Join(sink.names(), ","); got != "galaxy_install,galaxy_install_failed" {
		t.Fatalf("events = %s, want galaxy_install,galaxy_install_failed", got)
	}
	if failed := sink.events[1]; !failed.Failed || !strings.Contains(failed.Stderr, "did not finish within") {
		t.Errorf("failure event = %+v, want it marked failed and naming the deadline", failed)
	}
}

func TestInstallGalaxyRequirements_CancellationStopsTheInstall(t *testing.T) {
	stub := newGalaxyStub(t)
	stub.hang(t)
	sink := &recordingSink{}
	playbookDir := t.TempDir()
	writeRequirements(t, playbookDir, "requirements.yml")
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir}

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, _, err := InstallGalaxyRequirements(ctx, sink, in)
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("InstallGalaxyRequirements() error = %v, want the cancellation", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("the cancelled install held on for %s", elapsed)
	}
	if len(sink.events) != 2 || !strings.Contains(sink.events[1].Stderr, "cancelled") {
		t.Errorf("events = %+v, want a failure event saying the job was cancelled", sink.events)
	}
}

// The extra environment reaches both ansible-galaxy steps; without any, they inherit the
// process environment untouched, which is the platform runner's behaviour.
func TestInstallGalaxyRequirements_ExtraEnvReachesAnsibleGalaxy(t *testing.T) {
	tests := []struct {
		name string
		env  []string
		want string
	}{
		{"job ansible.cfg passed by the agent", []string{"ANSIBLE_CONFIG=/tmp/job/ansible.cfg"}, "/tmp/job/ansible.cfg"},
		{"no extra environment", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ANSIBLE_CONFIG", "")
			stub := newGalaxyStub(t)
			playbookDir := t.TempDir()
			writeRequirements(t, playbookDir, "requirements.yml")
			in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Env: append(ansible.InheritedEnv(), tt.env...)}

			if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
				t.Fatalf("InstallGalaxyRequirements() error = %v", err)
			}
			for _, kind := range []string{"collection", "role"} {
				if got := stub.lines(t, "config."+kind); len(got) != 1 || got[0] != tt.want {
					t.Errorf("ansible-galaxy %s install saw ANSIBLE_CONFIG = %q, want %q", kind, got, tt.want)
				}
			}
		})
	}
}

// A cached install that fails is discarded, so the requirements install everything from their
// sources into an empty staging directory and the job output does not claim reuse. This test
// asserted the same of a half-copied warm cache before; the warm cache is gone (#933, D7), and a
// failed install from the verified cache is the case that remains.
func TestInstallGalaxyRequirements_FailedCachedInstallStartsFromAnEmptyStagingDir(t *testing.T) {
	stub := newGalaxyStub(t)
	writeFile(t, stub.dir, "fail_cached", "")
	playbookDir := t.TempDir()
	writeRequirements(t, playbookDir, "requirements.yml")
	posix := cachedEntry(runnercontract.CacheKindCollection, "ansible.posix", "2.2.2", []byte("posix"))
	reader, _ := cacheReader(t, map[string][]byte{posix.Path: []byte("posix")})
	sink := &recordingSink{}
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{posix}}}
	if _, _, err := InstallGalaxyRequirements(t.Context(), sink, in); err != nil {
		t.Fatalf("InstallGalaxyRequirements() error = %v", err)
	}
	seen := stub.lines(t, "seen.collection")
	if len(seen) != 1 || strings.TrimSpace(seen[0]) != "" {
		t.Errorf("the install started with %q in staging, want an empty dir after the failed cached install", seen)
	}
	if slices.Contains(sink.names(), "galaxy_cache_seeded") {
		t.Errorf("events = %v, want no galaxy_cache_seeded after a discarded install", sink.names())
	}
}

// gitSourceArchive is a cached git source's archive: the repository at a commit under source/.
func gitSourceArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Name: "source/" + name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	return archive.Bytes()
}

// resolvesTo is a ref resolver that answers every ref of repo with commit and records what it was
// asked.
func resolvesTo(repo, commit string, asked *[]string) func(context.Context, string, string) (string, error) {
	return func(_ context.Context, r, ref string) (string, error) {
		*asked = append(*asked, r+" "+ref)
		if r != repo {
			return "", errors.New("unknown repository")
		}
		return commit, nil
	}
}

// A git source on a branch is keyed by the commit the branch resolves to when the job runs (#933,
// D7): the job reports the repository, without the subdirectory it installs from, at that commit,
// so the populator clones exactly what was installed.
func TestInstallGalaxyRequirements_ABranchSourceIsReportedAtItsResolvedCommit(t *testing.T) {
	newGalaxyStub(t)
	playbookDir := t.TempDir()
	const commit = "89abcdef0123456789abcdef0123456789abcdef"
	writeFile(t, playbookDir, "requirements.yml", "collections:\n  - name: https://github.com/example/c.git#/collections/c/\n    type: git\n    version: galaxy\n")
	var asked []string
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{}, ResolveRef: resolvesTo("https://github.com/example/c.git", commit, &asked)}
	if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(asked, []string{"https://github.com/example/c.git galaxy"}) {
		t.Errorf("resolved %q, want the branch of the repository", asked)
	}
	want := []runnercontract.CacheEntry{{Kind: runnercontract.CacheKindGit, Name: "https://github.com/example/c.git", Version: commit}}
	if !manifestIs(in.Cache.Manifest, want) {
		t.Errorf("manifest = %+v, want %+v", in.Cache.Manifest, want)
	}
}

// A git source on a branch whose current commit the cache holds installs from the verified archive,
// from the subdirectory the requirement names, and the job output says the cache supplied it.
func TestInstallGalaxyRequirements_ABranchSourceInstallsFromTheCachedCommit(t *testing.T) {
	stub := newGalaxyStub(t)
	playbookDir := t.TempDir()
	const commit = "89abcdef0123456789abcdef0123456789abcdef"
	writeFile(t, playbookDir, "requirements.yml", "collections:\n  - name: git+https://github.com/example/c.git#/collections/c/\n    type: git\n    version: galaxy\n")
	archive := gitSourceArchive(t, map[string]string{"collections/c/galaxy.yml": "name: c\n"})
	git := cachedEntry(runnercontract.CacheKindGit, "https://github.com/example/c.git", commit, archive)
	reader, _ := cacheReader(t, map[string][]byte{git.Path: archive})
	var asked []string
	sink := &recordingSink{}
	in := GalaxyInstall{
		JobDir: t.TempDir(), RepoDir: playbookDir,
		Cache:      &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{git}},
		ResolveRef: resolvesTo("https://github.com/example/c.git", commit, &asked),
	}
	if _, _, err := InstallGalaxyRequirements(t.Context(), sink, in); err != nil {
		t.Fatal(err)
	}
	req := strings.Join(stub.lines(t, "req.collection"), "\n")
	wantDir := filepath.Join(in.JobDir, "galaxy", "cached", "git-"+git.SHA256, "source", "collections", "c")
	if !strings.Contains(req, "type: dir") || strings.Contains(req, "github.com") || !strings.Contains(req, wantDir) {
		t.Errorf("the requirements installed were %q, want the source pointed at %s", req, wantDir)
	}
	if len(in.Cache.Manifest) != 0 {
		t.Errorf("a git source from the cache was reported: %+v", in.Cache.Manifest)
	}
	if len(sink.events) == 0 || sink.events[0].Stdout != "Installed 1 git source from the organization's verified cache\n" {
		t.Errorf("events = %+v, want the cached git source announced first", sink.events)
	}
}

// A branch that moved since its commit was cached installs from its source, and the new commit is
// reported for the populator.
func TestInstallGalaxyRequirements_ABranchThatMovedInstallsFromItsSource(t *testing.T) {
	stub := newGalaxyStub(t)
	playbookDir := t.TempDir()
	const cachedCommit = "0123456789abcdef0123456789abcdef01234567"
	const current = "89abcdef0123456789abcdef0123456789abcdef"
	writeFile(t, playbookDir, "requirements.yml", "collections:\n  - name: https://github.com/example/c.git\n    type: git\n    version: main\n")
	archive := gitSourceArchive(t, map[string]string{"galaxy.yml": "name: c\n"})
	git := cachedEntry(runnercontract.CacheKindGit, "https://github.com/example/c.git", cachedCommit, archive)
	reader, _ := cacheReader(t, map[string][]byte{git.Path: archive})
	var asked []string
	in := GalaxyInstall{
		JobDir: t.TempDir(), RepoDir: playbookDir,
		Cache:      &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{git}},
		ResolveRef: resolvesTo("https://github.com/example/c.git", current, &asked),
	}
	if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
		t.Fatal(err)
	}
	if req := strings.Join(stub.lines(t, "req.collection"), "\n"); !strings.Contains(req, "github.com/example/c.git") {
		t.Errorf("the requirements installed were %q, want the source as written", req)
	}
	want := []runnercontract.CacheEntry{{Kind: runnercontract.CacheKindGit, Name: "https://github.com/example/c.git", Version: current}}
	if !manifestIs(in.Cache.Manifest, want) {
		t.Errorf("manifest = %+v, want %+v", in.Cache.Manifest, want)
	}
}

// A ref that cannot be resolved leaves the source to ansible-galaxy and reports nothing for it.
func TestInstallGalaxyRequirements_AnUnresolvedRefIsNotCached(t *testing.T) {
	stub := newGalaxyStub(t)
	playbookDir := t.TempDir()
	writeFile(t, playbookDir, "requirements.yml", "collections:\n  - name: https://github.com/example/c.git\n    type: git\n    version: main\n")
	in := GalaxyInstall{
		JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{},
		ResolveRef: func(context.Context, string, string) (string, error) { return "", errors.New("unreachable") },
	}
	if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
		t.Fatal(err)
	}
	if len(stub.lines(t, "calls.log")) == 0 {
		t.Error("the requirements were not installed")
	}
	if len(in.Cache.Manifest) != 0 {
		t.Errorf("an unresolved ref was reported: %+v", in.Cache.Manifest)
	}
}

// A requirement whose subdirectory would leave the archive is never pointed into it.
func TestInstallGalaxyRequirements_ASubdirectoryCannotLeaveTheArchive(t *testing.T) {
	stub := newGalaxyStub(t)
	playbookDir := t.TempDir()
	const commit = "89abcdef0123456789abcdef0123456789abcdef"
	writeFile(t, playbookDir, "requirements.yml", "collections:\n  - name: https://github.com/example/c.git#/../../../etc/\n    type: git\n    version: "+commit+"\n")
	archive := gitSourceArchive(t, map[string]string{"galaxy.yml": "name: c\n"})
	git := cachedEntry(runnercontract.CacheKindGit, "https://github.com/example/c.git", commit, archive)
	reader, _ := cacheReader(t, map[string][]byte{git.Path: archive})
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{git}}}
	if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
		t.Fatal(err)
	}
	if req := strings.Join(stub.lines(t, "req.collection"), "\n"); strings.Contains(req, "type: dir") {
		t.Errorf("the requirements installed were %q, want the escaping subdirectory left to its source", req)
	}
}

// manifestIs compares a manifest by kind, name and version.
func manifestIs(got, want []runnercontract.CacheEntry) bool {
	key := func(e runnercontract.CacheEntry) string { return string(e.Kind) + " " + e.Name + " " + e.Version }
	return slices.EqualFunc(got, want, func(a, b runnercontract.CacheEntry) bool { return key(a) == key(b) })
}

// git ls-remote resolves a branch, an annotated tag to the commit it points at, and no version to
// the default branch.
func TestLsRemoteResolvesBranchesTagsAndTheDefaultBranch(t *testing.T) {
	repo := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...) //nolint:gosec // G204: the test's own git commands
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q", "-b", "main")
	git("commit", "-q", "--allow-empty", "-m", "first")
	first := git("rev-parse", "HEAD")
	git("tag", "-a", "v1", "-m", "v1")
	git("checkout", "-q", "-b", "galaxy")
	git("commit", "-q", "--allow-empty", "-m", "second")
	second := git("rev-parse", "HEAD")
	git("checkout", "-q", "main")

	in := GalaxyInstall{}
	for ref, want := range map[string]string{"galaxy": second, "v1": first, "": first} {
		got, err := in.lsRemote(t.Context(), "file://"+repo, ref)
		if err != nil || got != want {
			t.Errorf("lsRemote(%q) = %q, %v, want %q", ref, got, err, want)
		}
	}
	if _, err := in.lsRemote(t.Context(), "file://"+repo, "missing"); err == nil {
		t.Error("a ref the repository lacks resolved")
	}
	if _, err := in.lsRemote(t.Context(), "--upload-pack=touch /tmp/x", ""); err == nil {
		t.Error("an option was taken for a repository")
	}
}

// A collection installed from a git source is not reported as a Galaxy collection: ansible-galaxy
// writes its source metadata (<fqcn>-<version>.info) only for a collection from a Galaxy server,
// and the git source itself is what the populator promotes.
func TestInstallGalaxyRequirements_ACollectionFromAGitSourceIsNotReportedAsAGalaxyCollection(t *testing.T) {
	stub := newGalaxyStub(t)
	writeFile(t, stub.dir, "installs", "stackweaver e2e 1.0.0 git\nansible posix 2.2.2\n")
	playbookDir := t.TempDir()
	const commit = "89abcdef0123456789abcdef0123456789abcdef"
	writeFile(t, playbookDir, "requirements.yml", "collections:\n  - name: https://github.com/example/c.git#/e2e/\n    type: git\n    version: galaxy\n  - ansible.posix\n")
	var asked []string
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: playbookDir, Cache: &GalaxyCache{}, ResolveRef: resolvesTo("https://github.com/example/c.git", commit, &asked)}
	if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
		t.Fatal(err)
	}
	want := []runnercontract.CacheEntry{
		{Kind: runnercontract.CacheKindCollection, Name: "ansible.posix", Version: "2.2.2"},
		{Kind: runnercontract.CacheKindGit, Name: "https://github.com/example/c.git", Version: commit},
	}
	if !manifestIs(in.Cache.Manifest, want) {
		t.Errorf("manifest = %+v, want %+v", in.Cache.Manifest, want)
	}
}

// Which version runs may not depend on what the cache holds. ansible-galaxy keeps the first file's
// role and the last file's collection, so content the files name at different versions is left to its
// source, and so are the roles when several files name some. Other collections still come from the cache.
func TestInstallGalaxyRequirements_VersionsTheFilesDisagreeOnAreNotSeeded(t *testing.T) {
	stub := newGalaxyStub(t)
	repo := t.TempDir()
	writeFile(t, repo, "roles/requirements.yml", "- name: acme.base\n  version: 1.0.0\n- name: acme.same\n  version: 1.0.0\n")
	writeFile(t, repo, "collections/requirements.yml", "collections:\n  - name: acme.tools\n    version: 1.0.0\n  - name: acme.other\n    version: 1.0.0\n")
	writeFile(t, repo, "requirements.yml", "collections:\n  - name: acme.tools\n    version: 2.0.0\nroles:\n  - acme.base\n  - name: acme.same\n    version: 1.0.0\n")
	const commit = "@0123456789abcdef0123456789abcdef01234567"
	blobs := map[string][]byte{}
	var entries []runnercontract.CacheEntryRef
	for _, e := range []struct {
		kind          runnercontract.CacheKind
		name, version string
	}{
		{runnercontract.CacheKindRole, "acme.base", "1.0.0" + commit},
		{runnercontract.CacheKindRole, "acme.base", "2.0.0" + commit},
		{runnercontract.CacheKindRole, "acme.same", "1.0.0" + commit},
		{runnercontract.CacheKindCollection, "acme.tools", "1.0.0"},
		{runnercontract.CacheKindCollection, "acme.tools", "2.0.0"},
		{runnercontract.CacheKindCollection, "acme.other", "1.0.0"},
	} {
		body := []byte(e.name + e.version)
		entry := cachedEntry(e.kind, e.name, e.version, body)
		entries, blobs[entry.Path] = append(entries, entry), body
	}
	reader, served := cacheReader(t, blobs)
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo, Cache: &GalaxyCache{Reader: reader, Entries: entries}}
	if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
		t.Fatal(err)
	}
	cached := strings.Join(stub.lines(t, "cached.log"), "\n")
	if *served != 1 || !strings.Contains(cached, "acme-other-1.0.0") || strings.Contains(cached, "acme-tools") {
		t.Errorf("seeded %d entries, collections %q; want acme.other alone", *served, cached)
	}
}

// A git source installs from the cache whichever of the requirements files names it.
func TestInstallGalaxyRequirements_CachedGitSourcesOfEveryFile(t *testing.T) {
	stub := newGalaxyStub(t)
	repo := t.TempDir()
	archive := gitSourceArchive(t, map[string]string{"source/galaxy.yml": "name: c\n"})
	const commit = "0123456789abcdef0123456789abcdef01234567"
	blobs := map[string][]byte{}
	var entries []runnercontract.CacheEntryRef
	for file, url := range map[string]string{"collections/requirements.yml": "https://github.com/example/a.git", "requirements.yml": "https://github.com/example/b.git"} {
		writeFile(t, repo, file, "collections:\n  - name: "+url+"\n    type: git\n    version: "+commit+"\n")
		entry := cachedEntry(runnercontract.CacheKindGit, url, commit, archive)
		entries, blobs[entry.Path] = append(entries, entry), archive
	}
	reader, _ := cacheReader(t, blobs)
	in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo, Cache: &GalaxyCache{Reader: reader, Entries: entries}}
	if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
		t.Fatal(err)
	}
	for _, call := range stub.lines(t, "calls.log") {
		if strings.HasPrefix(call, "collection ") && !strings.Contains(call, "/galaxy/requirements-") {
			t.Errorf("%q installs from the source, want the cached archive", call)
		}
	}
	if len(in.Cache.Manifest) != 0 {
		t.Errorf("sources from the cache were reported: %+v", in.Cache.Manifest)
	}
}

// A role from one file can be another file's role under the same name: a fork, the name,version form,
// or a dependency of a cached role. Roles that more than one file names all come from their sources.
func TestInstallGalaxyRequirements_RolesOfSeveralFilesAreNotSeeded(t *testing.T) {
	const upstream = "roles:\n  - name: acme.base\n    version: 1.0.0\n"
	for _, tt := range []struct {
		name, first string
		wantServed  int
	}{
		{"a fork under the same name", "- src: https://github.com/example/fork.git\n  scm: git\n  name: acme.base\n  version: 1.0.0\n", 0},
		{"the name and version in one string", "- acme.base,0.9.0\n", 0},
		{"a role that may be a dependency", "- acme.other\n", 0},
		{"a file without roles", "collections: []\n", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			newGalaxyStub(t)
			repo := t.TempDir()
			writeFile(t, repo, "roles/requirements.yml", tt.first)
			writeFile(t, repo, "requirements.yml", upstream)
			role := cachedEntry(runnercontract.CacheKindRole, "acme.base", "1.0.0@0123456789abcdef0123456789abcdef01234567", []byte("role"))
			reader, served := cacheReader(t, map[string][]byte{role.Path: []byte("role")})
			in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo, Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{role}}}
			if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
				t.Fatal(err)
			}
			if *served != tt.wantServed {
				t.Errorf("seeded %d roles from the cache, want %d", *served, tt.wantServed)
			}
		})
	}
}
