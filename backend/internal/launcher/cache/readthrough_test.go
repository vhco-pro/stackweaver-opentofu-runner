// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fakeSource is the API's GET /runner/cache route: what it holds per organization, and how often it
// was asked.
type fakeSource struct {
	objects map[string][]byte // org/kind/sha -> body
	fetches int
}

func (s *fakeSource) Fetch(_ context.Context, org string, kind runnercontract.CacheKind, sum string) (io.ReadCloser, error) {
	s.fetches++
	b, ok := s.objects[org+"/"+string(kind)+"/"+sum]
	if !ok {
		return nil, ErrNotCached
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func descriptor(org string, entries ...runnercontract.CacheEntry) *runnercontract.CacheDescriptor {
	d := &runnercontract.CacheDescriptor{OrganizationID: org, AgentPoolID: poolA}
	for _, e := range entries {
		d.Entries = append(d.Entries, runnercontract.CacheEntryRef{CacheEntry: e})
	}
	return d
}

const (
	orgA  = "11111111-1111-1111-1111-111111111111"
	poolA = "aaaaaaaa-1111-1111-1111-111111111111"
	poolB = "bbbbbbbb-1111-1111-1111-111111111111"
)

// A job's mount is its pool's directory: neither what another pool's jobs left on the node nor what
// the layout without pools holds is in it, and a descriptor without a pool prepares none.
func TestReadThrough_MountsOnlyThePoolsEntries(t *testing.T) {
	mine, others, old := []byte("pool A's provider"), []byte("pool B's provider"), []byte("a provider of the old layout")
	entry := func(b []byte) runnercontract.CacheEntry {
		return runnercontract.CacheEntry{Kind: runnercontract.CacheKindProvider, SHA256: digest(b)}
	}
	src := &fakeSource{objects: map[string][]byte{orgA + "/provider/" + digest(mine): mine, orgA + "/provider/" + digest(others): others}}
	rt := &ReadThrough{Dir: t.TempDir(), Source: src}
	legacy := filepath.Join(rt.Dir, orgA, "provider")
	if err := os.MkdirAll(legacy, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, digest(old)), old, 0o600); err != nil {
		t.Fatal(err)
	}
	forB := descriptor(orgA, entry(others))
	forB.AgentPoolID = poolB
	if _, err := rt.Prepare(t.Context(), forB); err != nil {
		t.Fatal(err)
	}

	prepared, err := rt.PrepareJob(t.Context(), descriptor(orgA, entry(mine)))
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(rt.Dir, prepared.Subpath); prepared.Dir != want || prepared.Subpath != orgA+"/"+poolA {
		t.Errorf("mounts %s, subpath %s; want the pool's directory", prepared.Dir, prepared.Subpath)
	}
	var mounted []string
	if err := filepath.WalkDir(prepared.Dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			mounted = append(mounted, filepath.Base(path))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(mounted) != 1 || mounted[0] != digest(mine) {
		t.Errorf("the mount holds %v, want only %s", mounted, digest(mine))
	}

	for _, pool := range []string{"", "..", "not-a-pool"} {
		d := descriptor(orgA, entry(mine))
		d.AgentPoolID = pool
		if prepared, err := rt.PrepareJob(t.Context(), d); err == nil {
			t.Errorf("pool %q prepared the mount %q", pool, prepared.Dir)
		}
	}
}

func TestReadThrough_PlacesOnlyVerifiedEntriesUnderThePool(t *testing.T) {
	good := []byte("tofu 1.10.0 linux_amd64 zip")
	forged := []byte("not what the key says")
	src := &fakeSource{objects: map[string][]byte{
		orgA + "/tofu/" + digest(good):                            good,
		orgA + "/provider/" + digest([]byte("the real provider")): forged,
	}}
	rt := &ReadThrough{Dir: t.TempDir(), Source: src}
	d := descriptor(orgA,
		runnercontract.CacheEntry{Kind: runnercontract.CacheKindTofu, Name: "tofu", Version: "1.10.0", SHA256: digest(good)},
		runnercontract.CacheEntry{Kind: runnercontract.CacheKindProvider, Name: "registry.opentofu.org/hashicorp/null", SHA256: digest([]byte("the real provider"))},
		runnercontract.CacheEntry{Kind: runnercontract.CacheKindCollection, Name: "ansible.posix", SHA256: digest([]byte("absent"))},
	)
	dir, err := rt.Prepare(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	if dir != filepath.Join(rt.Dir, orgA, poolA) {
		t.Errorf("the mount source is %s, want the pool's directory", dir)
	}
	got, err := os.ReadFile(filepath.Join(dir, "tofu", digest(good))) //nolint:gosec // G304: the test's own directory
	if err != nil || !bytes.Equal(got, good) {
		t.Fatalf("the verified entry was not placed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "provider", digest([]byte("the real provider")))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an entry whose body does not hash to its key was placed (%v)", err)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "provider"))
	if len(entries) != 0 {
		t.Errorf("the refused entry left %d files behind", len(entries))
	}
	if _, err := os.Stat(filepath.Join(dir, "collection", digest([]byte("absent")))); !errors.Is(err, os.ErrNotExist) {
		t.Error("an entry the API does not hold appeared")
	}
}

func TestReadThrough_SecondJobFetchesNothing(t *testing.T) {
	body := []byte("ansible.posix-2.2.2.tar.gz")
	src := &fakeSource{objects: map[string][]byte{orgA + "/collection/" + digest(body): body}}
	rt := &ReadThrough{Dir: t.TempDir(), Source: src}
	d := descriptor(orgA, runnercontract.CacheEntry{Kind: runnercontract.CacheKindCollection, Name: "ansible.posix", Version: "2.2.2", SHA256: digest(body)})
	if _, err := rt.Prepare(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Prepare(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	if src.fetches != 1 {
		t.Errorf("two jobs on one node fetched %d times, want 1", src.fetches)
	}
}

func TestReadThrough_AnAlteredEntryIsRefetched(t *testing.T) {
	body := []byte("terraform-provider-null zip")
	src := &fakeSource{objects: map[string][]byte{orgA + "/provider/" + digest(body): body}}
	rt := &ReadThrough{Dir: t.TempDir(), Source: src}
	d := descriptor(orgA, runnercontract.CacheEntry{Kind: runnercontract.CacheKindProvider, Name: "null", SHA256: digest(body)})
	dir, err := rt.Prepare(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "provider", digest(body))
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("tampered on the node"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Prepare(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path) //nolint:gosec // G304: the test's own directory
	if !bytes.Equal(got, body) {
		t.Errorf("the altered entry was kept: %q", got)
	}
	if src.fetches != 2 {
		t.Errorf("fetches = %d, want the altered entry fetched again", src.fetches)
	}
}

func TestReadThrough_OrganizationsNeverShareADirectory(t *testing.T) {
	const orgB = "22222222-2222-2222-2222-222222222222"
	body := []byte("same public content")
	src := &fakeSource{objects: map[string][]byte{
		orgA + "/tofu/" + digest(body): body,
		orgB + "/tofu/" + digest(body): body,
	}}
	rt := &ReadThrough{Dir: t.TempDir(), Source: src}
	e := runnercontract.CacheEntry{Kind: runnercontract.CacheKindTofu, Name: "tofu", SHA256: digest(body)}
	dirA, _ := rt.Prepare(t.Context(), descriptor(orgA, e))
	dirB, _ := rt.Prepare(t.Context(), descriptor(orgB, e))
	if dirA == dirB {
		t.Fatal("two organizations got one directory")
	}
	if src.fetches != 2 {
		t.Errorf("fetches = %d: each organization's entry comes from its own prefix", src.fetches)
	}
	if _, err := rt.Prepare(t.Context(), descriptor("../etc", e)); err == nil {
		t.Error("an organization id that is not a UUID was accepted as a directory name")
	}
}

func TestReadThrough_EvictsLeastRecentlyUsedOverTheLimit(t *testing.T) {
	one, two, three := bytes.Repeat([]byte("1"), 40), bytes.Repeat([]byte("2"), 40), bytes.Repeat([]byte("3"), 40)
	src := &fakeSource{objects: map[string][]byte{}}
	for _, b := range [][]byte{one, two, three} {
		src.objects[orgA+"/tofu/"+digest(b)] = b
	}
	rt := &ReadThrough{Dir: t.TempDir(), Source: src, Limit: 100}
	entry := func(b []byte) runnercontract.CacheEntry {
		return runnercontract.CacheEntry{Kind: runnercontract.CacheKindTofu, Name: "tofu", SHA256: digest(b)}
	}
	dir, _ := rt.Prepare(t.Context(), descriptor(orgA, entry(one)))
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(filepath.Join(dir, "tofu", digest(one)), old, old)
	_, _ = rt.Prepare(t.Context(), descriptor(orgA, entry(two)))
	_, _ = rt.Prepare(t.Context(), descriptor(orgA, entry(three)))
	if _, err := os.Stat(filepath.Join(dir, "tofu", digest(one))); !errors.Is(err, os.ErrNotExist) {
		t.Error("the least recently used entry survived going over the limit")
	}
	for _, b := range [][]byte{two, three} {
		if _, err := os.Stat(filepath.Join(dir, "tofu", digest(b))); err != nil {
			t.Errorf("a recent entry was evicted: %v", err)
		}
	}
}

func TestReadThrough_BoundsEntriesOfTheCurrentJob(t *testing.T) {
	const limit = 1 << 20
	for _, sizes := range [][]int{{limit, 2 * limit}, {3 * limit / 4, 3 * limit / 4}} {
		t.Run(fmt.Sprint(sizes), func(t *testing.T) {
			src := &fakeSource{objects: map[string][]byte{}}
			rt := &ReadThrough{Dir: t.TempDir(), Source: src, Limit: limit}
			var entries []runnercontract.CacheEntry
			for i, size := range sizes {
				body := bytes.Repeat([]byte{byte('a' + i)}, size)
				entry := runnercontract.CacheEntry{Kind: runnercontract.CacheKindCollection, SHA256: digest(body)}
				src.objects[orgA+"/collection/"+entry.SHA256] = body
				entries = append(entries, entry)
			}
			dir, err := rt.Prepare(t.Context(), descriptor(orgA, entries...))
			if err != nil {
				t.Fatal(err)
			}
			files, err := os.ReadDir(filepath.Join(dir, "collection"))
			if err != nil {
				t.Fatal(err)
			}
			if len(files) != 1 {
				t.Fatalf("the %d-byte cache retained %d files of sizes %v, want one", limit, len(files), sizes)
			}
			file, err := files[0].Info()
			if err != nil {
				t.Fatal(err)
			}
			if file.Size() > limit {
				t.Errorf("the %d-byte cache retained a %d-byte file", limit, file.Size())
			}
		})
	}
}

func TestReadThrough_LogsAnEntryOverTheLimit(t *testing.T) {
	const limit = 123
	oversized := bytes.Repeat([]byte("x"), limit+1)
	sum := digest(oversized)
	src := &fakeSource{objects: map[string][]byte{orgA + "/collection/" + sum: oversized}}
	var log strings.Builder
	rt := &ReadThrough{Dir: t.TempDir(), Source: src, Limit: limit, Logf: func(format string, args ...any) {
		fmt.Fprintf(&log, format, args...)
	}}
	prepared, err := rt.PrepareJob(t.Context(), descriptor(orgA, runnercontract.CacheEntry{Kind: runnercontract.CacheKindCollection, SHA256: sum}))
	if err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(filepath.Join(prepared.Dir, "collection"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 || prepared.RemoteExhausted || src.fetches != 1 {
		t.Errorf("got %d files, exhausted = %t and %d fetches, want no files, remote access and one fetch",
			len(files), prepared.RemoteExhausted, src.fetches)
	}
	if got := log.String(); !strings.Contains(got, sum) || !strings.Contains(got, "123 bytes") {
		t.Errorf("cache log = %q, want the skipped digest and the limit in bytes", got)
	}
}

func TestReadThrough_PlacedEntriesAreReadOnly(t *testing.T) {
	body := []byte("read only")
	src := &fakeSource{objects: map[string][]byte{orgA + "/tofu/" + digest(body): body}}
	rt := &ReadThrough{Dir: t.TempDir(), Source: src}
	dir, _ := rt.Prepare(t.Context(), descriptor(orgA, runnercontract.CacheEntry{Kind: runnercontract.CacheKindTofu, SHA256: digest(body)}))
	info, err := os.Stat(filepath.Join(dir, "tofu", digest(body)))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o222 != 0 {
		t.Errorf("a placed entry is writable: %v", info.Mode())
	}
}
