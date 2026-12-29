// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package cache

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// fakeCosign writes a cosign stand-in that records its arguments and succeeds unless fail is set.
func fakeCosign(t *testing.T, fail bool) (bin, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	code := 0
	if fail {
		code = 1
	}
	bin = filepath.Join(dir, "cosign")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\n[ %d -eq 0 ] || echo 'error: invalid signature' >&2\nexit %d\n", argsFile, code, code)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { //nolint:gosec // G306: an executable test fixture
		t.Fatal(err)
	}
	return bin, argsFile
}

// releasesServer serves one OpenTofu release: SHA256SUMS listing listed, the cosign signature
// files, the GPG signature by signer (when set), and the zip body served.
func releasesServer(t *testing.T, version string, listed, served []byte, signer *openpgp.Entity) *httptest.Server {
	t.Helper()
	zipName := "tofu_" + version + "_linux_amd64.zip"
	sums := []byte(digest(listed) + "  " + zipName + "\n" + digest([]byte("other")) + "  tofu_" + version + "_darwin_arm64.zip\n")
	files := map[string][]byte{
		"/v" + version + "/tofu_" + version + "_SHA256SUMS":     sums,
		"/v" + version + "/tofu_" + version + "_SHA256SUMS.sig": []byte("signature"),
		"/v" + version + "/tofu_" + version + "_SHA256SUMS.pem": []byte("certificate"),
		"/v" + version + "/" + zipName:                          served,
	}
	if signer != nil {
		var sig bytes.Buffer
		if err := openpgp.DetachSign(&sig, signer, bytes.NewReader(sums), nil); err != nil {
			t.Fatal(err)
		}
		files["/v"+version+"/tofu_"+version+"_SHA256SUMS.gpgsig"] = sig.Bytes()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func tofuEntry(version string) runnercontract.CacheEntry {
	return runnercontract.CacheEntry{Kind: runnercontract.CacheKindTofu, Name: "tofu", Version: version, Platform: "linux_amd64"}
}

func TestTofuVerifier_PromotesASignedMatchingRelease(t *testing.T) {
	zip := []byte("tofu 1.10.6 zip")
	srv := releasesServer(t, "1.10.6", zip, zip, nil)
	cosign, argsFile := fakeCosign(t, false)
	v := &TofuVerifier{ReleasesURL: srv.URL, Cosign: cosign, VerifyTransparencyLog: true}
	a, err := v.Verify(t.Context(), tofuEntry("1.10.6"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if a.SHA256 != digest(zip) || a.Verification != Verified {
		t.Errorf("artifact = %+v", a)
	}
	args, _ := os.ReadFile(argsFile) //nolint:gosec // G304: the fixture's own file
	for _, want := range []string{
		"verify-blob",
		"https://github.com/opentofu/opentofu/.github/workflows/release.yml@refs/heads/v1.10",
		"https://token.actions.githubusercontent.com",
	} {
		if !strings.Contains(string(args), want+"\n") {
			t.Errorf("cosign was not run with %q:\n%s", want, args)
		}
	}
	if strings.Contains(string(args), "insecure-ignore-tlog") {
		t.Error("the transparency log check was skipped with verification on")
	}
}

func TestTofuVerifier_DropsATamperedZipOrABadSignature(t *testing.T) {
	cosign, _ := fakeCosign(t, false)
	srv := releasesServer(t, "1.10.6", []byte("the published zip"), []byte("a substituted zip"), nil)
	v := &TofuVerifier{ReleasesURL: srv.URL, Cosign: cosign, VerifyTransparencyLog: true}
	if _, err := v.Verify(t.Context(), tofuEntry("1.10.6"), t.TempDir()); !errors.Is(err, ErrPoisoned) {
		t.Errorf("a zip that does not match SHA256SUMS: %v, want ErrPoisoned", err)
	}

	bad, _ := fakeCosign(t, true)
	good := releasesServer(t, "1.10.6", []byte("zip"), []byte("zip"), nil)
	v = &TofuVerifier{ReleasesURL: good.URL, Cosign: bad, VerifyTransparencyLog: true}
	if _, err := v.Verify(t.Context(), tofuEntry("1.10.6"), t.TempDir()); !errors.Is(err, ErrPoisoned) {
		t.Errorf("a SHA256SUMS whose signature does not verify: %v, want ErrPoisoned", err)
	}
	if _, err := v.Verify(t.Context(), tofuEntry("../1.10.6"), t.TempDir()); err == nil {
		t.Error("a version that is not one was fetched")
	}
}

// providerRegistry serves the registry protocol for one provider package, signed by signer, whose
// zip body is served.
type providerRegistry struct {
	srv    *httptest.Server
	listed []byte
}

func armoredPublic(t *testing.T, e *openpgp.Entity) string {
	t.Helper()
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Serialize(w); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	return buf.String()
}

func newProviderRegistry(t *testing.T, listedKey, signer *openpgp.Entity, listed, served []byte) *providerRegistry {
	t.Helper()
	const file = "terraform-provider-null_3.2.4_linux_amd64.zip"
	sums := []byte(digest(listed) + "  " + file + "\n")
	var sig bytes.Buffer
	if err := openpgp.DetachSign(&sig, signer, bytes.NewReader(sums), nil); err != nil {
		t.Fatal(err)
	}
	p := &providerRegistry{listed: listed}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/terraform.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"providers.v1":"/v1/providers/"}`))
	})
	mux.HandleFunc("/v1/providers/hashicorp/null/3.2.4/download/linux/amd64", func(w http.ResponseWriter, _ *http.Request) {
		doc := map[string]any{
			"filename": file, "download_url": "/dl/" + file, "shasums_url": "/dl/SHA256SUMS", "shasums_signature_url": "/dl/SHA256SUMS.sig",
			"shasum":       digest(listed),
			"signing_keys": map[string]any{"gpg_public_keys": []map[string]string{{"key_id": "k", "ascii_armor": armoredPublic(t, listedKey)}}},
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/dl/SHA256SUMS", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(sums) })
	mux.HandleFunc("/dl/SHA256SUMS.sig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(sig.Bytes()) })
	mux.HandleFunc("/dl/"+file, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(served) })
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func newKey(t *testing.T, name string) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity(name, "", name+"@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func providerEntry(host string, hashes ...string) runnercontract.CacheEntry {
	return runnercontract.CacheEntry{Kind: runnercontract.CacheKindProvider, Name: host + "/hashicorp/null", Version: "3.2.4", Platform: "linux_amd64", Hashes: hashes}
}

func TestProviderVerifier_PromotesOnlySignedLockedPackages(t *testing.T) {
	key := newKey(t, "publisher")
	zip := []byte("null provider zip")
	reg := newProviderRegistry(t, key, key, zip, zip)
	host := strings.TrimPrefix(reg.srv.URL, "http://")
	v := &ProviderVerifier{Scheme: "http"}

	a, err := v.Verify(t.Context(), providerEntry(host, "h1:irrelevant=", "zh:"+digest(zip)), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if a.SHA256 != digest(zip) {
		t.Errorf("artifact sha = %s", a.SHA256)
	}

	if _, err := v.Verify(t.Context(), providerEntry(host, "zh:"+digest([]byte("another version"))), t.TempDir()); !errors.Is(err, ErrPoisoned) {
		t.Errorf("a package the lock file does not pin: %v, want ErrPoisoned", err)
	}
	if _, err := v.Verify(t.Context(), providerEntry(host), t.TempDir()); err == nil {
		t.Error("a package with no lock file hash was promoted")
	}

	tampered := newProviderRegistry(t, key, key, zip, []byte("a substituted zip"))
	if _, err := v.Verify(t.Context(), providerEntry(strings.TrimPrefix(tampered.srv.URL, "http://"), "zh:"+digest(zip)), t.TempDir()); !errors.Is(err, ErrPoisoned) {
		t.Errorf("a zip that does not match the shasum: %v, want ErrPoisoned", err)
	}
	forged := newProviderRegistry(t, key, newKey(t, "attacker"), zip, zip)
	if _, err := v.Verify(t.Context(), providerEntry(strings.TrimPrefix(forged.srv.URL, "http://"), "zh:"+digest(zip)), t.TempDir()); !errors.Is(err, ErrPoisoned) {
		t.Errorf("shasums signed by a key the registry does not list: %v, want ErrPoisoned", err)
	}
}

func TestProviderVerifier_NetworkMirror(t *testing.T) {
	zip := []byte("mirrored null provider")
	served := zip
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/registry.opentofu.org/hashicorp/null/3.2.4.json":
			_, _ = fmt.Fprintf(w, `{"archives":{"linux_amd64":{"url":"null_3.2.4_linux_amd64.zip","hashes":["zh:%s"]}}}`, digest(zip))
		case "/registry.opentofu.org/hashicorp/null/null_3.2.4_linux_amd64.zip":
			_, _ = w.Write(served)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	v := &ProviderVerifier{NetworkMirror: srv.URL}
	if _, err := v.Verify(t.Context(), providerEntry("registry.opentofu.org", "zh:"+digest(zip)), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	served = []byte("tampered in the mirror")
	if _, err := v.Verify(t.Context(), providerEntry("registry.opentofu.org", "zh:"+digest(zip)), t.TempDir()); !errors.Is(err, ErrPoisoned) {
		t.Errorf("a mirrored zip that does not match: %v, want ErrPoisoned", err)
	}
}

func galaxyServer(t *testing.T, published, served []byte) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v3/collections/ansible/posix/versions/2.2.2/":
			_, _ = fmt.Fprintf(w, `{"download_url":"%s/dl/ansible-posix-2.2.2.tar.gz","artifact":{"filename":"ansible-posix-2.2.2.tar.gz","sha256":"%s"}}`, srv.URL, digest(published))
		case "/dl/ansible-posix-2.2.2.tar.gz":
			_, _ = w.Write(served)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCollectionVerifierOnlyAuthenticatesToGalaxyOrigin(t *testing.T) {
	const token = "Token cache-test-value"
	const artifact = "collection fixture"
	for _, mode := range []string{"same origin", "direct download", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			check := func(w http.ResponseWriter, r *http.Request, want string) {
				if r.Header.Get("Authorization") != want {
					http.Error(w, "unexpected Authorization header", http.StatusForbidden)
					return
				}
				_, _ = fmt.Fprint(w, artifact)
			}
			files := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				check(w, r, "")
			}))
			t.Cleanup(files.Close)
			hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/artifact":
					check(w, r, token)
				case "/redirect":
					if r.Header.Get("Authorization") != token {
						http.Error(w, "missing Authorization header", http.StatusForbidden)
						return
					}
					http.Redirect(w, r, files.URL+"/artifact", http.StatusFound)
				default:
					if r.URL.Path != "/api/v3/collections/acme/tools/versions/1.0.0/" || r.Header.Get("Authorization") != token {
						http.Error(w, "unexpected metadata request", http.StatusForbidden)
						return
					}
					link := "/artifact"
					switch mode {
					case "direct download":
						link = files.URL + "/artifact"
					case "redirect":
						link = "/redirect"
					}
					_, _ = fmt.Fprintf(w, `{"download_url":%q,"artifact":{"sha256":%q}}`, link, digest([]byte(artifact)))
				}
			}))
			t.Cleanup(hub.Close)
			v := CollectionVerifier{Servers: []GalaxyServer{{URL: hub.URL + "/api/", Token: "cache-test-value"}}}
			entry := runnercontract.CacheEntry{Kind: runnercontract.CacheKindCollection, Name: "acme.tools", Version: "1.0.0"}
			if _, err := v.Verify(t.Context(), entry, t.TempDir()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCollectionVerifier_ChecksArtifactSHA256(t *testing.T) {
	tarball := []byte("ansible.posix 2.2.2")
	e := runnercontract.CacheEntry{Kind: runnercontract.CacheKindCollection, Name: "ansible.posix", Version: "2.2.2"}
	good := galaxyServer(t, tarball, tarball)
	a, err := (&CollectionVerifier{Servers: []GalaxyServer{{URL: good.URL + "/api/"}}}).Verify(t.Context(), e, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if a.SHA256 != digest(tarball) {
		t.Errorf("artifact = %+v", a)
	}
	bad := galaxyServer(t, tarball, []byte("a tampered tarball"))
	if _, err := (&CollectionVerifier{Servers: []GalaxyServer{{URL: bad.URL + "/api/"}}}).Verify(t.Context(), e, t.TempDir()); !errors.Is(err, ErrPoisoned) {
		t.Errorf("a tarball that does not match artifact.sha256: %v, want ErrPoisoned", err)
	}
}

type fakeGit struct {
	commit  string
	archive []byte
}

func (g fakeGit) TagCommit(context.Context, string, string) (string, error) { return g.commit, nil }

func (g fakeGit) Archive(_ context.Context, _, commit, dst string) error {
	if commit != g.commit {
		return fmt.Errorf("no commit %s", commit)
	}
	return os.WriteFile(dst, g.archive, 0o600)
}

func TestRoleVerifier_KeysTheArchiveByTheTagsCommit(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	archive := []byte("role archive at the commit")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/roles/":
			_, _ = w.Write([]byte(`{"results":[{"github_user":"geerlingguy","github_repo":"ansible-role-docker"}]}`))
		case "/archive/geerlingguy/ansible-role-docker/" + commit + ".tar.gz":
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	v := &RoleVerifier{
		Servers:    []GalaxyServer{{URL: srv.URL + "/api/"}},
		Git:        fakeGit{commit: commit},
		ArchiveURL: func(u, r, c string) string { return srv.URL + "/archive/" + u + "/" + r + "/" + c + ".tar.gz" },
	}
	a, err := v.Verify(t.Context(), runnercontract.CacheEntry{Kind: runnercontract.CacheKindRole, Name: "geerlingguy.docker", Version: "7.4.1"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if a.SHA256 != digest(archive) || a.Version != "7.4.1@"+commit {
		t.Errorf("artifact = %+v", a)
	}
}

// A version is a plain version or tag. Anything a path or a git ref pattern would interpret is
// refused before the source is asked, and what is fetched stays in the verifier's directory.
func TestGalaxyVerifiersRefuseAVersionThatIsNone(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	asked := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked = true
		_, _ = w.Write([]byte(`{"results":[{"github_user":"u","github_repo":"r"}]}`))
	}))
	t.Cleanup(srv.Close)
	servers := []GalaxyServer{{URL: srv.URL + "/api/"}}
	role := &RoleVerifier{Servers: servers, Git: fakeGit{commit: commit}, ArchiveURL: func(_, _, _ string) string { return srv.URL }}
	collection := &CollectionVerifier{Servers: servers}
	for _, version := range []string{"", "..", "1..2", "../x", "[/../../x]", "v*", "1.0?", `a\b`, "-x", "1 0", "1\n", "release/1.0"} {
		root := t.TempDir()
		dir := filepath.Join(root, "a", "scratch")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		for name, v := range map[string]Verifier{"role": role, "collection": collection} {
			if _, err := v.Verify(t.Context(), runnercontract.CacheEntry{Name: "acme.web", Version: version}, dir); err == nil {
				t.Errorf("%s version %q was accepted", name, version)
			}
		}
		if outside, _ := os.ReadDir(root); len(outside) != 1 {
			t.Errorf("version %q left files outside the scratch directory: %v", version, outside)
		}
	}
	if asked {
		t.Error("the server was asked for a version that is none")
	}
}

// gitFixture is a local repository with one commit that serves any commit by SHA.
func gitFixture(t *testing.T) (repo, commit string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo = t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...) //nolint:gosec // G204: the test's own git fixture
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-q")
	run("config", "uploadpack.allowAnySHA1InWant", "true")
	_ = os.WriteFile(filepath.Join(repo, "galaxy.yml"), []byte("name: c\n"), 0o600)
	run("add", ".")
	run("commit", "-q", "-m", "one")
	return repo, run("rev-parse", "HEAD")
}

func TestGitVerifier_OnlyAnExactCommit(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	v := &GitVerifier{Git: fakeGit{commit: commit, archive: []byte("source at the commit")}}
	e := runnercontract.CacheEntry{Kind: runnercontract.CacheKindGit, Name: "https://git.example.test/org/collection.git", Version: commit}
	a, err := v.Verify(t.Context(), e, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if a.SHA256 == "" || !strings.HasSuffix(a.SourceURL, "@"+commit) {
		t.Errorf("artifact = %+v", a)
	}
	for _, version := range []string{"main", "HEAD", commit[:12], strings.Repeat("0", 40)} {
		e.Version = version
		if _, err := v.Verify(t.Context(), e, t.TempDir()); err == nil {
			t.Errorf("a git source at %q was promoted", version)
		}
	}
}

// A job reports the repository of a git source, so the launcher fetches only an https URL of the
// form the sync clone accepts, never a local path, file, ssh or plain http source.
func TestGitVerifier_RefusesARepositoryThatIsNotHTTPS(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	for _, repo := range []string{
		"file:///etc/stackweaver",
		"/var/lib/stackweaver/repo",
		"../repo",
		"ssh://git@git.example.test/org/repo.git",
		"git@git.example.test:org/repo.git",
		"http://git.example.test/org/repo.git",
		"https://user:secret@git.example.test/org/repo.git",
		"ext::sh -c id",
		"-uhttps://git.example.test/org/repo.git",
	} {
		git := &recordingGit{}
		_, err := (&GitVerifier{Git: git}).Verify(t.Context(), runnercontract.CacheEntry{Kind: runnercontract.CacheKindGit, Name: repo, Version: commit}, t.TempDir())
		if err == nil || git.calls > 0 {
			t.Errorf("the repository %q was fetched (err %v, %d git calls)", repo, err, git.calls)
		}
	}
}

type recordingGit struct{ calls int }

func (g *recordingGit) TagCommit(context.Context, string, string) (string, error) {
	g.calls++
	return "", errors.New("unexpected")
}

func (g *recordingGit) Archive(context.Context, string, string, string) error {
	g.calls++
	return errors.New("unexpected")
}

// The launcher's git speaks https only and consults no credential helper or configuration of the
// host, so a fetch cannot reach a local repository even when its URL gets past the verifier.
func TestExecGit_FetchesOverHTTPSOnly(t *testing.T) {
	repo, commit := gitFixture(t)
	if err := (execGit{}).Archive(t.Context(), "file://"+repo, commit, filepath.Join(t.TempDir(), "source.tar.gz")); err == nil {
		t.Fatal("the launcher's git fetched a file:// repository")
	}
	args := (execGit{}).config()
	for _, want := range []string{"credential.helper=", "protocol.allow=never", "protocol.https.allow=always"} {
		if !slices.Contains(args, want) {
			t.Errorf("git options %v lack %s", args, want)
		}
	}
	env := strings.Join(gitEnv(), "\n")
	for _, want := range []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0"} {
		if !strings.Contains(env, want) {
			t.Errorf("git environment lacks %s", want)
		}
	}
}

// The same commit archives to the same bytes, so the cache key is reproducible.
func TestExecGit_ArchiveIsReproducible(t *testing.T) {
	repo, commit := gitFixture(t)
	git := execGit{protocols: []string{"file"}}
	sum := func() string {
		dst := filepath.Join(t.TempDir(), "source.tar.gz")
		if err := git.Archive(t.Context(), "file://"+repo, commit, dst); err != nil {
			t.Fatal(err)
		}
		d, _, err := fileDigest(dst)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if a, b := sum(), sum(); a != b {
		t.Errorf("the same commit archived to %s then %s: the key must be reproducible", a, b)
	}
	if err := git.Archive(t.Context(), "file://"+repo, strings.Repeat("0", 40), filepath.Join(t.TempDir(), "x.tar.gz")); err == nil {
		t.Error("a commit the repository does not have was archived")
	}
}

type fakeVerifier struct {
	a   *Artifact
	err error
}

func (f fakeVerifier) Verify(context.Context, runnercontract.CacheEntry, string) (*Artifact, error) {
	return f.a, f.err
}

type recordingStore struct {
	uploaded []runnercontract.CachePromotion
	dropped  []string
	poisoned []bool
}

func (s *recordingStore) UploadCacheEntry(_ context.Context, p runnercontract.CachePromotion, _ *Artifact) error {
	s.uploaded = append(s.uploaded, p)
	return nil
}

func (s *recordingStore) DropCachePromotion(_ context.Context, _ runnercontract.CachePromotion, reason string, poisoned bool) error {
	s.dropped = append(s.dropped, reason)
	s.poisoned = append(s.poisoned, poisoned)
	return nil
}

func TestPopulator_PromotesOnlyWhatVerifiesAndMatchesTheReport(t *testing.T) {
	sum := digest([]byte("x"))
	pr := func(reported string) runnercontract.CachePromotion {
		return runnercontract.CachePromotion{ID: "p", Entry: runnercontract.CacheEntry{Kind: runnercontract.CacheKindTofu, Version: "1.10.6", SHA256: reported}}
	}
	cases := []struct {
		name     string
		verifier Verifier
		reported string
		uploaded bool
		poisoned bool
	}{
		{"verified and as reported", fakeVerifier{a: &Artifact{SHA256: sum}}, sum, true, false},
		{"verified, nothing reported", fakeVerifier{a: &Artifact{SHA256: sum}}, "", true, false},
		{"the source differs from the report", fakeVerifier{a: &Artifact{SHA256: sum}}, digest([]byte("y")), false, true},
		{"a tampered source", fakeVerifier{err: fmt.Errorf("%w: bad", ErrPoisoned)}, sum, false, true},
		{"a source that could not be reached", fakeVerifier{err: errors.New("connection refused")}, sum, false, false},
		{"no verifier for the kind", nil, sum, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &recordingStore{}
			p := &Populator{Store: store, Verifiers: map[runnercontract.CacheKind]Verifier{}}
			if tc.verifier != nil {
				p.Verifiers[runnercontract.CacheKindTofu] = tc.verifier
			}
			if err := p.Promote(t.Context(), pr(tc.reported)); err != nil {
				t.Fatal(err)
			}
			if got := len(store.uploaded) == 1; got != tc.uploaded {
				t.Errorf("uploaded = %v, want %v", got, tc.uploaded)
			}
			if !tc.uploaded && (len(store.dropped) != 1 || store.poisoned[0] != tc.poisoned) {
				t.Errorf("dropped %v poisoned %v, want one drop with poisoned=%v", store.dropped, store.poisoned, tc.poisoned)
			}
		})
	}
}

// verifierFunc is a Verifier of one function.
type verifierFunc func(ctx context.Context, dir string) (*Artifact, error)

func (f verifierFunc) Verify(ctx context.Context, _ runnercontract.CacheEntry, dir string) (*Artifact, error) {
	return f(ctx, dir)
}

// A source that never answers, or that fills the launcher's disk, costs its own entry and not the
// entries after it.
func TestPopulator_BoundsOnePromotion(t *testing.T) {
	for name, c := range map[string]struct {
		verify verifierFunc
		reason string
	}{
		"a source that stalls": {func(ctx context.Context, _ string) (*Artifact, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}, "took longer than"},
		"a source without an end": {func(ctx context.Context, dir string) (*Artifact, error) {
			for i := 0; ctx.Err() == nil; i++ {
				if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), make([]byte, 64<<10), 0o600); err != nil {
					return nil, err
				}
				time.Sleep(time.Millisecond)
			}
			return nil, ctx.Err()
		}, "larger than"},
		"a large entry between two checks": {func(_ context.Context, dir string) (*Artifact, error) {
			return &Artifact{SHA256: "x"}, os.WriteFile(filepath.Join(dir, "a"), make([]byte, 2<<20), 0o600)
		}, "larger than"},
	} {
		t.Run(name, func(t *testing.T) {
			store := &recordingStore{}
			p := &Populator{
				Store: store, TmpDir: t.TempDir(), Timeout: 2 * time.Second, MaxScratch: 1 << 20, scratchCheck: 10 * time.Millisecond,
				Verifiers: map[runnercontract.CacheKind]Verifier{runnercontract.CacheKindTofu: c.verify},
			}
			err := p.Promote(t.Context(), runnercontract.CachePromotion{ID: "p", Entry: runnercontract.CacheEntry{Kind: runnercontract.CacheKindTofu, Version: "1.10.6"}})
			if err != nil || len(store.dropped) != 1 || !strings.Contains(store.dropped[0], c.reason) || store.poisoned[0] {
				t.Errorf("Promote = %v, dropped %v; want the entry dropped because it %s", err, store.dropped, c.reason)
			}
		})
	}
}

func TestPopulatorKeepsSourceErrorsInLauncherLog(t *testing.T) {
	const cause = "source answered with fixture response text"
	var log strings.Builder
	store := &recordingStore{}
	p := &Populator{
		Store:     store,
		Logf:      func(format string, args ...any) { fmt.Fprintf(&log, format, args...) },
		Verifiers: map[runnercontract.CacheKind]Verifier{runnercontract.CacheKindTofu: fakeVerifier{err: errors.New(cause)}},
	}
	promotion := runnercontract.CachePromotion{ID: "test", Entry: runnercontract.CacheEntry{Kind: runnercontract.CacheKindTofu, Version: "1.10.6"}}
	if err := p.Promote(t.Context(), promotion); err != nil {
		t.Fatal(err)
	}
	if len(store.dropped) != 1 || strings.Contains(store.dropped[0], cause) {
		t.Errorf("stored reasons = %q, want a reason without the source error", store.dropped)
	}
	if !strings.Contains(log.String(), cause) {
		t.Error("launcher log lacks the source error")
	}
}

func TestCacheGitInheritsOnlyItsSettings(t *testing.T) {
	t.Setenv("STACKWEAVER_TOKEN", "fixture-token")
	t.Setenv("GIT_SSL_CAINFO", "/etc/fixture.pem")
	env := gitEnv()
	if slices.Contains(env, "STACKWEAVER_TOKEN=fixture-token") || !slices.Contains(env, "GIT_SSL_CAINFO=/etc/fixture.pem") {
		t.Error("cache git must inherit its CA setting without the launcher token")
	}
}
