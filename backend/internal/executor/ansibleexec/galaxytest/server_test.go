// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package galaxytest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func get(t *testing.T, url string, doc any) []byte {
	t.Helper()
	resp, err := http.Get(url) //nolint:gosec,noctx // G107: the test's own server
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d, %v", url, resp.StatusCode, err)
	}
	if doc != nil {
		if err := json.Unmarshal(body, doc); err != nil {
			t.Fatalf("GET %s: %v", url, err)
		}
	}
	return body
}

// The server answers what ansible-galaxy asks: the versions, one version's metadata with its
// dependencies, and the artifact its digest names.
func TestServerServesVersionsMetadataAndArtifacts(t *testing.T) {
	old, current := Collection{Namespace: "acme", Name: "tools", Version: "1.0.0"}, Collection{Namespace: "acme", Name: "tools", Version: "2.0.0"}
	needs := Collection{Namespace: "acme", Name: "extra", Version: "3.0.0", Dependencies: map[string]string{"acme.tools": ">=1.0.0"}}
	s := NewServer(t, old, current, needs)

	var list struct {
		Data []struct{ Version, Href string } `json:"data"`
	}
	get(t, s.URL+"/api/v3/collections/acme/tools/versions/?limit=100", &list)
	if len(list.Data) != 2 || list.Data[0].Version != "1.0.0" || list.Data[1].Version != "2.0.0" {
		t.Fatalf("versions of acme.tools = %+v", list.Data)
	}
	var version struct {
		DownloadURL string `json:"download_url"`
		Artifact    struct{ Sha256 string }
		Metadata    struct{ Dependencies map[string]string }
	}
	get(t, s.URL+"/api/v3/collections/acme/extra/versions/3.0.0/", &version)
	if version.Metadata.Dependencies["acme.tools"] != ">=1.0.0" {
		t.Errorf("dependencies of acme.extra = %v", version.Metadata.Dependencies)
	}
	if got := s.Downloaded(); len(got) != 0 {
		t.Errorf("reading metadata counted as a download: %v", got)
	}
	if artifact := get(t, version.DownloadURL, nil); digest(artifact) != version.Artifact.Sha256 {
		t.Error("the artifact does not match the digest its metadata names")
	}
	if got := s.Downloaded(); !slices.Equal(got, []string{"acme.extra 3.0.0"}) {
		t.Errorf("downloaded = %v", got)
	}
}

// An artifact holds a manifest whose digests match its files, and an install has the same files.
func TestArtifactIsConsistent(t *testing.T) {
	c := Collection{Namespace: "acme", Name: "tools", Version: "1.0.0"}
	gz, err := gzip.NewReader(bytes.NewReader(c.Artifact(t)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if files[h.Name], err = io.ReadAll(tr); err != nil {
			t.Fatal(err)
		}
	}
	var listed struct {
		Files []struct {
			Name  string
			Ftype string
			Sum   string `json:"chksum_sha256"`
		}
	}
	if err := json.Unmarshal(files["FILES.json"], &listed); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, f := range listed.Files {
		if f.Ftype == "file" {
			checked++
			if digest(files[f.Name]) != f.Sum {
				t.Errorf("%s does not match its digest in FILES.json", f.Name)
			}
		}
	}
	if checked != len(files)-2 {
		t.Errorf("FILES.json lists %d files, the artifact holds %d beside the two manifests", checked, len(files)-2)
	}
	if !strings.Contains(string(files["MANIFEST.json"]), digest(files["FILES.json"])) {
		t.Error("MANIFEST.json does not name the digest of FILES.json")
	}

	root := c.Install(t, t.TempDir())
	for name, want := range files {
		if got, err := os.ReadFile(filepath.Join(root, name)); err != nil || !bytes.Equal(got, want) { //nolint:gosec // G304: the test's own directory
			t.Errorf("the installed %s differs from the artifact's: %v", name, err)
		}
	}
}
