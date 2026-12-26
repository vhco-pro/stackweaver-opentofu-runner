// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package galaxytest is a Galaxy server on the loopback interface for tests that run the real
// ansible-galaxy (#1600). It serves the metadata and the artifacts of the collections a test gives
// it, so an install resolves versions and dependencies as it does against a real server.
package galaxytest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Collection is one version of a collection.
type Collection struct {
	Namespace, Name, Version string
	// Dependencies are the collections it needs, namespace.name to a version range.
	Dependencies map[string]string
}

// FQCN is the collection's namespace.name.
func (c Collection) FQCN() string { return c.Namespace + "." + c.Name }

// Module is the collection's one module, namespace.name.which. Its result has "loaded", the
// version of the collection it was loaded from.
func (c Collection) Module() string { return c.FQCN() + ".which" }

// files are the files of the collection as an install lays them out.
func (c Collection) files() map[string][]byte {
	files := map[string][]byte{
		"README.md":        []byte("# " + c.FQCN() + "\n"),
		"meta/runtime.yml": []byte("requires_ansible: '>=2.15.0'\n"),
		"plugins/modules/which.py": fmt.Appendf(nil, `#!/usr/bin/python
from ansible.module_utils.basic import AnsibleModule

AnsibleModule(argument_spec={}, supports_check_mode=True).exit_json(changed=False, loaded=%q)
`, c.Version),
	}
	type entry struct {
		Name   string  `json:"name"`
		Ftype  string  `json:"ftype"`
		Type   *string `json:"chksum_type"`
		Sum    *string `json:"chksum_sha256"`
		Format int     `json:"format"`
	}
	algorithm := "sha256"
	list := []entry{{Name: ".", Ftype: "dir", Format: 1}}
	for _, dir := range parents(files) {
		list = append(list, entry{Name: dir, Ftype: "dir", Format: 1})
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		sum := digest(files[name])
		list = append(list, entry{Name: name, Ftype: "file", Type: &algorithm, Sum: &sum, Format: 1})
	}
	files["FILES.json"] = encode(map[string]any{"files": list, "format": 1})
	files["MANIFEST.json"] = encode(map[string]any{
		"collection_info": map[string]any{
			"namespace": c.Namespace, "name": c.Name, "version": c.Version, "authors": []string{"test"},
			"readme": "README.md", "tags": []string{}, "description": "A test collection", "license": []string{"MIT"},
			"dependencies": c.dependencies(),
		},
		"file_manifest_file": map[string]any{
			"name": "FILES.json", "ftype": "file", "chksum_type": algorithm, "chksum_sha256": digest(files["FILES.json"]), "format": 1,
		},
		"format": 1,
	})
	return files
}

// parents are the directories of files, each after the one it is in.
func parents(files map[string][]byte) []string {
	dirs := map[string]bool{}
	for name := range files {
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			dirs[dir] = true
		}
	}
	return slices.Sorted(maps.Keys(dirs))
}

func (c Collection) dependencies() map[string]string {
	if c.Dependencies == nil {
		return map[string]string{}
	}
	return c.Dependencies
}

// Artifact is the collection's published archive.
func (c Collection) Artifact(t testing.TB) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	files := c.files()
	for _, dir := range parents(files) {
		if err := tw.WriteHeader(&tar.Header{Name: dir, Mode: 0o755, Typeflag: tar.TypeDir}); err != nil {
			t.Fatalf("writing the artifact of %s: %v", c.FQCN(), err)
		}
	}
	// ansible-galaxy reads the manifest first.
	names := append([]string{"MANIFEST.json", "FILES.json"}, slices.DeleteFunc(slices.Sorted(maps.Keys(files)), func(n string) bool {
		return n == "MANIFEST.json" || n == "FILES.json"
	})...)
	for _, name := range names {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatalf("writing the artifact of %s: %v", c.FQCN(), err)
		}
		if _, err := tw.Write(files[name]); err != nil {
			t.Fatalf("writing the artifact of %s: %v", c.FQCN(), err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("closing the artifact of %s: %v", c.FQCN(), err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("closing the artifact of %s: %v", c.FQCN(), err)
	}
	return buf.Bytes()
}

// Install lays the collection out under dir, a directory of a collections search path, and returns
// where it is. The caller removes it.
func (c Collection) Install(t testing.TB, dir string) string {
	t.Helper()
	root := filepath.Join(dir, "ansible_collections", c.Namespace, c.Name)
	for name, body := range c.files() {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil { //nolint:gosec // G301: a test collection
			t.Fatalf("installing %s: %v", c.FQCN(), err)
		}
		if err := os.WriteFile(file, body, 0o644); err != nil { //nolint:gosec // G306: a test collection
			t.Fatalf("installing %s: %v", c.FQCN(), err)
		}
	}
	return root
}

// Server is the Galaxy server. Its URL is what ansible-galaxy is configured with.
type Server struct {
	*httptest.Server
	mu         sync.Mutex
	downloaded []string
}

// NewServer starts a server that holds collections and closes with the test.
func NewServer(t testing.TB, collections ...Collection) *Server {
	t.Helper()
	s := &Server{}
	mux := http.NewServeMux()
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)

	answer := func(w http.ResponseWriter, doc any) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(encode(doc))
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]any{"available_versions": map[string]string{"v3": "v3/"}})
	})
	mux.HandleFunc("GET /api/{$}", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]any{"available_versions": map[string]string{"v3": "v3/"}})
	})
	versions := map[string][]Collection{}
	for _, c := range collections {
		versions[c.FQCN()] = append(versions[c.FQCN()], c)
		artifact := c.Artifact(t)
		file := fmt.Sprintf("%s-%s-%s.tar.gz", c.Namespace, c.Name, c.Version)
		for _, base := range []string{"/v3", "/api/v3"} {
			mux.HandleFunc("GET "+collectionPath(base, c)+"versions/"+c.Version+"/", func(w http.ResponseWriter, _ *http.Request) {
				answer(w, map[string]any{
					"version": c.Version, "href": collectionPath(base, c) + "versions/" + c.Version + "/",
					"namespace": map[string]string{"name": c.Namespace}, "name": c.Name,
					"collection":   map[string]string{"name": c.Name},
					"download_url": s.URL + "/download/" + file,
					"artifact":     map[string]any{"filename": file, "sha256": digest(artifact), "size": len(artifact)},
					"metadata":     map[string]any{"dependencies": c.dependencies()},
					"signatures":   []any{},
				})
			})
		}
		mux.HandleFunc("GET /download/"+file, func(w http.ResponseWriter, _ *http.Request) {
			s.mu.Lock()
			s.downloaded = append(s.downloaded, c.FQCN()+" "+c.Version)
			s.mu.Unlock()
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(artifact)
		})
	}
	for _, all := range versions {
		for _, base := range []string{"/v3", "/api/v3"} {
			root := collectionPath(base, all[0])
			mux.HandleFunc("GET "+root+"{$}", func(w http.ResponseWriter, _ *http.Request) {
				answer(w, map[string]any{
					"href": root, "namespace": all[0].Namespace, "name": all[0].Name, "deprecated": false,
					"versions_url": root + "versions/",
				})
			})
			mux.HandleFunc("GET "+root+"versions/{$}", func(w http.ResponseWriter, _ *http.Request) {
				var data []map[string]any
				for _, c := range all {
					data = append(data, map[string]any{"version": c.Version, "href": root + "versions/" + c.Version + "/"})
				}
				answer(w, map[string]any{"meta": map[string]int{"count": len(data)}, "links": map[string]any{"next": nil}, "data": data})
			})
		}
	}
	return s
}

// Downloaded are the artifacts the server handed out, "namespace.name version", sorted.
func (s *Server) Downloaded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(slices.Values(s.downloaded))
}

func collectionPath(base string, c Collection) string {
	return strings.Join([]string{base, "collections", c.Namespace, c.Name, ""}, "/")
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func encode(doc any) []byte {
	b, err := json.Marshal(doc)
	if err != nil {
		panic(err) // a document this package builds from strings
	}
	return b
}
