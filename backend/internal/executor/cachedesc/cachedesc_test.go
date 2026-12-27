// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package cachedesc

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"reflect"
	"slices"
	"testing"
)

const lockFile = `# This file is maintained automatically by "tofu init".
provider "registry.opentofu.org/hashicorp/null" {
  version     = "3.2.4"
  constraints = "~> 3.2"
  hashes = [
    "h1:i+WKhUHL2REY5EGmiHjfUljJB8UKZ9QdhdM5uTeUhC4=",
    "zh:3d106c7e32a929e2843f732625a582e562ff09120021e510a51a6f5d01175b8d",
    "zh:ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
  ]
}

provider "registry.opentofu.org/hashicorp/random" {
  version = "3.6.3"
}
`

func TestParseLockFile(t *testing.T) {
	got, err := ParseLockFile([]byte(lockFile))
	if err != nil {
		t.Fatal(err)
	}
	want := []LockedProvider{
		{Source: "registry.opentofu.org/hashicorp/null", Version: "3.2.4", Hashes: []string{
			"h1:i+WKhUHL2REY5EGmiHjfUljJB8UKZ9QdhdM5uTeUhC4=",
			"zh:3d106c7e32a929e2843f732625a582e562ff09120021e510a51a6f5d01175b8d",
			"zh:ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		}},
		{Source: "registry.opentofu.org/hashicorp/random", Version: "3.6.3"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseLockFile() = %+v, want %+v", got, want)
	}
	if zh := got[0].ZipHashes(); !reflect.DeepEqual(zh, []string{"3d106c7e32a929e2843f732625a582e562ff09120021e510a51a6f5d01175b8d", "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"}) {
		t.Errorf("ZipHashes() = %v", zh)
	}
	if _, err := ParseLockFile([]byte(`provider "x" {`)); err == nil {
		t.Error("a malformed lock file parsed")
	}
}

func TestParseLockFileInvalidHashes(t *testing.T) {
	for _, field := range []string{`hashes = [""]`, `hashes = ["zh:example", null]`, `hashes = ["zh:example", 1]`} {
		t.Run(field, func(t *testing.T) {
			data := []byte("provider \"registry.opentofu.org/example/test\" {\n" + field + "\n}\n")
			if _, err := ParseLockFile(data); err == nil {
				t.Fatal("accepted an invalid provider hash")
			}
		})
	}
}

func TestParseRequirements(t *testing.T) {
	cases := map[string]struct {
		src         string
		collections []Requirement
		roles       []Requirement
	}{
		"both sections, mixed forms": {
			src: `
collections:
  - ansible.posix
  - name: community.general
    version: "9.4.0"
  - name: https://github.com/example/collection.git
    type: git
    version: 0123456789abcdef0123456789abcdef01234567
  - name: amazon.aws
    version: ">=8.0.0"
roles:
  - geerlingguy.docker
  - name: geerlingguy.pip
    version: 3.0.3
  - src: https://github.com/example/role.git
    scm: git
    version: main
`,
			collections: []Requirement{
				{Name: "ansible.posix"},
				{Name: "community.general", Version: "9.4.0"},
				{Name: "https://github.com/example/collection.git", Type: "git", Version: "0123456789abcdef0123456789abcdef01234567"},
				{Name: "amazon.aws", Version: ">=8.0.0"},
			},
			roles: []Requirement{
				{Name: "geerlingguy.docker"},
				{Name: "geerlingguy.pip", Version: "3.0.3"},
				{Name: "https://github.com/example/role.git", Type: "git", Version: "main"},
			},
		},
		"the legacy roles-only list": {
			src:   "- src: geerlingguy.java\n  version: 2.3.1\n",
			roles: []Requirement{{Name: "geerlingguy.java", Version: "2.3.1"}},
		},
		"a git+ name": {
			src:         "collections:\n  - name: git+https://github.com/example/c.git,v1.0.0\n",
			collections: []Requirement{{Name: "git+https://github.com/example/c.git,v1.0.0", Type: "git"}},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := ParseRequirements([]byte(tc.src))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Collections, tc.collections) || !reflect.DeepEqual(got.Roles, tc.roles) {
				t.Errorf("got collections %+v roles %+v", got.Collections, got.Roles)
			}
		})
	}
	if r := (Requirement{Version: "9.4.0"}); !r.Pinned() {
		t.Error("9.4.0 is a pin")
	}
	for _, v := range []string{"", "*", ">=8.0.0", "==1.0.0,!=1.0.1", "main"} {
		if (Requirement{Version: v}).Pinned() && v != "main" {
			t.Errorf("%q is not a pin", v)
		}
	}
}

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestReadFromTarGz(t *testing.T) {
	archive := tarGz(t, map[string]string{
		"./main.tf":                       "resource {}",
		"./envs/prod/.terraform.lock.hcl": "lock",
		"roles/requirements.yml":          "roles: []",
	})
	got, err := ReadFromTarGz(bytes.NewReader(archive), []string{"envs/prod/.terraform.lock.hcl", "./main.tf", "absent"}, 1<<20)
	if err != nil || len(got) != 2 || string(got["envs/prod/.terraform.lock.hcl"]) != "lock" || string(got["./main.tf"]) != "resource {}" {
		t.Errorf("ReadFromTarGz() = %q %v, want the two files it carries", got, err)
	}
	if _, err := ReadFromTarGz(bytes.NewReader(archive), []string{"./main.tf"}, 3); err == nil {
		t.Error("a file over the cap was read")
	}
}

func TestGitSource(t *testing.T) {
	for _, tc := range []struct{ name, repo, subdir string }{
		{"https://github.com/example/c.git", "https://github.com/example/c.git", ""},
		{"git+https://github.com/example/c.git", "https://github.com/example/c.git", ""},
		{"git+https://github.com/example/c.git#/collections/c/", "https://github.com/example/c.git", "collections/c"},
		{"https://github.com/example/c.git#collections/c", "https://github.com/example/c.git", "collections/c"},
	} {
		if repo, subdir := GitSource(tc.name); repo != tc.repo || subdir != tc.subdir {
			t.Errorf("GitSource(%q) = %q, %q, want %q, %q", tc.name, repo, subdir, tc.repo, tc.subdir)
		}
	}
}

// An entry whose anchor the rest of the file refers to is not left out; one whose anchor nothing else
// uses is.
func TestParseRequirementsWithout(t *testing.T) {
	pin := Requirement{Name: "acme.tools", Version: "1.0.0"}
	other := Requirement{Name: "acme.other", Version: "2.0.0"}
	for name, tc := range map[string]struct {
		src         string
		collections []Requirement
		left        []Requirement
		empty       bool
	}{
		"a pin":                {src: "collections:\n  - {name: acme.tools, version: 1.0.0}\n  - {name: acme.other, version: 2.0.0}\n", collections: []Requirement{other}, left: []Requirement{pin}},
		"nothing else":         {src: "collections:\n  - {name: acme.tools, version: 1.0.0}\n", left: []Requirement{pin}, empty: true},
		"not named":            {src: "collections:\n  - {name: acme.other, version: 2.0.0}\n", collections: []Requirement{other}},
		"an unused anchor":     {src: "collections:\n  - {name: acme.tools, version: &v 1.0.0}\n  - {name: acme.other, version: 2.0.0}\n", collections: []Requirement{other}, left: []Requirement{pin}},
		"an anchor in the pin": {src: "collections:\n  - &p {name: acme.tools, version: 1.0.0}\n  - {name: acme.other, version: 2.0.0}\n  - *p\n", collections: []Requirement{pin, other}},
		"an anchor redefined":  {src: "v: &v 2.0.0\ncollections:\n  - {name: acme.tools, version: &v 1.0.0}\n  - {name: acme.other, version: 2.0.0}\nroles:\n  - {name: acme.base, version: *v}\n", collections: []Requirement{pin, other}},
	} {
		t.Run(name, func(t *testing.T) {
			got, left, err := ParseRequirementsWithout([]byte(tc.src), []string{"acme.tools"})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Collections, tc.collections) || !slices.Equal(left, tc.left) || got.Empty != tc.empty {
				t.Errorf("got %+v, left out %+v; want %+v, left out %+v, empty %v", got, left, tc.collections, tc.left, tc.empty)
			}
		})
	}
}
