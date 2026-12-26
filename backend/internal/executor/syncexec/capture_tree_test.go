// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// An OpenTofu configuration or module is captured with what its symbolic links point at in place of
// the links: a run refuses a linked configuration file, and go-getter installs a link in a module
// archive as an empty file.

package syncexec

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// treeFiles captures repo and returns the archive's files by name, with the capture's output.
func treeFiles(t *testing.T, repo, kind string) (files map[string]string, output string) {
	t.Helper()
	var out strings.Builder
	data, _, err := captureTree(t.Context(), repo, kind, &out)
	if err != nil {
		t.Fatalf("captureTree: %v", err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	files = map[string]string{}
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return files, out.String()
		}
		if err != nil {
			t.Fatal(err)
		}
		switch h.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg:
			content, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			if _, twice := files[h.Name]; twice {
				t.Errorf("the archive holds %s twice", h.Name)
			}
			files[h.Name] = string(content)
		default:
			t.Errorf("the archive holds %s as an entry of type %c", h.Name, h.Typeflag)
		}
	}
}

func TestCaptureTree_WritesWhatLinksPointAt(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "shared/providers.tf", "# providers")
	writeFile(t, repo, "modules/net/main.tf", "# net")
	symlink(t, repo, "envs/prod/providers.tf", "../../shared/providers.tf")
	symlink(t, repo, "envs/prod/net", "../../modules/net")
	symlink(t, repo, "envs/test", "prod")
	files, output := treeFiles(t, repo, models.WorkItemConfigurationSnapshot)
	want := map[string]string{
		"shared/providers.tf": "# providers", "modules/net/main.tf": "# net",
		"envs/prod/providers.tf": "# providers", "envs/prod/net/main.tf": "# net",
		"envs/test/providers.tf": "# providers", "envs/test/net/main.tf": "# net",
	}
	if !maps.Equal(files, want) {
		t.Errorf("archive = %v, want %v", files, want)
	}
	if output != "" {
		t.Errorf("the capture said %q, want nothing", output)
	}
}

// A link with nothing in the repository to copy is left out, and the output names it.
func TestCaptureTree_NamesTheLinksItLeavesOut(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "main.tf", "# main")
	writeFile(t, repo, ".git/config", "token")
	links := map[string]string{
		"absolute.tf": "/etc/hostname", "outside.tf": "../outside.tf", "dangling.tf": "absent.tf",
		"loop.tf": "loop.tf", "git.tf": ".git/config", "examples/basic/module": "../..", "self": ".",
	}
	for link, target := range links {
		symlink(t, repo, link, target)
	}
	files, output := treeFiles(t, repo, models.WorkItemConfigurationSnapshot)
	if !maps.Equal(files, map[string]string{"main.tf": "# main"}) {
		t.Errorf("archive = %v, want main.tf alone", files)
	}
	for link := range links {
		if !strings.Contains(output, link) {
			t.Errorf("the output does not name %s:\n%s", link, output)
		}
	}
}

// A name in the output cannot add a line of its own.
func TestCaptureTree_QuotesTheNamesItPrints(t *testing.T) {
	repo := t.TempDir()
	symlink(t, repo, "a\nCaptured everything", "absent")
	if _, output := treeFiles(t, repo, models.WorkItemConfigurationSnapshot); strings.Count(output, "\n") != 1 {
		t.Errorf("the output is %q, want one line", output)
	}
}

// A checkout on a disk that ignores case finds Git's metadata and a module's state file under any
// spelling.
func TestCaptureTree_ExclusionsIgnoreCase(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, ".GIT/config", "token")
	writeFile(t, repo, "Terraform.TFState", "secret")
	symlink(t, repo, "config.txt", ".GIT/config")
	symlink(t, repo, "state.txt", "Terraform.TFState")
	files, _ := treeFiles(t, repo, models.WorkItemModuleTagSnapshot)
	for _, name := range []string{".GIT/config", "config.txt", "state.txt"} {
		if _, ok := files[name]; ok {
			t.Errorf("the module capture holds %s", name)
		}
	}
}

// The registry publishes no hidden file, state file or lock file of a module. A link must not
// publish one under another name.
func TestCaptureTree_AModuleLinkDoesNotPublishExcludedFiles(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "main.tf", "# main")
	writeFile(t, repo, "terraform.tfstate", "secret")
	writeFile(t, repo, ".env", "secret")
	writeFile(t, repo, ".private/key.txt", "secret")
	writeFile(t, repo, "data/old.tfstate", "secret")
	writeFile(t, repo, "fixtures.tfstate/a.tf", "# a")
	symlink(t, repo, "fixtures", "fixtures.tfstate")
	symlink(t, repo, "state.txt", "terraform.tfstate")
	symlink(t, repo, "env.txt", ".env")
	symlink(t, repo, "private", ".private")
	symlink(t, repo, "key.txt", ".private/key.txt")
	symlink(t, repo, "via.txt", "state.txt")
	symlink(t, repo, "copy", "data")

	files, output := treeFiles(t, repo, models.WorkItemModuleTagSnapshot)
	for _, name := range []string{"state.txt", "env.txt", "private/key.txt", "key.txt", "via.txt"} {
		if _, ok := files[name]; ok {
			t.Errorf("the module capture holds %s", name)
		}
	}
	// The publisher filters these by their own names, a linked directory's content included.
	if _, ok := files["copy/old.tfstate"]; !ok {
		t.Error("a linked directory lost a file whose name the publisher filters")
	}
	for _, link := range []string{"state.txt", "env.txt", "private", "key.txt", "via.txt"} {
		if !strings.Contains(output, link) {
			t.Errorf("the output does not name %s:\n%s", link, output)
		}
	}

	if files["fixtures/a.tf"] != "# a" {
		t.Error("a linked directory was left out for a name the registry excludes only from files")
	}

	if files, _ = treeFiles(t, repo, models.WorkItemConfigurationSnapshot); files["env.txt"] != "secret" {
		t.Error("a configuration capture lost a linked hidden file")
	}
}

// Links that repeat a directory would let a small repository fill a disk.
func TestCaptureTree_BoundsWhatLinksRepeat(t *testing.T) {
	for _, tt := range []struct {
		name    string
		entries int
		bytes   int64
		want    string
	}{
		{"entries", 20, 1 << 20, "more than 20 files and directories"},
		{"bytes", 1000, 50, "more than 50 bytes"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			old := linkedLimits
			linkedLimits.entries, linkedLimits.bytes = tt.entries, tt.bytes
			t.Cleanup(func() { linkedLimits = old })
			repo := t.TempDir()
			writeFile(t, repo, "l0/f", "0123456789")
			for i := 1; i < 8; i++ {
				dir, below := "l"+strconv.Itoa(i), "../l"+strconv.Itoa(i-1)
				symlink(t, repo, dir+"/a", below)
				symlink(t, repo, dir+"/b", below)
			}
			_, _, err := captureTree(t.Context(), repo, models.WorkItemConfigurationSnapshot, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("captureTree() = %v, want an error mentioning %q", err, tt.want)
			}
		})
	}

	// What a linked directory holds counts also when it is left out: looking at it is work too.
	t.Run("entries that are left out", func(t *testing.T) {
		old := linkedLimits
		linkedLimits.entries = 20
		t.Cleanup(func() { linkedLimits = old })
		repo := t.TempDir()
		for i := range 10 {
			symlink(t, repo, "dead/"+strconv.Itoa(i), "absent")
			symlink(t, repo, "again/"+strconv.Itoa(i), "../dead")
		}
		var out strings.Builder
		_, _, err := captureTree(t.Context(), repo, models.WorkItemConfigurationSnapshot, &out)
		if err == nil || !strings.Contains(err.Error(), "more than 20 files and directories") {
			t.Errorf("captureTree() = %v, want the entry limit", err)
		}
		if lines := strings.Count(out.String(), "\n"); lines > 30 {
			t.Errorf("the capture printed %d lines before it stopped", lines)
		}
	})

	// The bounds are on links alone: a repository without them is captured whatever its size.
	old := linkedLimits
	linkedLimits.entries, linkedLimits.bytes = 1, 1
	t.Cleanup(func() { linkedLimits = old })
	repo := t.TempDir()
	for i := range 5 {
		writeFile(t, repo, "f"+strconv.Itoa(i), "0123456789")
	}
	files, _ := treeFiles(t, repo, models.WorkItemConfigurationSnapshot)
	if got := slices.Sorted(maps.Keys(files)); len(got) != 5 {
		t.Errorf("archive = %v, want all five files", got)
	}
}

func TestCaptureTree_StopsWithItsWorkItem(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, repo, "main.tf", "# main")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := captureTree(ctx, repo, models.WorkItemConfigurationSnapshot, io.Discard); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled capture = %v, want context.Canceled", err)
	}
}
