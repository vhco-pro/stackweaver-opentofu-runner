// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// Each kind of capture holds the submodules' files when its artifacts ask for them, and what it holds
// of a repository without submodules does not depend on that (#1628, AC-07).
func TestRunKind_SubmodulesPerKind(t *testing.T) {
	a := newGitHost(t)
	shared := a.commit("org/shared", map[string]string{"tasks/main.yml": "shared 1"}, nil)
	superproject(a, "../shared.git", shared)
	plain := map[string]string{"site.yml": "- hosts: all\n", "roles/web/tasks/main.yml": "web", "files/data.bin": "\x00\r\n\xff", ".gitattributes": "*.yml text eol=lf\n"}
	a.commit("org/plain", plain, nil)
	manifest := []runnercontract.CapturedSubmodule{{Path: "roles/shared", Repository: a.addr + "/org/shared", Commit: shared}}

	for _, kind := range []string{models.WorkItemPlaybookSnapshot, models.WorkItemConfigurationSnapshot, models.WorkItemModuleTagSnapshot} {
		for _, asked := range []bool{true, false} {
			t.Run(kind+map[bool]string{true: " with", false: " without"}[asked], func(t *testing.T) {
				f := newCapture(a, "org/shared")
				f.arts.Kind, f.arts.Clone.Submodules = kind, asked
				res, files := f.run(t)
				if res.Status != "completed" || f.manifest == nil {
					t.Fatalf("the capture ended %s with the manifest %v: %s", res.Status, f.manifest, res.ErrorMessage)
				}
				want, held := []runnercontract.CapturedSubmodule(nil), []string{".gitmodules", "site.yml"}
				if asked {
					want, held = manifest, append(held, "roles/shared/tasks/main.yml")
				}
				slices.Sort(held)
				if got := slices.Sorted(maps.Keys(files)); !slices.Equal(got, held) {
					t.Errorf("the capture holds %v, want %v", got, held)
				}
				if !reflect.DeepEqual(f.manifest.Submodules, want) {
					t.Errorf("the manifest lists %v, want %v", f.manifest.Submodules, want)
				}

				f = newCapture(a)
				f.arts.Kind, f.arts.Clone.Submodules, f.arts.Clone.URL = kind, asked, a.url("org/plain")
				if _, files = f.run(t); !maps.Equal(files, plain) {
					t.Errorf("the capture of a repository without submodules holds %q, want %q", files, plain)
				}
				if got := f.manifest; got == nil || len(got.Submodules) != 0 || (got.Submodules != nil) != asked {
					t.Errorf("the manifest of a repository without submodules is %+v", got)
				}
			})
		}
	}

	t.Run(models.WorkItemInventoryFileSync, func(t *testing.T) {
		vars := a.commit("org/vars", map[string]string{"all.yml": "from: submodule\n"}, nil)
		a.commit("org/inventory", map[string]string{
			"prod/hosts.ini": "[web]\nweb1\n", ".gitmodules": gitmodules(map[string]string{"prod/group_vars": "../vars.git"}),
		}, map[string]string{"prod/group_vars": vars})
		fakeAnsibleInventory(t, "#!/bin/sh\nprintf '{\"_meta\":{\"hostvars\":{\"web1\":{\"line\":\"%s\"}}}}' \"$(cat \"$(dirname \"$2\")/group_vars/all.yml\")\"\n")
		f := inventoryCapture(a, "org/vars")
		res, _ := f.run(t)
		if res.Status != "completed" || !strings.Contains(string(f.complete.WorkResult.Inventory), "from: submodule") {
			t.Fatalf("the sync ended %s: %s\n%s", res.Status, res.ErrorMessage, f.complete.WorkResult.Inventory)
		}
		want := &runnercontract.CaptureManifest{Submodules: []runnercontract.CapturedSubmodule{{Path: "prod/group_vars", Repository: a.addr + "/org/vars", Commit: vars}}}
		if got := f.complete.WorkResult.Manifest; !reflect.DeepEqual(got, want) {
			t.Errorf("the sync reports the manifest %+v, want %+v", got, want)
		}

		// Without submodules the parser is given the repository's own bytes and what it reports is the
		// result, asked for submodules or not. This stand-in reports the path and content of every file;
		// TestInventoryEngine_PlainRepository has what the real one makes of them.
		plain := map[string]string{
			"prod/hosts.ini": "[web]\nweb1\n", "prod/group_vars/all.yml": "from: repository\n",
			"files/data.bin": "\x00\r\n\xff", ".gitattributes": "*.yml text eol=lf\n",
		}
		a.commit("org/plain-inventory", plain, nil)
		fakeAnsibleInventory(t, `#!/bin/sh
cd "$(dirname "$2")/.." || exit 1
files=$(find . -name .git -prune -o -type f -print | sort | while read -r f; do printf ',"%s":"%s"' "${f#./}" "$(base64 -w0 "$f")"; done)
printf '{"_meta":{"hostvars":{}},"tree":{"vars":{%s}}}' "${files#,}"
`)
		held := map[string]any{}
		for name, content := range plain {
			held[name] = base64.StdEncoding.EncodeToString([]byte(content))
		}
		parsed := map[string]any{
			"_meta": map[string]any{"hostvars": map[string]any{}},
			"tree":  map[string]any{"vars": held},
		}
		for _, asked := range []bool{false, true} {
			f := inventoryCapture(a)
			f.arts.Clone.URL, f.arts.Clone.Submodules = a.url("org/plain-inventory"), asked
			if res, _ := f.run(t); res.Status != "completed" {
				t.Fatalf("the sync ended %s: %s", res.Status, res.ErrorMessage)
			}
			var got map[string]any
			if err := json.Unmarshal(f.complete.WorkResult.Inventory, &got); err != nil || !reflect.DeepEqual(got, parsed) {
				t.Errorf("with submodules asked for %v the sync reports %v (%v), want %v", asked, got, err, parsed)
			}
		}
	})
}

// inventoryCapture is a file sync of prod/hosts.ini in org/inventory.
func inventoryCapture(a *gitHost, private ...string) *captureAPI {
	f := newCapture(a, private...)
	f.arts.Kind, f.arts.InventoryPath, f.arts.Clone.URL = models.WorkItemInventoryFileSync, "prod/hosts.ini", a.url("org/inventory")
	return f
}

func TestArchive_NotPublishedAboveTheConsumersLimits(t *testing.T) {
	limits := executor.ExtractLimits
	t.Cleanup(func() { executor.ExtractLimits = limits })
	a := newGitHost(t)
	a.commit("org/main", map[string]string{"site.yml": "- hosts: all\n", "files/big.bin": strings.Repeat("x", 3000)}, nil)
	a.commit("org/inventory", map[string]string{"prod/hosts.ini": "[web]\nweb1\n", "files/big.bin": strings.Repeat("x", 3000)}, nil)
	fakeAnsibleInventory(t, "#!/bin/sh\necho '{\"_meta\":{\"hostvars\":{}}}'\n")
	newCapture := func(a *gitHost, kind string) *captureAPI {
		if kind == models.WorkItemInventoryFileSync {
			return inventoryCapture(a)
		}
		return newCapture(a)
	}
	for _, kind := range []string{models.WorkItemPlaybookSnapshot, models.WorkItemConfigurationSnapshot, models.WorkItemInventoryFileSync} {
		t.Run(kind, func(t *testing.T) {
			executor.ExtractLimits.PerFile = 2 << 10
			f := newCapture(a, kind)
			f.arts.Kind = kind
			f.mustFail(t, "files/big.bin is 2.9 KiB", "2 KiB")
			executor.ExtractLimits.PerFile = 3000
			f = newCapture(a, kind)
			f.arts.Kind = kind
			if res, _ := f.run(t); res.Status != "completed" {
				t.Errorf("a file at the limit ended the capture %s: %s", res.Status, res.ErrorMessage)
			}
		})
	}
	// What consumes a module does not limit its files.
	executor.ExtractLimits.PerFile = 2 << 10
	f := newCapture(a, models.WorkItemModuleTagSnapshot)
	f.arts.Kind = models.WorkItemModuleTagSnapshot
	if res, _ := f.run(t); res.Status != "completed" {
		t.Errorf("a module with a large file ended %s: %s", res.Status, res.ErrorMessage)
	}
}

// The limits hold for the files as they are written, which a conversion can make larger than what Git
// stores of them (#1628, D5).
func TestCheckout_ConvertedFiles(t *testing.T) {
	limits, checkout := executor.ExtractLimits, playbookCheckoutLimit
	t.Cleanup(func() { executor.ExtractLimits, playbookCheckoutLimit = limits, checkout })
	fakeAnsibleInventory(t, "#!/bin/sh\necho '{\"_meta\":{\"hostvars\":{}}}'\n")
	a := newGitHost(t)
	const lines = 900 // of 2 bytes, and of 3 once converted
	converted := map[string]string{".gitattributes": "*.ini text eol=crlf\n", "hosts.ini": strings.Repeat("a\n", lines)}
	shared := a.commit("org/shared", converted, nil)
	superproject(a, "../shared.git", shared)
	a.commit("org/inventory", map[string]string{"prod/hosts.ini": converted["hosts.ini"], ".gitattributes": converted[".gitattributes"]}, nil)

	executor.ExtractLimits.PerFile = 2 << 10
	inventoryCapture(a).mustFail(t, "prod/hosts.ini is 2.6 KiB", "2 KiB")
	for _, kind := range []string{models.WorkItemPlaybookSnapshot, models.WorkItemConfigurationSnapshot} {
		f := newCapture(a, "org/shared")
		f.arts.Kind = kind
		f.mustFail(t, "roles/shared/hosts.ini is 2.6 KiB", "2 KiB")
	}
	executor.ExtractLimits.PerFile = 3 * lines
	if res, _ := inventoryCapture(a).run(t); res.Status != "completed" {
		t.Errorf("a converted file at the limit ended the sync %s: %s", res.Status, res.ErrorMessage)
	}

	playbookCheckoutLimit = 2 << 10
	newCapture(a, "org/shared").mustFail(t, "the repository and its submodules are larger than 2 KiB once checked out")
}

// fakeLFS puts a git-lfs on the path, and a Git configuration that would run it, which replaces what it
// is given.
func fakeLFS(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "git-lfs"), []byte("#!/bin/sh\necho replaced\n"), 0o700); err != nil { //nolint:gosec // G306: a program
		t.Fatal(err)
	}
	config := "[filter \"lfs\"]\n\tsmudge = git-lfs smudge -- %f\n\trequired = true\n"
	if err := os.WriteFile(filepath.Join(dir, ".gitconfig"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("HOME", dir)
}

func TestCapture_LFSPointers(t *testing.T) {
	fakeLFS(t)
	a := newGitHost(t)
	attributes := "*.bin filter=lfs diff=lfs merge=lfs -text\n"
	a.commit("org/main", map[string]string{"site.yml": "- hosts: all\n", "a.bin": lfsPointer}, nil)
	child := a.commit("org/shared", map[string]string{".gitattributes": attributes, "c.bin": lfsPointer}, nil)
	a.commit("org/main", map[string]string{
		".gitattributes": attributes, "b.bin": lfsPointer, "version.bin": strings.SplitAfter(lfsPointer, "\n")[0],
		"long.bin": lfsPointer + strings.Repeat("x", 1<<10), "quoted.md": "An example:\n" + lfsPointer,
		".gitmodules": gitmodules(map[string]string{"files/shared": "../shared.git"}),
	}, map[string]string{"files/shared": child})
	for _, kind := range []string{models.WorkItemPlaybookSnapshot, models.WorkItemConfigurationSnapshot} {
		t.Run(kind, func(t *testing.T) {
			f := newCapture(a, "org/shared")
			f.arts.Kind = kind
			res, files := f.run(t)
			if res.Status != "completed" {
				t.Fatalf("the capture ended %s: %s", res.Status, res.ErrorMessage)
			}
			for _, name := range []string{"a.bin", "b.bin", "files/shared/c.bin"} {
				if files[name] != lfsPointer {
					t.Errorf("%s reads %q, want the pointer", name, files[name])
				}
			}
			const notice = "3 files are Git LFS pointers. LFS content is not fetched: jobs and runs see the pointer files."
			if got := strings.Count(f.output.String(), notice); got != 1 {
				t.Errorf("the notice appears %d times:\n%s", got, f.output.String())
			}
			if f.manifest == nil || f.manifest.LFSPointerCount != 3 {
				t.Errorf("the manifest is %+v, want 3 pointers", f.manifest)
			}
		})
	}
}

// A pointer that an archive holds under two names is two files there. A playbook's archive keeps the
// link, so there it is one.
func TestCapture_LinkedLFSPointer(t *testing.T) {
	a := newGitHost(t)
	a.commit("org/main", map[string]string{"site.yml": "- hosts: all\n", "files/a.bin": lfsPointer}, nil)
	for link, target := range map[string]string{"b.bin": "files/a.bin", "more": "files"} {
		if err := os.Symlink(target, filepath.Join(a.workDir("org/main"), link)); err != nil {
			t.Fatal(err)
		}
		a.git("org/main", "add", "--", link)
	}
	a.commit("org/main", nil, nil)
	for kind, want := range map[string]int{models.WorkItemPlaybookSnapshot: 1, models.WorkItemConfigurationSnapshot: 3} {
		f := newCapture(a)
		f.arts.Kind = kind
		_, files := f.run(t)
		held := 0
		for _, content := range files {
			if content == lfsPointer {
				held++
			}
		}
		if f.manifest == nil || held != want || f.manifest.LFSPointerCount != want {
			t.Errorf("%s: the archive holds %d pointers and the manifest is %+v, want %d", kind, held, f.manifest, want)
		}
	}
}

func TestInventoryFileSync_PointerFile(t *testing.T) {
	a := newGitHost(t)
	fakeAnsibleInventory(t, "#!/bin/sh\necho '{\"_meta\":{\"hostvars\":{}}}'\n")
	a.commit("org/inventory", map[string]string{"prod/hosts.ini": lfsPointer}, nil)
	inventoryCapture(a).mustFail(t, "The inventory file is a Git LFS pointer; LFS content is not fetched.")

	// Of the other files only the variables beside the inventory are parsed.
	a.commit("org/inventory", map[string]string{"prod/hosts.ini": "[web]\nweb1\n", "prod/group_vars/web/big.yml": lfsPointer, "prod/host_vars/web1.yml": lfsPointer, "docs/logo.png": lfsPointer}, nil)
	f := inventoryCapture(a)
	if res, _ := f.run(t); res.Status != "completed" {
		t.Fatalf("the sync ended %s: %s", res.Status, res.ErrorMessage)
	}
	if got := f.complete.WorkResult.Manifest; got == nil || got.LFSPointerCount != 2 {
		t.Errorf("the manifest is %+v, want 2 pointers", got)
	}

	// Ansible reads neither hidden files, backups, other kinds of files nor directories with an
	// extension there, and of one name only the first form.
	read := []string{"group_vars/web/vars.yaml", "group_vars/web/plain", "group_vars/web/sub/deep.json", "group_vars/db.json", "host_vars/web1.example.test", "host_vars/web2.yml"}
	files := map[string]string{"prod/hosts.ini": "[web]\nweb1\n"}
	for _, name := range slices.Concat(read, []string{
		"group_vars/.hidden.yml", "group_vars/web/.hidden.yml", "group_vars/web/vars.yml~", "group_vars/web/logo.png",
		"group_vars/web/old.d/vars.yml", "group_vars/logo.png", "group_vars/web.yml", "group_vars/db.vault", "host_vars/web2.yaml",
	}) {
		files["prod/"+name] = lfsPointer
	}
	b := newGitHost(t)
	b.commit("org/inventory", files, nil)
	f = inventoryCapture(b)
	if res, _ := f.run(t); res.Status != "completed" {
		t.Fatalf("the sync ended %s: %s", res.Status, res.ErrorMessage)
	}
	if got := f.complete.WorkResult.Manifest; got == nil || got.LFSPointerCount != len(read) {
		t.Errorf("the manifest is %+v, want %d pointers", got, len(read))
	}
}

// Directories that link to each other again and again are read once each, and the scan ends with its
// context.
func TestInventoryPointers_LinkedDirectories(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
	}
	write("hosts.ini", "[web]\nweb1\n")
	const levels = 40
	for i := range levels {
		write(fmt.Sprintf("shared/%d/vars.yml", i), lfsPointer)
		for _, name := range []string{"a", "b"} {
			link(fmt.Sprintf("../%d", (i+1)%levels), fmt.Sprintf("shared/%d/%s", i, name))
		}
	}
	write("group_vars/db.yml", "x: 1\n")
	link("../shared/0", "group_vars/all")
	link("../shared/7", "group_vars/web")
	link("group_vars", "host_vars")

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if got, err := inventoryPointers(ctx, dir, "hosts.ini"); err != nil || got != levels {
		t.Errorf("%d pointers (%v), want each of the %d counted once", got, err, levels)
	}
	cancel()
	if _, err := inventoryPointers(ctx, dir, "hosts.ini"); !errors.Is(err, context.Canceled) {
		t.Errorf("the scan of a work item that ended gives %v, want %v", err, context.Canceled)
	}
}
