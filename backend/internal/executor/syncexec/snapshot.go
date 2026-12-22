// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"gopkg.in/yaml.v3"
)

// BuildPlaybookSnapshot produces a gzipped tar of the playbook's dependencies for
// caching. It uses a hybrid strategy: a static walk of the playbook collects the
// roles it uses (captured whole, plus their meta dependencies) and the
// conventional Ansible content directories; if the playbook uses constructs we
// cannot statically resolve (loose task-file includes, vars_files, or Jinja in a
// role/include reference), it falls back to capturing the whole repository so a
// cached run never misses a dependency. Returns the tarball bytes and whether the
// whole-repo fallback was used (for logging).
func BuildPlaybookSnapshot(repoDir, playbookPath string) ([]byte, bool, error) {
	paths, wholeRepo := resolvePlaybookSnapshotPaths(repoDir, playbookPath)
	var (
		data []byte
		err  error
	)
	if wholeRepo {
		data, err = tarGzDir(repoDir, nil)
	} else {
		data, err = tarGzDir(repoDir, paths)
	}
	return data, wholeRepo, err
}

// checkPlaybookFile refuses a playbook path that names no regular file of the repository. A snapshot
// leaves out symlinks, so the playbook itself may not be one. linkedDir reports whether the path goes
// through a symlinked directory: a scoped snapshot holds such a file, one of the whole repository not.
func checkPlaybookFile(repoDir, playbookPath string) (linkedDir bool, err error) {
	repo, err := os.OpenRoot(repoDir)
	if err != nil {
		return false, fmt.Errorf("opening the repository: %w", err)
	}
	defer func() { _ = repo.Close() }()
	info, err := repo.Lstat(filepath.FromSlash(playbookPath))
	switch {
	case err != nil:
		return false, fmt.Errorf("playbook file not found at path: %s", playbookPath)
	case info.Mode()&os.ModeSymlink != 0:
		return false, fmt.Errorf("the playbook path is a symbolic link, which a snapshot leaves out: %s", playbookPath)
	case !info.Mode().IsRegular():
		return false, fmt.Errorf("the playbook path is not a file: %s", playbookPath)
	}
	for dir := path.Dir(playbookPath); dir != "."; dir = path.Dir(dir) {
		if info, err := repo.Lstat(filepath.FromSlash(dir)); err != nil || !info.IsDir() {
			return true, nil
		}
	}
	return false, nil
}

// resolvePlaybookSnapshotPaths returns the repo-relative paths to include in a
// snapshot, or wholeRepo=true when the playbook can't be statically scoped safely.
func resolvePlaybookSnapshotPaths(repoDir, playbookPath string) (paths []string, wholeRepo bool) {
	// The repository's author controls the paths looked up here, so every lookup goes through an
	// os.Root: a path that leaves the repository, by ".." or through a symlink, does not exist.
	repo, err := os.OpenRoot(repoDir)
	if err != nil {
		return nil, true // the whole-repository capture reports why the directory cannot be read
	}
	defer func() { _ = repo.Close() }()

	// The roles each playbook asks for, by the playbook's directory: Ansible looks for a role beside
	// the playbook that names it, also when another playbook imports that one.
	rolesByDir := map[string]map[string]struct{}{}
	visitedPlaybooks := map[string]bool{}
	var dynamic, loose bool

	set := map[string]struct{}{}
	add := func(rel string) {
		rel = path.Clean(strings.TrimPrefix(filepath.ToSlash(rel), "/"))
		if rel == "." {
			loose = true // a setting names the repository root: content may be anywhere in it
			return
		}
		if _, err := repo.Stat(filepath.FromSlash(rel)); err == nil {
			set[rel] = struct{}{}
		}
	}

	var parsePlaybook func(rel string)
	parsePlaybook = func(rel string) {
		rel = strings.TrimPrefix(filepath.ToSlash(rel), "/")
		if visitedPlaybooks[rel] {
			return
		}
		visitedPlaybooks[rel] = true
		add(rel) // the playbook file itself

		raw, err := repo.ReadFile(filepath.FromSlash(rel))
		if err != nil {
			dynamic = true // can't read it - be safe
			return
		}
		var plays []map[string]interface{}
		if err := yaml.Unmarshal(raw, &plays); err != nil {
			dynamic = true
			return
		}
		playbookDir := path.Dir(rel)
		roleNames := rolesByDir[playbookDir]
		if roleNames == nil {
			roleNames = map[string]struct{}{}
			rolesByDir[playbookDir] = roleNames
		}
		for _, play := range plays {
			if v, ok := actionValue(play, "import_playbook"); ok {
				s, _ := v.(string)
				if s == "" || strings.Contains(s, "{{") {
					dynamic = true
					continue
				}
				parsePlaybook(path.Join(playbookDir, s))
				continue
			}
			if rv, ok := play["roles"]; ok {
				collectRoleNames(rv, roleNames, &dynamic)
			}
			for _, key := range []string{"tasks", "pre_tasks", "post_tasks", "handlers"} {
				if tv, ok := play[key]; ok {
					scanTasks(tv, roleNames, &dynamic, &loose)
				}
			}
			// vars_files reference loose files that may live anywhere in the repo.
			if _, ok := play["vars_files"]; ok {
				loose = true
			}
		}
	}

	parsePlaybook(playbookPath)

	if dynamic || loose {
		return nil, true
	}

	// Resolve role names to directories (whole-dir capture) plus their transitive
	// meta dependencies. Roles not found locally are external (Galaxy) and skipped.
	entryDir := path.Dir(strings.TrimPrefix(filepath.ToSlash(playbookPath), "/"))
	for dir, roleNames := range rolesByDir {
		resolveRoleDirs(repo, entryDir, dir, roleNames, add)
	}

	// Conventional Ansible content, at the repo root and adjacent to each playbook.
	// roles/requirements.yml is listed as a file: it is one of the three places a job's Galaxy
	// requirements may be, and the roles directory itself is never captured whole
	// (only the roles the playbook references are).
	conv := []string{
		"group_vars", "host_vars", "files", "templates", "vars",
		"library", "module_utils", "filter_plugins", "requirements.yml", "requirements.yaml",
		"ansible.cfg", "collections", "roles/requirements.yml", "roles/requirements.yaml",
	}
	for _, c := range conv {
		add(c)
		for dir := range rolesByDir {
			add(path.Join(dir, c))
		}
	}
	// The play reads the ansible.cfg of the repository root, else the one next to the playbook, and
	// that file can point at content anywhere in the repository, such as a roles_path.
	cfgDir := entryDir
	if info, err := repo.Lstat("ansible.cfg"); err == nil && info.Mode().IsRegular() {
		cfgDir = "."
	}
	addConfiguredPaths(repo, cfgDir, add)
	if loose {
		return nil, true
	}

	for p := range set {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths, false
}

// addConfiguredPaths adds the repository content the ansible.cfg in dir points at. Ansible resolves
// a relative path setting against the file's own directory, and any setting may hold one or a list
// of them, so every value that names something in the repository is taken as a path.
func addConfiguredPaths(repo *os.Root, dir string, add func(string)) {
	const cwd = "/<cwd>/" // stands for the working directory; no real path starts with it
	name := filepath.FromSlash(path.Join(dir, "ansible.cfg"))
	if info, err := repo.Lstat(name); err != nil || !info.Mode().IsRegular() {
		return // the snapshot leaves out a symlink, so the job does not read one
	}
	raw, err := repo.ReadFile(name)
	if err != nil {
		return
	}
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		i := strings.IndexAny(line, "=:")
		if i < 0 {
			continue
		}
		// {{CWD}} is the working directory, which is the repository root.
		value := strings.ReplaceAll(executor.INIValue(line[i+1:]), "{{CWD}}", cwd)
		for _, entry := range strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == ',' }) {
			entry = strings.TrimSpace(entry)
			if rel, ok := strings.CutPrefix(entry, cwd); ok {
				add(rel)
			} else if entry != "" && !path.IsAbs(entry) {
				add(path.Join(dir, entry))
			}
		}
	}
}

// actionValue returns the value a task or play entry gives one of Ansible's own actions, which it
// may name by its short name or by its ansible.builtin or ansible.legacy name.
func actionValue(entry map[string]interface{}, action string) (interface{}, bool) {
	for _, name := range []string{action, "ansible.builtin." + action, "ansible.legacy." + action} {
		if v, ok := entry[name]; ok {
			return v, true
		}
	}
	return nil, false
}

// collectRoleNames extracts role names from a play `roles:` value. Each entry is a
// string or a map with a `role`/`name` key. Jinja in a name marks the set dynamic.
func collectRoleNames(rolesVal interface{}, out map[string]struct{}, dynamic *bool) {
	list, ok := rolesVal.([]interface{})
	if !ok {
		return
	}
	for _, item := range list {
		switch v := item.(type) {
		case string:
			markRole(v, out, dynamic)
		case map[string]interface{}:
			name := stringField(v, "role")
			if name == "" {
				name = stringField(v, "name")
			}
			markRole(name, out, dynamic)
		}
	}
}

// scanTasks walks a task list, treating include_role/import_role like roles, and
// loose task-file includes / vars references as a whole-repo trigger. Nested
// block/rescue/always lists are recursed.
func scanTasks(tasksVal interface{}, roleNames map[string]struct{}, dynamic, loose *bool) {
	list, ok := tasksVal.([]interface{})
	if !ok {
		return
	}
	for _, item := range list {
		task, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		for _, rk := range []string{"include_role", "import_role"} {
			if rv, ok := actionValue(task, rk); ok {
				if m, ok := rv.(map[string]interface{}); ok {
					name := stringField(m, "name")
					if name == "" {
						name = stringField(m, "role") // the option's alias
					}
					markRole(name, roleNames, dynamic)
				} else {
					*dynamic = true
				}
			}
		}
		// Loose task-file includes and var loads can reference anything; fall back.
		for _, lk := range []string{"include_tasks", "import_tasks", "include", "include_vars", "vars_files"} {
			if _, ok := actionValue(task, lk); ok {
				*loose = true
			}
		}
		for _, nk := range []string{"block", "rescue", "always"} {
			if nv, ok := task[nk]; ok {
				scanTasks(nv, roleNames, dynamic, loose)
			}
		}
	}
}

func markRole(name string, out map[string]struct{}, dynamic *bool) {
	if name == "" {
		return
	}
	if strings.Contains(name, "{{") {
		*dynamic = true
		return
	}
	out[name] = struct{}{}
}

func stringField(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// resolveRoleDirs finds the directories of the roles that the playbooks in playbookDir ask for, adds
// them whole, and recurses meta/main.yml dependencies. It searches roles/ at the repo root, roles/ in
// and beside playbookDir, and roles/ in entryDir, the directory of the playbook the job runs: a job
// with a Galaxy install searches that one for every play (ansibleexec.WithJobSearchPaths). A role of
// one name can be in more than one of these places, so every match is captured. Roles absent locally
// are external (Galaxy) and skipped.
func resolveRoleDirs(repo *os.Root, entryDir, playbookDir string, roleNames map[string]struct{}, add func(string)) {
	searchRoots := []string{"roles", path.Join(entryDir, "roles"), path.Join(playbookDir, "roles"), playbookDir}

	resolved := map[string]bool{}
	var resolve func(name string)
	resolve = func(name string) {
		if name == "" || resolved[name] {
			return
		}
		resolved[name] = true
		for _, root := range searchRoots {
			relDir := path.Join(root, name)
			info, err := repo.Stat(filepath.FromSlash(relDir))
			if err != nil || !info.IsDir() {
				continue
			}
			add(relDir) // capture the whole role directory
			// Follow meta dependencies.
			metaRaw, err := repo.ReadFile(filepath.FromSlash(path.Join(relDir, "meta", "main.yml")))
			if err != nil {
				continue
			}
			var meta struct {
				Dependencies []interface{} `yaml:"dependencies"`
			}
			if yaml.Unmarshal(metaRaw, &meta) != nil {
				continue
			}
			for _, dep := range meta.Dependencies {
				switch d := dep.(type) {
				case string:
					resolve(d)
				case map[string]interface{}:
					n := stringField(d, "role")
					if n == "" {
						n = stringField(d, "name")
					}
					resolve(n)
				}
			}
		}
	}

	for name := range roleNames {
		resolve(name)
	}
}

// tarGzDir builds a gzipped tar of root. When includePaths is nil the whole tree
// is captured; otherwise only the listed repo-relative paths (files or dirs). Git's
// metadata is always excluded, and so is everything outside root, also when a listed
// path reaches either through a symlink.
func tarGzDir(root string, includePaths []string) ([]byte, error) {
	repo, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("opening the repository: %w", err)
	}
	defer func() { _ = repo.Close() }()
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("resolving the repository: %w", err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	writeOne := func(absPath string) error {
		return filepath.Walk(absPath, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if rel == "." {
				return nil
			}
			// Never capture VCS metadata.
			if isGitMetadata(rel) {
				if info.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			// Only regular files and directories; skip symlinks/devices.
			if !info.Mode().IsRegular() && !info.IsDir() {
				return nil
			}
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = rel
			if info.IsDir() {
				hdr.Name = rel + "/"
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if info.IsDir() {
				return nil
			}
			f, err := repo.Open(filepath.FromSlash(rel))
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			_, err = io.Copy(tw, f) //nolint:gosec // copying repo file into archive
			return err
		})
	}

	if includePaths == nil {
		if err := writeOne(root); err != nil {
			return nil, fmt.Errorf("failed to archive repo: %w", err)
		}
	} else {
		seen := map[string]bool{}
		for _, rel := range includePaths {
			if seen[rel] {
				continue
			}
			seen[rel] = true
			abs := filepath.Join(root, filepath.FromSlash(rel))
			// What the path really is decides, not how it is spelled.
			real, err := filepath.EvalSymlinks(abs)
			if err != nil {
				continue // path vanished or never existed; skip
			}
			realRel, err := filepath.Rel(realRoot, real)
			if err != nil || !filepath.IsLocal(realRel) || isGitMetadata(filepath.ToSlash(realRel)) {
				continue
			}
			if err := writeOne(abs); err != nil {
				return nil, fmt.Errorf("failed to archive %s: %w", rel, err)
			}
		}
	}

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("failed to close tar writer: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("failed to close gzip writer: %w", err)
	}
	return buf.Bytes(), nil
}

// isGitMetadata reports whether a repository-relative path is Git's own, the repository's or a
// submodule's.
func isGitMetadata(rel string) bool {
	return slices.Contains(strings.Split(rel, "/"), ".git")
}
