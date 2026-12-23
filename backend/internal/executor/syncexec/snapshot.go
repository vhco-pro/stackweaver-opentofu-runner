// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
	"gopkg.in/yaml.v3"
)

// BuildPlaybookSnapshot produces a gzipped tar of the playbook's dependencies for
// caching. It uses a hybrid strategy: a static walk of the playbook collects the
// roles it uses (captured whole, plus their meta dependencies) and the
// conventional Ansible content directories; if the playbook uses constructs we
// cannot statically resolve (loose task-file includes, vars_files, or Jinja in a
// role/include reference), it falls back to capturing the whole repository so a
// cached run never misses a dependency. The same goes for a playbook that imports
// more than the walk reads (maxPlaybooks, maxPlaybookBytes). Returns the tarball bytes and whether the
// whole-repo fallback was used (for logging).
func BuildPlaybookSnapshot(ctx context.Context, repoDir, playbookPath string) ([]byte, bool, error) {
	paths, wholeRepo := resolvePlaybookSnapshotPaths(repoDir, playbookPath)
	if wholeRepo {
		paths = []string{"."}
	}
	data, err := capturePaths(ctx, repoDir, paths)
	return data, wholeRepo, err
}

// checkPlaybookFile refuses a playbook path that names no file of the repository. The path may go
// through symbolic links that stay inside the repository.
func checkPlaybookFile(repoDir, playbookPath string) error {
	repo, err := os.OpenRoot(repoDir)
	if err != nil {
		return fmt.Errorf("opening the repository: %w", err)
	}
	defer func() { _ = repo.Close() }()
	if _, err := repo.Lstat(filepath.FromSlash(playbookPath)); err != nil {
		return fmt.Errorf("playbook file not found at path: %s", playbookPath)
	}
	real, _, ok := newRepoPaths(repo).resolve(playbookPath)
	if !ok {
		return fmt.Errorf("the playbook path is a symbolic link that leads to no file of the repository: %s", playbookPath)
	}
	if info, err := repo.Lstat(filepath.FromSlash(real)); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("the playbook path is not a file: %s", playbookPath)
	}
	return nil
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
	var playbookBytes int64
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
		if dynamic || len(visitedPlaybooks) == maxPlaybooks {
			dynamic = true // the whole repository is captured, so nothing more needs reading
			return
		}
		visitedPlaybooks[rel] = true
		add(rel) // the playbook file itself

		raw, err := readUpTo(repo, rel, maxPlaybookBytes-playbookBytes)
		playbookBytes += int64(len(raw))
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
	shared := []string{"roles"}
	if slices.ContainsFunc(cachedesc.RequirementsFiles(playbookPath), func(name string) bool {
		info, err := repo.Stat(filepath.FromSlash(name)) // a linked file is captured and installed too
		return err == nil && info.Mode().IsRegular()
	}) {
		// A job that installs Galaxy content searches the roles directory of the playbook it runs for
		// every play (ansibleexec.WithJobSearchPaths).
		shared = append(shared, path.Join(entryDir, "roles"))
	}
	for dir, roleNames := range rolesByDir {
		resolveRoleDirs(repo, shared, dir, roleNames, add)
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
	if info, err := repo.Stat("ansible.cfg"); err == nil && info.Mode().IsRegular() {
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

// The most playbooks one playbook may import, directly and through each other, and the most their
// files may take, for its content to be scoped. The repository's author controls both.
const (
	maxPlaybooks     = 1000
	maxPlaybookBytes = 16 << 20
)

// readUpTo reads a regular file of the repository, and fails on one larger than limit.
func readUpTo(repo *os.Root, name string, limit int64) ([]byte, error) {
	f, err := repo.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(raw)) > limit {
		err = fmt.Errorf("%s is larger than %d bytes", name, limit)
	}
	return raw, err
}

// addConfiguredPaths adds the repository content the ansible.cfg in dir points at. Ansible resolves
// a relative path setting against the file's own directory, and any setting may hold one or a list
// of them, so every value that names something in the repository is taken as a path.
func addConfiguredPaths(repo *os.Root, dir string, add func(string)) {
	const cwd = "/<cwd>/" // stands for the working directory; no real path starts with it
	name := filepath.FromSlash(path.Join(dir, "ansible.cfg"))
	if info, err := repo.Stat(name); err != nil || !info.Mode().IsRegular() {
		return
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
// them whole, and recurses meta/main.yml dependencies. It searches the shared directories, then roles/
// in and beside playbookDir. A role of one name can be in more than one of these places, so every
// match is captured. Roles absent locally are external (Galaxy) and skipped.
//
// Ansible also looks for a role's dependencies beside that role's real directory, so those of a
// linked role are searched there too.
func resolveRoleDirs(repo *os.Root, shared []string, playbookDir string, roleNames map[string]struct{}, add func(string)) {
	searchRoots := slices.Concat(shared, []string{path.Join(playbookDir, "roles"), playbookDir})

	type wanted struct{ name, beside string }
	links := newRepoPaths(repo)
	var pending []wanted
	for name := range roleNames {
		pending = append(pending, wanted{name: name})
	}
	named := map[string]bool{}    // names searched for in searchRoots
	beside := map[wanted]bool{}   // names searched for beside a role that depends on them
	followed := map[string]bool{} // real role directories whose dependencies are pending or done
	for len(pending) > 0 {
		w := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if w.name == "" {
			continue
		}
		var roots []string
		if !named[w.name] {
			named[w.name] = true
			roots = append(roots, searchRoots...)
		}
		if w.beside != "" && !beside[w] {
			beside[w] = true
			roots = append(roots, w.beside)
		}
		for _, root := range roots {
			relDir := path.Join(root, w.name)
			real, _, ok := links.resolve(relDir)
			if !ok {
				continue
			}
			if info, err := repo.Lstat(filepath.FromSlash(real)); err != nil || !info.IsDir() {
				continue
			}
			add(relDir) // capture the whole role directory
			if followed[real] {
				continue
			}
			followed[real] = true
			for _, dep := range roleDependencies(repo, real) {
				pending = append(pending, wanted{dep, path.Dir(real)})
			}
		}
	}
}

// roleDependencies returns the names of the roles that the meta/main.yml in dir depends on.
func roleDependencies(repo *os.Root, dir string) []string {
	raw, err := repo.ReadFile(filepath.FromSlash(path.Join(dir, "meta", "main.yml")))
	if err != nil {
		return nil
	}
	var meta struct {
		Dependencies []interface{} `yaml:"dependencies"`
	}
	if yaml.Unmarshal(raw, &meta) != nil {
		return nil
	}
	var names []string
	for _, dep := range meta.Dependencies {
		switch d := dep.(type) {
		case string:
			names = append(names, d)
		case map[string]interface{}:
			n := stringField(d, "role")
			if n == "" {
				n = stringField(d, "name")
			}
			names = append(names, n)
		}
	}
	return names
}
