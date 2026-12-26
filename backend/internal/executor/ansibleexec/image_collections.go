// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// A project can name collections that its jobs take from the job image (#1600, D2). The job skips the
// repository's requirement for them and puts the image's copy first on the collections search path.

// imageCollection is a collection as the job image holds it.
type imageCollection struct{ name, version, dir string }

// imageCollections is what a job takes from its image, and what that changed.
type imageCollections struct {
	found []imageCollection
	// skipped holds, by collection, the version of each requirement the install left out; an empty
	// one named none.
	skipped map[string][]string
	// replaced holds the collections of which the install had left a copy.
	replaced map[string]bool
}

// checkImageCollections finds what the job takes from its image, and returns nil when that is nothing.
// A setting that cannot take effect is an error for the job's owner: the image lacks a collection, or
// the repository carries its own copy, which Ansible always prefers. home is as in
// findImageCollections.
func checkImageCollections(ctx context.Context, arts *runnercontract.AnsibleArtifacts, jobDir, repoDir string, home []string) (*imageCollections, error) {
	if len(arts.ImageCollections) == 0 {
		return nil, nil //nolint:nilnil // the job takes nothing from its image
	}
	found, err := findImageCollections(ctx, arts.ImageCollections, arts.JobImage, jobDir, home)
	if err != nil {
		return nil, err
	}
	copies, err := repositoryCopies(repoDir, arts.ImageCollections)
	if err != nil {
		return nil, err
	}
	var carried []string
	for _, name := range arts.ImageCollections {
		if dir, ok := copies[name]; ok {
			carried = append(carried, fmt.Sprintf("The project takes %s from the job image, and the repository carries its own copy in %s, which Ansible prefers.", name, dir))
		}
	}
	if len(carried) > 0 {
		return nil, errors.New(strings.Join(carried, "\n"))
	}
	return &imageCollections{found: found}, nil
}

// link puts the image's copies in the job's own collections directory, which comes first on the search
// path, in place of any copy the install left there. staged is that directory, or empty when nothing
// was installed; link then makes one. It returns the directory.
func (c *imageCollections) link(jobDir, staged string) (string, error) {
	if c == nil {
		return staged, nil
	}
	if staged == "" {
		staged = filepath.Join(jobDir, "galaxy", "collections")
	}
	c.replaced = map[string]bool{}
	for _, image := range c.found {
		namespace, name, _ := strings.Cut(image.name, ".")
		dir := filepath.Join(staged, "ansible_collections", namespace)
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // workspace directories need 0o755 for compatibility
			return "", fmt.Errorf("creating the directory for the image's %s: %w", image.name, err)
		}
		place := filepath.Join(dir, name)
		if _, err := os.Lstat(place); err == nil {
			c.replaced[image.name] = true
			if err := os.RemoveAll(place); err != nil {
				return "", fmt.Errorf("removing the installed copy of %s: %w", image.name, err)
			}
		}
		if err := os.Symlink(image.dir, place); err != nil {
			return "", fmt.Errorf("linking the image's %s: %w", image.name, err)
		}
	}
	return staged, nil
}

// names are the collections the job takes from its image.
func (c *imageCollections) names() []string {
	if c == nil {
		return nil
	}
	var out []string
	for _, f := range c.found {
		out = append(out, f.name)
	}
	return out
}

// skip records the requirements the install left out.
func (c *imageCollections) skip(left []cachedesc.Requirement) {
	if c.skipped == nil {
		c.skipped = map[string][]string{}
	}
	for _, r := range left {
		c.skipped[r.Name] = append(c.skipped[r.Name], r.Version)
	}
}

// filtered writes the requirements file at path, f's own or its rewritten copy, without the job's
// image collections to a file the caller removes.
func (in GalaxyInstall) filtered(f requirementsFile, path string) (string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the job's own playbook repository
	if err != nil {
		return "", fmt.Errorf("reading the requirements %s: %w", f.name, err)
	}
	rest, _, err := cachedesc.WithoutCollections(data, in.Image.names())
	if err != nil {
		return "", err
	}
	out, err := in.writeRequirements(rest)
	if err != nil {
		return "", fmt.Errorf("writing the requirements %s without the image's collections: %w", f.name, err)
	}
	return out, nil
}

// events say which copy of each image collection the job uses and what it left out for it.
func (c *imageCollections) events() []Event {
	if c == nil {
		return nil
	}
	var out []Event
	for _, image := range c.found {
		text := fmt.Sprintf("Using the job image's %s %s (project setting)", image.name, image.version)
		for _, version := range c.skipped[image.name] {
			text += fmt.Sprintf("; the repository's requirement %s was not installed", strings.TrimSpace(image.name+" "+version))
		}
		if c.replaced[image.name] {
			text += "; a copy installed as a dependency was replaced"
		}
		out = append(out, Event{Event: "image_collection", Task: "Image collection", Stdout: text + "\n"})
	}
	return out
}

// imageCollectionFailedEvent says why a job's image collections cannot take effect.
func imageCollectionFailedEvent(err error) Event {
	return Event{Event: "image_collection_failed", Task: "Image Collection Unavailable", Stderr: err.Error() + "\n", Failed: true}
}

// findImageCollections returns the job image's copy of each of names, or an error for the job's owner
// when the image lacks one. It asks the image's own ansible-galaxy in an empty directory with an empty
// configuration, so neither the repository nor the job's configuration can stand in for the image.
// home is the job's own home when the executor made one, because the inherited one is then shared with
// other jobs; image names the image in the error and may be empty.
func findImageCollections(ctx context.Context, names []string, image, jobDir string, home []string) ([]imageCollection, error) {
	dir := filepath.Join(jobDir, "image-collections")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the directory to list the job image's collections in: %w", err)
	}
	cfg := dir + ".cfg"
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		return nil, fmt.Errorf("writing the configuration to list the job image's collections with: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, galaxyInstallTimeout)
	defer cancel()
	cmd := executor.AuxiliaryCommand(ctx, "ansible-galaxy", "collection", "list", "--format", "json")
	cmd.Dir = dir
	cmd.WaitDelay = galaxyKillGrace
	cmd.Env = append(append(ansible.InheritedEnv(), home...), "ANSIBLE_CONFIG="+cfg)
	listing, err := executor.Output(ctx, cmd)
	if err != nil {
		if exit, ok := errors.AsType[*exec.ExitError](err); ok {
			err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
		}
		return nil, fmt.Errorf("listing the job image's collections: %w", err)
	}
	copies, err := imageCopies(listing, cmd.Env)
	if err != nil {
		return nil, err
	}
	var found []imageCollection
	var missing []string
	for _, name := range names {
		if c, ok := copies[name]; ok {
			found = append(found, c)
			continue
		}
		missing = append(missing, fmt.Sprintf("The project takes %s from the job image, and %s does not contain it.", name, strings.TrimSpace("the image "+image)))
	}
	if len(missing) > 0 {
		return nil, errors.New(strings.Join(missing, "\n"))
	}
	return found, nil
}

// imageCopies reads the JSON listing of ansible-galaxy and returns the copy of each collection that
// Ansible, run with env, would load: the first of the configured collection paths that has it, then
// the ones bundled with Ansible. The listing itself orders the paths by name.
func imageCopies(listing []byte, env []string) (map[string]imageCollection, error) {
	var paths map[string]map[string]struct{ Version string }
	if err := json.Unmarshal(listing, &paths); err != nil {
		return nil, fmt.Errorf("reading the list of the job image's collections: %w", err)
	}
	var order []string
	for _, dir := range collectionPaths(env) {
		if filepath.Base(dir) != "ansible_collections" {
			dir = filepath.Join(dir, "ansible_collections")
		}
		order = append(order, dir)
	}
	copies := map[string]imageCollection{}
	for _, dir := range slices.Concat(order, slices.Sorted(maps.Keys(paths))) {
		for name, c := range paths[dir] {
			if _, ok := copies[name]; ok {
				continue
			}
			namespace, short, _ := strings.Cut(name, ".")
			copies[name] = imageCollection{name: name, version: c.Version, dir: filepath.Join(dir, namespace, short)}
		}
	}
	return copies, nil
}

// collectionPaths are the directories Ansible searches for collections with env and no configuration
// file, in order.
func collectionPaths(env []string) []string {
	if configured := envLookup(env, "ANSIBLE_COLLECTIONS_PATH"); configured != "" {
		return filepath.SplitList(configured)
	}
	home := envLookup(env, "ANSIBLE_HOME")
	if home == "" {
		home = filepath.Join(envLookup(env, "HOME"), ".ansible")
	}
	return []string{filepath.Join(home, "collections"), ansibleDefaultPaths["ANSIBLE_COLLECTIONS_PATH"]}
}

// repositoryCopies returns, for each of names that the repository carries its own copy of, where that
// copy is. Ansible loads a collection from the collections directory beside a playbook before any
// other copy, so the image's could not take effect.
func repositoryCopies(repoDir string, names []string) (map[string]string, error) {
	copies := map[string]string{}
	err := filepath.WalkDir(repoDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Name() == ".git" && entry.IsDir() {
			return filepath.SkipDir
		}
		// Not a check for a directory: the entry may be a link to one.
		if entry.Name() != "collections" {
			return nil
		}
		for _, name := range names {
			namespace, short, _ := strings.Cut(name, ".")
			dir := filepath.Join(path, "ansible_collections", namespace, short)
			if info, err := os.Stat(dir); err != nil || !info.IsDir() || copies[name] != "" {
				continue
			}
			rel, err := filepath.Rel(repoDir, dir)
			if err != nil {
				return err
			}
			copies[name] = rel
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("searching the repository for collections: %w", err)
	}
	return copies, nil
}
