// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package cachedesc reads what a job's configuration pins (#933, D7): the providers and their
// hashes of an OpenTofu dependency lock file and the collections and roles of an Ansible
// requirements file. The API resolves a job's cache descriptor from them, and the executor reports
// what it installed beyond the descriptor with the same readings.
package cachedesc

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"
)

// LockFileName is the dependency lock file OpenTofu writes beside a configuration.
const LockFileName = ".terraform.lock.hcl"

// MaxLockFileBytes bounds both the committed and the embedded dependency lock.
const MaxLockFileBytes = 1 << 20

// requirementsLocations are the places Ansible requirements may be in a directory, in the order AWX
// installs them. Each holds one file: the first of its names that exists.
var requirementsLocations = [][]string{
	{"roles/requirements.yml", "roles/requirements.yaml"},
	{"collections/requirements.yml", "collections/requirements.yaml"},
	{"requirements.yaml", "requirements.yml"},
}

// requirementsDirs are the directories whose requirements a job can install: the repository root,
// where AWX looks, then the playbook's own directory.
func requirementsDirs(playbookPath string) []string {
	dirs := []string{"."}
	if dir := path.Dir(clean(playbookPath)); dir != "." {
		dirs = append(dirs, dir)
	}
	return dirs
}

// RequirementsFiles are the repository paths where a playbook's Galaxy requirements may be. A job
// installs those InstalledRequirements picks.
func RequirementsFiles(playbookPath string) []string {
	var out []string
	for _, dir := range requirementsDirs(playbookPath) {
		for _, names := range requirementsLocations {
			for _, n := range names {
				out = append(out, path.Join(dir, n))
			}
		}
	}
	return out
}

// InstalledRequirements are the requirements files a job installs, in order, of the RequirementsFiles
// that exist: every location of the root, or of the playbook's own directory when the root has
// none.
func InstalledRequirements(playbookPath string, exists func(name string) bool) []string {
	for _, dir := range requirementsDirs(playbookPath) {
		var out []string
		for _, names := range requirementsLocations {
			for _, n := range names {
				if name := path.Join(dir, n); exists(name) {
					out = append(out, name)
					break
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// LockedProvider is one provider block of a lock file.
type LockedProvider struct {
	Source  string
	Version string
	Hashes  []string
}

// ZipHashes are the provider's zh: hashes, the sha256 of its package zips, lowercase.
func (p LockedProvider) ZipHashes() []string {
	var out []string
	for _, h := range p.Hashes {
		if hex, ok := strings.CutPrefix(h, "zh:"); ok && len(hex) == 64 {
			out = append(out, strings.ToLower(hex))
		}
	}
	return out
}

// ParseLockFile reads the provider blocks of a dependency lock file.
func ParseLockFile(data []byte) ([]LockedProvider, error) {
	f, diags := hclparse.NewParser().ParseHCL(data, LockFileName)
	if diags.HasErrors() {
		return nil, fmt.Errorf("parsing the lock file: %s", diags.Error())
	}
	body, ok := f.Body.(*hclsyntax.Body)
	if !ok {
		return nil, errors.New("parsing the lock file: unexpected body")
	}
	if len(body.Attributes) != 0 {
		return nil, errors.New("parsing the lock file: unexpected top-level attributes")
	}
	var out []LockedProvider
	for _, b := range body.Blocks {
		if b.Type == "module" && len(b.Labels) == 1 {
			continue
		}
		if b.Type != "provider" || len(b.Labels) != 1 {
			return nil, fmt.Errorf("parsing the lock file: unexpected %s block", b.Type)
		}
		if len(b.Body.Blocks) != 0 {
			return nil, fmt.Errorf("parsing the lock file: unexpected nested block for %s", b.Labels[0])
		}
		for name := range b.Body.Attributes {
			if name != "version" && name != "constraints" && name != "hashes" {
				return nil, fmt.Errorf("parsing the lock file: unexpected %s attribute for %s", name, b.Labels[0])
			}
		}
		p := LockedProvider{Source: b.Labels[0]}
		if a, ok := b.Body.Attributes["version"]; ok {
			if v, d := a.Expr.Value(nil); !d.HasErrors() && v.Type() == cty.String && !v.IsNull() {
				p.Version = v.AsString()
			}
		}
		if a, ok := b.Body.Attributes["hashes"]; ok {
			v, d := a.Expr.Value(nil)
			if d.HasErrors() || (!v.Type().IsTupleType() && !v.Type().IsListType()) {
				return nil, fmt.Errorf("parsing the lock file: the hashes of %s are not a list", p.Source)
			}
			for it := v.ElementIterator(); it.Next(); {
				_, h := it.Element()
				if h.Type() != cty.String || h.IsNull() || h.AsString() == "" {
					return nil, fmt.Errorf("parsing the lock file: the hashes of %s must be non-empty strings", p.Source)
				}
				p.Hashes = append(p.Hashes, h.AsString())
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// ParseLockSelections returns the locked versions and sorted, unique hash sets.
func ParseLockSelections(data []byte) (map[string]models.ProviderLockSelection, error) {
	providers, err := ParseLockFile(data)
	if err != nil {
		return nil, err
	}
	selections := make(map[string]models.ProviderLockSelection, len(providers))
	for _, provider := range providers {
		if _, exists := selections[provider.Source]; exists {
			return nil, fmt.Errorf("provider %s appears more than once in the lock file", provider.Source)
		}
		if provider.Version == "" {
			return nil, fmt.Errorf("provider %s has no version in the lock file", provider.Source)
		}
		slices.Sort(provider.Hashes)
		selections[provider.Source] = models.ProviderLockSelection{Version: provider.Version, Hashes: slices.Compact(provider.Hashes)}
	}
	return selections, nil
}

// PlanMatchesLock reads the plan's re-serialized selections. A plan with no external providers
// can contain an empty lock entry even when the configuration has no lock file.
func PlanMatchesLock(plan io.ReaderAt, size int64, committed map[string]models.ProviderLockSelection) bool {
	archive, err := zip.NewReader(plan, size)
	if err != nil || committed == nil {
		return false
	}
	var lock *zip.File
	for _, file := range archive.File {
		if file.Name != LockFileName {
			continue
		}
		if lock != nil || file.UncompressedSize64 > MaxLockFileBytes || !file.Mode().IsRegular() {
			return false
		}
		lock = file
	}
	if lock == nil {
		return len(committed) == 0
	}
	reader, err := lock.Open()
	if err != nil {
		return false
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(io.LimitReader(reader, MaxLockFileBytes+1))
	if err != nil || len(data) > MaxLockFileBytes {
		return false
	}
	embedded, err := ParseLockSelections(data)
	return err == nil && maps.EqualFunc(embedded, committed, func(a, b models.ProviderLockSelection) bool {
		return a.Version == b.Version && slices.Equal(a.Hashes, b.Hashes)
	})
}

// Requirement is one collection or role of a requirements file.
type Requirement struct {
	// Name is the namespace.name, or the source URL of a git or URL requirement.
	Name    string
	Version string
	// Type is "git" for a git source, "url" or "file" for those, empty for Galaxy.
	Type string
}

var exactVersion = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)*([-+][0-9A-Za-z.-]+)?$`)

// Pinned reports whether the version names exactly one release (no range, no wildcard). A git
// requirement's branch or tag is not judged here.
func (r Requirement) Pinned() bool { return exactVersion.MatchString(r.Version) }

// Galaxy reports whether the requirement comes from a Galaxy server.
func (r Requirement) Galaxy() bool { return r.Type == "" || r.Type == "galaxy" }

// GitSource splits a git requirement's name into the repository it clones and the subdirectory of
// the repository it installs from: ansible-galaxy reads "git+<url>#/<path>/" as the collection at
// <path> of <url>. A git source is cached by its repository and commit, whatever subdirectory a
// requirement installs from (#933, D7).
func GitSource(name string) (repo, subdir string) {
	repo, subdir, _ = strings.Cut(strings.TrimPrefix(name, "git+"), "#")
	return repo, strings.Trim(subdir, "/")
}

// Requirements are a requirements file's collections and roles.
type Requirements struct {
	Collections []Requirement
	Roles       []Requirement
	// RoleList is whether the file is the older bare list of roles rather than a mapping.
	RoleList bool
	// Empty is whether the file declares nothing at all, not even an empty list; ansible-galaxy
	// refuses such a file.
	Empty bool
}

// ParseRequirements reads a requirements file in either form ansible-galaxy accepts: a mapping
// with collections and roles, or the older bare list of roles.
func ParseRequirements(data []byte) (Requirements, error) {
	var node yaml.Node
	if err := yaml.Unmarshal(data, &node); err != nil {
		return Requirements{}, fmt.Errorf("parsing the requirements: %w", err)
	}
	var out Requirements
	if len(node.Content) == 0 || node.Content[0].Tag == "!!null" {
		out.Empty = true
		return out, nil
	}
	root := node.Content[0]
	switch root.Kind {
	case yaml.SequenceNode:
		out.Roles, out.RoleList = requirementList(root), true
	case yaml.MappingNode:
		for i := 0; i+1 < len(root.Content); i += 2 {
			switch root.Content[i].Value {
			case "collections":
				out.Collections = requirementList(root.Content[i+1])
			case "roles":
				out.Roles = requirementList(root.Content[i+1])
			}
		}
	case yaml.DocumentNode, yaml.ScalarNode, yaml.AliasNode:
		return out, errors.New("parsing the requirements: neither a mapping nor a list")
	}
	return out, nil
}

func requirementList(n *yaml.Node) []Requirement {
	if n.Kind != yaml.SequenceNode {
		return nil
	}
	var out []Requirement
	for _, item := range n.Content {
		if r := requirement(item); r.Name != "" {
			out = append(out, r)
		}
	}
	return out
}

// requirement reads one entry of a list; one in a form it does not read has no name.
func requirement(item *yaml.Node) Requirement {
	var r Requirement
	switch item.Kind {
	case yaml.ScalarNode:
		r.Name = item.Value
	case yaml.MappingNode:
		fields := map[string]string{}
		for i := 0; i+1 < len(item.Content); i += 2 {
			fields[item.Content[i].Value] = item.Content[i+1].Value
		}
		r.Name = fields["name"]
		if src := fields["src"]; src != "" && (r.Name == "" || strings.Contains(src, "://")) {
			r.Name = src
		}
		r.Version = fields["version"]
		r.Type = firstNonEmpty(fields["type"], fields["scm"], fields["source_type"])
	case yaml.DocumentNode, yaml.SequenceNode, yaml.AliasNode:
		return Requirement{}
	}
	if strings.HasPrefix(r.Name, "git+") {
		r.Type = "git"
	}
	if r.Type == "galaxy" {
		r.Type = ""
	}
	return r
}

// ParseRequirementsWithout reads a requirements file as a job that takes the collections names from its
// image installs it (#1600, D2): without the entries WithoutCollections leaves out, which it returns
// too. The result is Empty when nothing else remains.
func ParseRequirementsWithout(data []byte, names []string) (Requirements, []Requirement, error) {
	reqs, err := ParseRequirements(data)
	if err != nil || len(names) == 0 {
		return reqs, nil, err
	}
	rest, left, err := WithoutCollections(data, names)
	if err != nil || len(left) == 0 {
		return reqs, nil, err
	}
	reqs.Collections = slices.DeleteFunc(reqs.Collections, func(r Requirement) bool {
		return r.Galaxy() && slices.Contains(names, r.Name)
	})
	reqs.Empty = rest == nil
	return reqs, left, nil
}

// WithoutCollections returns the requirements file data without its entries for the Galaxy
// collections names, and those entries (#1600, D2). The rest is nil when nothing remains to install,
// and data itself when no entry was left out. An entry in a form ParseRequirements does not read, or
// from another source than a Galaxy server, stays. When an entry defines a YAML anchor that the rest
// of the file refers to, the file cannot be read without it and nothing is left out.
func WithoutCollections(data []byte, names []string) (rest []byte, left []Requirement, err error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("parsing the requirements: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return data, nil, nil
	}
	root := doc.Content[0]
	remains := false
	removed := map[*yaml.Node]bool{}
	for i := 0; i+1 < len(root.Content); i += 2 {
		key, list := root.Content[i].Value, root.Content[i+1]
		if key == "collections" && list.Kind == yaml.SequenceNode {
			list.Content = slices.DeleteFunc(list.Content, func(item *yaml.Node) bool {
				r := requirement(item)
				if !r.Galaxy() || !slices.Contains(names, r.Name) {
					return false
				}
				left = append(left, r)
				walk(item, func(n *yaml.Node) { removed[n] = true })
				return true
			})
		}
		if (key != "collections" && key != "roles") || list.Kind != yaml.SequenceNode || len(list.Content) > 0 {
			remains = true
		}
	}
	dangling := false
	walk(&doc, func(n *yaml.Node) { dangling = dangling || n.Kind == yaml.AliasNode && removed[n.Alias] })
	switch {
	case len(left) == 0 || dangling:
		return data, nil, nil
	case !remains:
		return nil, left, nil
	}
	if rest, err = yaml.Marshal(&doc); err != nil {
		return nil, nil, fmt.Errorf("writing the requirements: %w", err)
	}
	return rest, left, nil
}

// walk calls visit for n and every node written below it; it does not follow an alias.
func walk(n *yaml.Node, visit func(*yaml.Node)) {
	visit(n)
	for _, child := range n.Content {
		walk(child, visit)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// ErrFileTooLarge is ReadFromTarGz's error for a file over its limit.
var ErrFileTooLarge = errors.New("the file is too large")

// ReadFromTarGz reads named files from a configuration, up to maxBytes each. The last regular entry
// of a path counts. A requested file reached through a link is read in a second pass so the link
// and its target can appear in either order. The API reads at most MaxSnapshotBytes per pass.
func ReadFromTarGz(r io.ReadSeeker, names []string, maxBytes int64) (map[string][]byte, error) {
	start, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, fmt.Errorf("locating the configuration archive: %w", err)
	}
	links := map[string]string{}
	opts := tarRead{maxFile: maxBytes, maxTotal: MaxSnapshotBytes, configLinks: links}
	files, err := readTarGz(r, names, opts)
	if err != nil || len(links) == 0 {
		return files, err
	}
	linkedNames := map[string][]string{}
	linkPaths, cacheLinkPaths := executor.ConfigurationLinkNames(links)
	for _, name := range names {
		relative := filepath.FromSlash(clean(name))
		link := executor.ConfigurationLinkOnPath(links, relative)
		if link == "" {
			continue
		}
		target, err := executor.ConfigurationLinkTarget(links, linkPaths, cacheLinkPaths, link)
		if err != nil {
			return nil, err
		}
		delete(files, name)
		if target == "" {
			continue
		}
		if relative != link {
			target = filepath.Join(target, strings.TrimPrefix(relative, link+string(filepath.Separator)))
		}
		target = filepath.ToSlash(target)
		linkedNames[target] = append(linkedNames[target], name)
	}
	if len(linkedNames) == 0 {
		return files, nil
	}
	if _, err := r.Seek(start, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewinding the configuration archive: %w", err)
	}
	opts.configLinks = nil
	targets, err := readTarGz(r, slices.Collect(maps.Keys(linkedNames)), opts)
	if err != nil {
		return nil, err
	}
	for target, data := range targets {
		for _, name := range linkedNames[target] {
			files[name] = data
		}
	}
	return files, nil
}

// ReadSnapshotFiles reads the files of names that a playbook snapshot carries as ReadFromTarGz does,
// also through the snapshot's symbolic links, as executor.ExtractPlaybookSnapshot restores them. A
// snapshot holds its links before its files, and each path once, so reading stops once every name is read.
func ReadSnapshotFiles(r io.Reader, names []string, maxBytes int64) (map[string][]byte, error) {
	return readTarGz(r, names, tarRead{maxFile: maxBytes, maxTotal: MaxSnapshotBytes, snapshot: true})
}

// MaxSnapshotBytes bounds how much of one playbook snapshot or configuration the API reads to answer a
// request.
const MaxSnapshotBytes = 256 << 20

// ErrSnapshotTooLarge marks an archive that unpacks to more than MaxSnapshotBytes.
var ErrSnapshotTooLarge = errors.New("the archive unpacks to more than the API reads")

// ReadSnapshotFile reads one file as ReadSnapshotFiles does, and stops once it is found, so what the
// archive holds behind it counts against no bound. The file is absent when ok is false.
func ReadSnapshotFile(r io.Reader, name string, maxBytes int64) (content []byte, ok bool, err error) {
	files, err := readTarGz(r, []string{name}, tarRead{maxFile: maxBytes, maxTotal: MaxSnapshotBytes, snapshot: true})
	if err != nil {
		return nil, false, err
	}
	content, ok = files[name]
	return content, ok, nil
}

// unpackLimit reads up to left bytes, and fails with ErrSnapshotTooLarge on more.
type unpackLimit struct {
	r    io.Reader
	left int64
}

func (l *unpackLimit) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, ErrSnapshotTooLarge
	}
	n, err := l.r.Read(p[:min(int64(len(p)), l.left)])
	l.left -= int64(n)
	return n, err
}

// The bounds on a snapshot's links: customers' repositories shape them, and the API follows them.
const (
	maxLinkBytes    = 4 << 20 // the names and targets of all links together
	maxPathBytes    = 4096    // one path, as Linux bounds it
	maxPathSegments = 10_000  // what following one name may walk
)

// tarRead is how readTarGz reads an archive.
type tarRead struct {
	maxFile     int64             // the bytes of one named file
	maxTotal    int64             // the unpacked bytes read of the archive
	snapshot    bool              // a playbook snapshot: follow its links and stop once every name is read
	configLinks map[string]string // record configuration links for a later pass
}

// readTarGz reads the named files of an archive. The last entry of a path counts.
func readTarGz(r io.Reader, names []string, opts tarRead) (map[string][]byte, error) {
	links := map[string]string{}
	linkBytes := 0
	var want map[string][]string // by the path of the file itself; built once the links are read
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("reading the archive: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(&unpackLimit{r: gz, left: opts.maxTotal})
	found := map[string][]byte{}
	tooLarge := map[string]error{} // by name: its last entry so far is over the limit
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			for _, name := range names {
				if tooLarge[name] != nil {
					return nil, tooLarge[name]
				}
			}
			return found, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading the archive: %w", err)
		}
		if h.Typeflag == tar.TypeSymlink && (opts.snapshot || opts.configLinks != nil) {
			limit := maxLinkBytes
			if opts.configLinks != nil {
				limit = executor.MaxConfigurationLinkBytes
			}
			if linkBytes += len(h.Name) + len(h.Linkname); linkBytes > limit {
				return nil, fmt.Errorf("the archive's symbolic links take more than %d bytes", limit)
			}
			if opts.snapshot {
				links[clean(h.Name)] = h.Linkname
			} else {
				opts.configLinks[filepath.FromSlash(clean(h.Name))] = filepath.FromSlash(h.Linkname)
			}
			continue
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if want == nil {
			want = map[string][]string{}
			for _, n := range names {
				if file, ok := followLinks(links, clean(n)); ok {
					want[file] = append(want[file], n)
				}
			}
		}
		wanted := want[clean(h.Name)]
		if len(wanted) == 0 {
			continue
		}
		if h.Size > opts.maxFile {
			for _, name := range wanted {
				tooLarge[name] = fmt.Errorf("%w: %s, over %d bytes", ErrFileTooLarge, h.Name, opts.maxFile)
			}
			if opts.snapshot {
				return nil, tooLarge[wanted[0]]
			}
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, opts.maxFile))
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", h.Name, err)
		}
		for _, name := range wanted {
			found[name] = b
			delete(tooLarge, name)
		}
		if opts.snapshot && len(found) == len(names) {
			return found, nil
		}
	}
}

// followLinks returns the path name leads to through links, by path to target. It is false for one
// that leaves the archive, does not end or is over a bound.
func followLinks(links map[string]string, name string) (string, bool) {
	rest := []string{name} // the paths still to walk, the next one last
	at := "."
	for range maxPathSegments {
		if len(rest) == 0 {
			return at, true
		}
		last := len(rest) - 1
		part, more, found := strings.Cut(rest[last], "/")
		if found {
			rest[last] = more
		} else {
			rest = rest[:last]
		}
		switch part {
		case "", ".":
			continue
		case "..":
			if at == "." {
				return "", false
			}
			at = path.Dir(at)
			continue
		}
		next := path.Join(at, part)
		if len(next) > maxPathBytes {
			return "", false
		}
		target, linked := links[next]
		switch {
		case !linked:
			at = next
		case path.IsAbs(target):
			return "", false
		default:
			rest = append(rest, target)
		}
	}
	return "", false
}

func clean(p string) string { return strings.TrimPrefix(path.Clean("/"+p), "/") }
