// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The modules a plan phase installed travel to guarded apply as a tar archive of the data
// directory's modules directory, bound to the saved plan by digest (#1384). Guarded apply restores
// it and initializes with -get=false, so it fetches nothing and needs no Git credential.

// maxPlanModulesBytes matches the API's bound on the archive (handlers.MaxPlanModulesBytes).
const maxPlanModulesBytes = 128 << 20

// Restore bounds; variables so tests can lower them.
var (
	maxModulesEntries       = 100_000
	maxModulesUnpackedBytes = int64(1 << 30)
)

const modulesDirName = "modules"

// archiveModules returns a deterministic tar archive of dataDir/modules, or nil when init installed
// no module.
func archiveModules(dataDir string, logLine func(string)) ([]byte, error) {
	root := filepath.Join(dataDir, modulesDirName)
	if info, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("reading the installed modules: %w", err)
	} else if !info.IsDir() {
		return nil, errors.New("the installed modules are not a directory")
	}
	var names []string
	if err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dataDir, p)
		if err != nil {
			return err
		}
		names = append(names, filepath.ToSlash(rel))
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing the installed modules: %w", err)
	}
	slices.Sort(names)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	const maxLoggedModuleLinks = 5
	var skippedLinks int
	var exampleLinks []string
	for _, name := range names {
		full := filepath.Join(dataDir, filepath.FromSlash(name))
		info, err := os.Lstat(full)
		if err != nil {
			return nil, err
		}
		h := &tar.Header{Name: name, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
		switch {
		case info.IsDir():
			h.Typeflag, h.Mode, h.Name = tar.TypeDir, 0o755, name+"/"
		case info.Mode().IsRegular():
			h.Typeflag, h.Mode, h.Size = tar.TypeReg, int64(info.Mode().Perm()|0o600), info.Size()
		default:
			// Restore accepts only directories and regular files.
			if info.Mode()&os.ModeSymlink != 0 {
				skippedLinks++
				if len(exampleLinks) < maxLoggedModuleLinks {
					exampleLinks = append(exampleLinks, name)
				}
			}
			continue
		}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg {
			f, err := os.Open(full) //nolint:gosec // G304: inside the job's own data directory
			if err != nil {
				return nil, err
			}
			_, err = io.Copy(tw, f)
			_ = f.Close()
			if err != nil {
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > maxPlanModulesBytes {
		return nil, fmt.Errorf("the installed modules archive is %d bytes, over the %d byte limit", buf.Len(), maxPlanModulesBytes)
	}
	if skippedLinks > 0 && logLine != nil {
		logLine(fmt.Sprintf("Warning: symbolic links skipped in the saved plan's modules archive (%d total, %d shown) %q",
			skippedLinks, len(exampleLinks), exampleLinks))
	}
	return buf.Bytes(), nil
}

// extractModules restores an archive into dataDir, accepting only directories and regular files
// under modules/ and refusing everything else before writing it.
func extractModules(r io.Reader, dataDir string) error {
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return fmt.Errorf("opening the modules root directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	tr := tar.NewReader(r)
	var entries int
	var unpacked int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading the modules archive: %w", err)
		}
		entries++
		if entries > maxModulesEntries {
			return fmt.Errorf("the modules archive has more than %d entries", maxModulesEntries)
		}
		name := h.Name
		clean := path.Clean(name)
		if path.IsAbs(name) || strings.Contains(name, "\\") || clean == ".." || strings.HasPrefix(clean, "../") ||
			(clean != modulesDirName && !strings.HasPrefix(clean, modulesDirName+"/")) {
			return fmt.Errorf("the modules archive holds an entry outside modules/: %q", name)
		}
		for _, segment := range strings.Split(name, "/") {
			if segment == ".." {
				return fmt.Errorf("the modules archive holds a parent path: %q", name)
			}
		}
		rel := filepath.FromSlash(clean)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(rel, 0o755); err != nil { //nolint:gosec // G301: module sources, read by the engine
				return err
			}
		case tar.TypeReg:
			if h.Size < 0 || unpacked+h.Size > maxModulesUnpackedBytes {
				return fmt.Errorf("the modules archive unpacks to more than %d bytes", maxModulesUnpackedBytes)
			}
			unpacked += h.Size
			if parent := filepath.Dir(rel); parent != "." {
				if err := root.MkdirAll(parent, 0o755); err != nil { //nolint:gosec // G301: as above
					return err
				}
			}
			f, err := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(h.Mode&0o755)|0o600) //nolint:gosec // G304: contained by os.Root and checked above
			if err != nil {
				return err
			}
			n, err := io.Copy(f, io.LimitReader(tr, h.Size))
			closeErr := f.Close()
			if err != nil || closeErr != nil || n != h.Size {
				return errors.Join(err, closeErr, errors.New("the modules archive is truncated"))
			}
		default:
			return fmt.Errorf("the modules archive holds a link or special file: %q", name)
		}
	}
}

// FetchPlanModules downloads a bound archive the way guarded preparation fetches its other inputs.
type fetchPlanModules func(ctx context.Context, ref runnercontract.BlobRef, validator, destination string, maxBytes int64) error

// restorePlanModules fetches the archive ref names into scratchDir, checks its size and digest and
// restores it into dataDir. A nil ref means the plan installed no module; anything that does not
// match fails, and nothing is ever fetched from a module source.
func restorePlanModules(ctx context.Context, fetch fetchPlanModules, ref *runnercontract.BlobRef, scratchDir, dataDir string) error {
	if ref == nil {
		return nil
	}
	if fetch == nil {
		return errors.New("guarded apply cannot fetch the saved plan's modules")
	}
	if ref.SizeBytes <= 0 || ref.SizeBytes > maxPlanModulesBytes {
		return errors.New("the saved plan's modules archive has an invalid size")
	}
	dest := filepath.Join(scratchDir, "plan-modules.tar")
	if err := fetch(ctx, *ref, "\""+ref.SHA256+"\"", dest, maxPlanModulesBytes); err != nil {
		return fmt.Errorf("fetching the saved plan's modules: %w", err)
	}
	defer func() { _ = os.Remove(dest) }()
	archive, err := os.ReadFile(dest) //nolint:gosec // G304: the scratch path above
	if err != nil {
		return err
	}
	sum := sha256.Sum256(archive)
	if int64(len(archive)) != ref.SizeBytes || hex.EncodeToString(sum[:]) != ref.SHA256 {
		return errors.New("the saved plan's modules archive does not match its binding")
	}
	if err := extractModules(bytes.NewReader(archive), dataDir); err != nil {
		return fmt.Errorf("restoring the saved plan's modules: %w", err)
	}
	return nil
}

// uploadPlanModules archives the modules the plan phase installed and stages them with the API,
// returning the digest the saved plan's upload names, or "" when there are none.
func uploadPlanModules(ctx context.Context, c *executor.Client, dataDir, jobID string, logLine func(string)) (string, error) {
	archive, err := archiveModules(dataDir, logLine)
	if err != nil || archive == nil {
		return "", err
	}
	upCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), executor.ArtifactUploadTimeout)
	defer cancel()
	if err := c.UploadPlanModules(upCtx, jobID, archive); err != nil {
		return "", fmt.Errorf("uploading the installed modules: %w", err)
	}
	sum := sha256.Sum256(archive)
	return hex.EncodeToString(sum[:]), nil
}
