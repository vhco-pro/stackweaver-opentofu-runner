// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"golang.org/x/mod/sumdb/dirhash"
)

type providerLockCheck struct {
	assignment  *runnercontract.ProviderLockAssignment
	observation *runnercontract.ProviderLockObservation
	log         func(string)
	// logged is the failure report already wrote to the job's log, and loggedCause what caused it.
	logged, loggedCause error
}

func (l *providerLockCheck) readonly() bool {
	return l.assignment != nil && l.assignment.Mode == "readonly"
}

func (l *providerLockCheck) before(dir, planPath string) error {
	if l.assignment == nil {
		return nil
	}
	l.observation = &runnercontract.ProviderLockObservation{}
	digest, size, data, err := readProviderLock(dir)
	l.observation.BeforeSHA256, l.observation.BeforeSizeBytes = digest, size
	if err := l.verify(digest, err); err != nil {
		return err
	}
	if !l.readonly() || planPath == "" {
		return nil
	}
	selected, err := cachedesc.ParseLockSelections(data)
	if err != nil {
		return l.failure(err)
	}
	plan, err := os.Open(planPath) //nolint:gosec // G304: the plan the engine just wrote in the job's directory
	if err != nil {
		return fmt.Errorf("opening the saved plan: %w", err)
	}
	defer func() { _ = plan.Close() }()
	info, err := plan.Stat()
	if err != nil {
		return fmt.Errorf("checking the saved plan: %w", err)
	}
	if !cachedesc.PlanMatchesLock(plan, info.Size(), selected) {
		return l.failure(errors.New("the saved plan's provider selections differ from the committed lock file"))
	}
	return nil
}

func (l *providerLockCheck) after(dir, dataDir string, cache *cacheUse, initErr error) error {
	if l.assignment == nil {
		return initErr
	}
	digest, size, body, err := readProviderLock(dir)
	obs := l.observation
	obs.AfterSHA256, obs.AfterSizeBytes = digest, size
	providers, parseErr := cachedesc.ParseLockFile(body)
	if parseErr == nil {
		for _, p := range providers {
			path := filepath.Join("providers", p.Source, p.Version, jobPlatform())
			installed := false
			if filepath.IsLocal(path) {
				info, err := os.Stat(filepath.Join(dataDir, path))
				installed = err == nil && info.IsDir()
			}
			source := cache.source
			if slices.Contains(cache.include, p.Source) {
				source = "cache"
			}
			obs.Providers = append(obs.Providers, runnercontract.ProviderObservation{
				SourceAddress: p.Source, Version: p.Version, Hashes: p.Hashes, Installed: installed, ConfiguredSource: source,
			})
		}
	}
	if err := l.verify(digest, err); err != nil {
		return err
	}
	if initErr != nil && l.readonly() {
		return l.failure(initErr)
	}
	if initErr == nil && l.readonly() {
		if err := l.verifyPackages(dataDir, providers, parseErr); err != nil {
			return err
		}
	}
	obs.Initialized = initErr == nil && err == nil && parseErr == nil
	return initErr
}

// verifyPackages holds each installed package to the lock file's h1: hashes, as the engine does when
// it starts a provider. Init accepts a package its zh: hash matches and a read-only init does not save
// the h1: hash it computed, so without this check the plan fails with a message that names no remedy.
func (l *providerLockCheck) verifyPackages(dataDir string, providers []cachedesc.LockedProvider, parseErr error) error {
	if parseErr != nil {
		return l.failure(parseErr)
	}
	var missing []string
	for _, p := range providers {
		path := filepath.Join("providers", p.Source, p.Version, jobPlatform())
		if !filepath.IsLocal(path) {
			return l.failure(fmt.Errorf("provider %s %s has no valid package path", p.Source, p.Version))
		}
		// An installation method may link the package directory, and dirhash does not follow a link.
		dir, err := filepath.EvalSymlinks(filepath.Join(dataDir, path))
		if err != nil {
			return l.failure(fmt.Errorf("finding the package of provider %s %s: %w", p.Source, p.Version, err))
		}
		hash, err := dirhash.HashDir(dir, "", dirhash.Hash1)
		if err != nil {
			return l.failure(fmt.Errorf("hashing the package of provider %s %s: %w", p.Source, p.Version, err))
		}
		if !slices.Contains(p.Hashes, hash) {
			missing = append(missing, p.Source+" "+p.Version)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return l.report(fmt.Sprintf(" It has no h1: hash of the %s package of %s.", jobPlatform(), strings.Join(missing, ", ")),
		errors.New("the lock file does not cover this job's platform"))
}

func (l *providerLockCheck) verify(digest string, err error) error {
	if !l.readonly() {
		return nil
	}
	if err != nil {
		return l.failure(err)
	}
	if digest != l.assignment.LockFileSHA256 {
		return l.failure(errors.New(".terraform.lock.hcl differs from the committed lock file"))
	}
	return nil
}

func (l *providerLockCheck) failure(cause error) error { return l.report("", cause) }

// report logs what is wrong with the lock file and how to fix it, and returns it as the phase's failure.
func (l *providerLockCheck) report(detail string, cause error) error {
	line := fmt.Sprintf("This workspace uses only the committed provider lock file as required by the %s.", l.assignment.Level)
	if l.assignment.LockFileSHA256 == "" {
		line += " The configuration has no lock file."
	}
	line += detail + " Run tofu init locally, then tofu providers lock -platform=" + jobPlatform() + " and commit .terraform.lock.hcl." +
		" Repeat -platform for each platform this workspace's jobs run on."
	err := fmt.Errorf("%s Cause: %w", line, cause)
	if l.log != nil {
		l.log(line)
		l.logged, l.loggedCause = err, cause
	}
	return err
}

// unreported is the part of err the job's log does not show yet: the cause alone for a failure
// report logged.
func (l *providerLockCheck) unreported(err error) error {
	if l.logged != nil && errors.Is(err, l.logged) {
		return l.loggedCause
	}
	return err
}

func readProviderLock(dir string) (string, int64, []byte, error) {
	const limit = cachedesc.MaxLockFileBytes
	path := filepath.Join(dir, cachedesc.LockFileName)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", 0, nil, nil
	}
	if err != nil {
		return "", 0, nil, fmt.Errorf("checking the provider lock file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return "", info.Size(), nil, errors.New("the provider lock file must be a regular file of at most 1 MiB")
	}
	file, err := os.Open(path) //nolint:gosec // G304: the lock file of the job's own directory
	if err != nil {
		return "", 0, nil, fmt.Errorf("opening the provider lock file: %w", err)
	}
	defer func() { _ = file.Close() }()
	body, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return "", 0, nil, fmt.Errorf("reading the provider lock file: %w", err)
	}
	if len(body) > limit {
		return "", int64(len(body)), nil, errors.New("the provider lock file exceeds 1 MiB")
	}
	return fmt.Sprintf("%x", sha256.Sum256(body)), int64(len(body)), body, nil
}
