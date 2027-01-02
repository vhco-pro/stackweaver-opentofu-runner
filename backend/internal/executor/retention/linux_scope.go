// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type LinuxPolicy struct {
	RevisionFile     string `json:"-"`
	Supervisor       string `json:"supervisor"`
	SupervisorSHA256 string `json:"supervisor_sha256"`
	Engine           string `json:"engine"`
	EngineSHA256     string `json:"engine_sha256"`
	Descendant       string `json:"descendant"`
	DescendantSHA256 string `json:"descendant_sha256"`
}

type LinuxScopeConfig struct {
	DelegatedCgroup string
	Scope           string
	EnginePath      string
	EngineSHA256    string
	EngineUID       uint32
	EngineGID       uint32
	Policy          LinuxPolicy
}

// LinuxScope is explicitly created under the installation's delegated cgroup.
// The engine is born inside it, so there is no interval in which the child can
// fork outside the scope before it is attached.
type LinuxScope struct {
	config LinuxScopeConfig
	oci    *OCIScopeConfig
	root   *os.Root
	group  *os.File
	bootID string
	used   atomic.Bool
}

func OpenLinuxScope(cfg LinuxScopeConfig) (*LinuxScope, error) {
	if !filepath.IsAbs(cfg.DelegatedCgroup) || filepath.Base(cfg.Scope) != cfg.Scope || cfg.Scope == "" || cfg.Scope == "." || cfg.Scope == ".." ||
		cfg.EngineUID == 0 || cfg.EngineGID == 0 || int64(cfg.EngineUID) == int64(os.Geteuid()) {
		return nil, ErrIsolationUnconfirmed
	}
	if err := verifyPolicy(cfg.Policy); err != nil {
		return nil, err
	}
	if err := verifyEngineFile(cfg.EnginePath, cfg.EngineSHA256); err != nil {
		return nil, err
	}
	boot, err := LinuxBootID()
	if err != nil {
		return nil, err
	}
	parent, err := os.OpenRoot(cfg.DelegatedCgroup)
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	if err := parent.Mkdir(cfg.Scope, 0o700); err != nil {
		return nil, err
	}
	s, err := openLinuxCgroup(parent, cfg.Scope)
	if err != nil {
		return nil, err
	}
	s.config, s.bootID = cfg, boot
	return s, nil
}

func openLinuxCgroup(parent *os.Root, name string) (*LinuxScope, error) {
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	group, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	s := &LinuxScope{root: root, group: group}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(group.Fd()), &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		s.Close()
		return nil, errors.Join(ErrIsolationUnconfirmed, err)
	}
	return s, nil
}

func VerifyOriginalLinuxScope(cgroup, scope, originalBoot string) error {
	if !filepath.IsAbs(cgroup) || filepath.Base(scope) != scope || !strings.HasPrefix(scope, "state-") {
		return ErrIsolationUnconfirmed
	}
	boot, err := LinuxBootID()
	if err != nil || boot != originalBoot {
		return errors.Join(ErrIsolationUnconfirmed, err)
	}
	parent, err := os.OpenRoot(cgroup)
	if err != nil {
		return errors.Join(ErrIsolationUnconfirmed, err)
	}
	defer func() { _ = parent.Close() }()
	original, err := openLinuxCgroup(parent, scope)
	if err != nil {
		return errors.Join(ErrIsolationUnconfirmed, err)
	}
	defer original.Close()
	empty, err := original.empty()
	if err != nil || !empty {
		return errors.Join(ErrIsolationUnconfirmed, err)
	}
	return nil
}

func (s *LinuxScope) Close() {
	_ = s.group.Close()
	_ = s.root.Close()
}

func (s *LinuxScope) BootID() string {
	return s.bootID
}

func LinuxBootID() (string, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	identity := strings.TrimSpace(string(boot))
	if err != nil || identity == "" {
		return "", errors.Join(ErrIsolationUnconfirmed, err)
	}
	return identity, nil
}

func VerifyLinuxPreparation(policy LinuxPolicy, binary, digest string) error {
	if err := verifyPolicy(policy); err != nil {
		return err
	}
	return verifyEngineFile(binary, digest)
}

func (s *LinuxScope) Init(ctx context.Context, dir string, environment []string, readonly bool, stdout, stderr io.Writer) error {
	if s.used.Load() {
		return ErrIsolationUnconfirmed
	}
	// -get=false: guarded apply restores the modules its plan phase installed and fetches none (#1384).
	return s.command(ctx, dir, initArgs(readonly), environment, stdout, stderr)
}

func initArgs(readonly bool) []string {
	args := []string{"init", "-no-color", "-input=false", "-reconfigure", "-get=false"}
	if readonly {
		args = append(args, "-lockfile=readonly")
	}
	return args
}

// Show writes the saved plan as JSON under the same boundary as Init, before Run.
func (s *LinuxScope) Show(ctx context.Context, dir, plan string, environment []string, stdout, stderr io.Writer) error {
	if s.used.Load() {
		return ErrIsolationUnconfirmed
	}
	return s.command(ctx, dir, []string{"show", "-json", plan}, environment, stdout, stderr)
}

// Run consumes the prepared scope. Only fd 0–2 are provided to the engine.
// The installed supervisor profile must transition the pinned path to its
// engine profile, which separately confines providers and provisioners.
func (s *LinuxScope) Run(ctx context.Context, dir string, args, environment []string, stdout, stderr io.Writer) error {
	if !s.used.CompareAndSwap(false, true) {
		return ErrIsolationUnconfirmed
	}
	return s.command(ctx, dir, args, environment, stdout, stderr)
}

func (s *LinuxScope) command(ctx context.Context, dir string, args, environment []string, stdout, stderr io.Writer) error {
	binary, arguments, err := s.commandBinding(args)
	if err != nil {
		return err
	}
	empty, err := s.empty()
	if err != nil || !empty {
		return errors.Join(ErrIsolationUnconfirmed, err)
	}
	cmd := exec.CommandContext(ctx, binary, arguments...) //nolint:gosec // the installed path was verified and the supervisor builds the arguments
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, environment, stdout, stderr
	if s.oci == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			UseCgroupFD: true, CgroupFD: int(s.group.Fd()),
			Credential: &syscall.Credential{Uid: s.config.EngineUID, Gid: s.config.EngineGID},
		}
	}
	// CommandContext normally kills only the direct process.
	cmd.Cancel = s.kill
	err = cmd.Run()
	empty, verifyErr := s.empty()
	if verifyErr != nil || !empty {
		return errors.Join(err, ErrIsolationUnconfirmed, verifyErr)
	}
	return err
}

func (s *LinuxScope) commandBinding(args []string) (string, []string, error) {
	if s.oci == nil {
		return s.config.EnginePath, args, VerifyLinuxPreparation(s.config.Policy, s.config.EnginePath, s.config.EngineSHA256)
	}
	cfg := s.oci
	if err := cfg.Policy.Verify(); err != nil {
		return "", nil, err
	}
	if err := verifyEngineFile(cfg.EntryPath, cfg.EntrySHA256); err != nil {
		return "", nil, err
	}
	prefix := []string{"recovery-scope-entry", cfg.DelegatedGroup, cfg.Membership, cfg.OriginalBoot, cfg.EnginePath, cfg.EngineSHA256}
	return cfg.EntryPath, append(prefix, args...), nil
}

func (s *LinuxScope) Isolate(ctx context.Context) error {
	empty, err := s.empty()
	if err != nil || empty {
		return err
	}
	if err := s.kill(); err != nil {
		return err
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return errors.Join(ErrIsolationUnconfirmed, ctx.Err())
		case <-ticker.C:
			empty, err := s.empty()
			if err != nil || empty {
				return err
			}
		}
	}
}

func (s *LinuxScope) kill() error {
	file, err := s.root.OpenFile("cgroup.kill", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	_, err = io.WriteString(file, "1")
	return err
}

func (s *LinuxScope) empty() (bool, error) {
	events, err := s.root.ReadFile("cgroup.events")
	if err != nil {
		return false, err
	}
	for line := range strings.SplitSeq(string(events), "\n") {
		switch strings.TrimSpace(line) {
		case "populated 0":
			return true, nil
		case "populated 1":
			return false, nil
		}
	}
	return false, ErrIsolationUnconfirmed
}

func verifyPolicy(policy LinuxPolicy) error {
	if policy.Supervisor == "" || policy.Engine == "" || policy.Descendant == "" ||
		policy.Supervisor == policy.Engine || policy.Supervisor == policy.Descendant || policy.Engine == policy.Descendant {
		return ErrIsolationUnconfirmed
	}
	current, err := os.ReadFile("/proc/self/attr/apparmor/current")
	if err != nil || strings.TrimSpace(string(current)) != policy.Supervisor+" (enforce)" {
		return fmt.Errorf("verify enforcing supervisor profile: %w", errors.Join(ErrIsolationUnconfirmed, err))
	}
	stamp, err := os.ReadFile(policy.RevisionFile) //nolint:gosec // the configured pre-start revision file is protected
	if err != nil {
		return err
	}
	revision, err := linuxPolicyRevision()
	if err != nil || string(stamp) != revision {
		return fmt.Errorf("qualify the current AppArmor policy revision: %w", errors.Join(ErrIsolationUnconfirmed, err))
	}
	return nil
}

func linuxPolicyRevision() (string, error) {
	boot, err := LinuxBootID()
	if err != nil {
		return "", err
	}
	file, err := os.OpenFile("/sys/kernel/security/apparmor/revision", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.Join(ErrIsolationUnconfirmed, err)
	}
	defer func() { _ = file.Close() }()
	var raw [32]byte
	// Reading this securityfs file a second time waits for a new policy revision.
	n, err := file.Read(raw[:])
	revision := strings.TrimSpace(string(raw[:n]))
	if _, parseErr := strconv.ParseUint(revision, 10, 64); err != nil || parseErr != nil {
		return "", errors.Join(ErrIsolationUnconfirmed, err, parseErr)
	}
	return boot + " " + revision + "\n", nil
}

// MeasureLinuxPolicy runs from the installation's protected pre-start command.
// The operational profile can read securityfs revision but cannot access the
// kernel's disconnected apparmorfs path that exposes policy hashes.
func MeasureLinuxPolicy(policy LinuxPolicy) (string, error) {
	before, err := linuxPolicyRevision()
	if err != nil {
		return "", err
	}
	const profileRoot = "/sys/kernel/security/apparmor/policy/profiles"
	profiles, err := os.ReadDir(profileRoot)
	if err != nil {
		return "", err
	}
	required := map[string]string{
		policy.Supervisor: policy.SupervisorSHA256, policy.Engine: policy.EngineSHA256, policy.Descendant: policy.DescendantSHA256,
	}
	for _, path := range profiles {
		at := strings.LastIndexByte(path.Name(), '.')
		if at <= 0 || !path.IsDir() {
			continue
		}
		profile := path.Name()[:at]
		expected, requiredProfile := required[profile]
		if !requiredProfile {
			continue
		}
		name, nameErr := os.ReadFile(filepath.Join(profileRoot, path.Name(), "name"))
		mode, modeErr := os.ReadFile(filepath.Join(profileRoot, path.Name(), "mode"))
		digest, digestErr := os.ReadFile(filepath.Join(profileRoot, path.Name(), "sha256"))
		if len(expected) != sha256.Size*2 || nameErr != nil || modeErr != nil || digestErr != nil ||
			strings.TrimSpace(string(name)) != profile || strings.TrimSpace(string(mode)) != "enforce" ||
			strings.TrimSpace(string(digest)) != expected {
			return "", fmt.Errorf("verify installed confinement policy %s: %w", profile, errors.Join(ErrIsolationUnconfirmed, nameErr, modeErr, digestErr))
		}
		delete(required, profile)
	}
	if len(required) > 0 {
		return "", ErrIsolationUnconfirmed
	}
	after, err := linuxPolicyRevision()
	if err != nil || after != before {
		return "", errors.Join(ErrIsolationUnconfirmed, err)
	}
	return after, nil
}

func verifyEngineFile(path, digest string) error {
	if !filepath.IsAbs(path) || len(digest) != 64 {
		return ErrIsolationUnconfirmed
	}
	for part := path; ; part = filepath.Dir(part) {
		info, err := os.Lstat(part)
		if err != nil {
			return err
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 || info.Mode()&os.ModeSymlink != 0 {
			return ErrIsolationUnconfirmed
		}
		if filepath.Dir(part) == part {
			break
		}
	}
	in, err := os.Open(path) //nolint:gosec // the installation's root-owned path was checked above
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.Join(ErrIsolationUnconfirmed, err)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, in); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != digest {
		return ErrIsolationUnconfirmed
	}
	return nil
}
