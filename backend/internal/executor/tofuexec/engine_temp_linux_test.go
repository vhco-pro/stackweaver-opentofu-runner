// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// recordingScope keeps the environment init gets and starts no engine.
type recordingScope struct {
	mutationScope
	env []string
}

var errInitRecorded = errors.New("init recorded")

func (s *recordingScope) Init(_ context.Context, _ string, env []string, _ bool, _, _ io.Writer) error {
	s.env = env
	return errInitRecorded
}

// preparedEngine prepares a guarded apply up to init and returns the TMPDIR init got.
func preparedEngine(t *testing.T, oci *OCIRecoveryPlacement) (p *linuxMutation, reserve retention.Reservation, temp string) {
	t.Helper()
	backing := lockBacking{retention.Backing{Handle: "fixture", KeyID: "test"}}
	vault, err := os.MkdirTemp(t.TempDir(), "guarded-")
	if err != nil {
		t.Fatal(err)
	}
	store, err := retention.Open(vault, backing, backing, retention.Budget{Scopes: 1, Bytes: 5 * retention.MaxSnapshotBytes})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	// Not t.TempDir: a socket's path is limited, and TMPDIR can be long already.
	work, err := os.MkdirTemp("/tmp", "sw") //nolint:usetesting // see above
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(work) })
	scope := &recordingScope{}
	reserve = retention.Reservation{ID: uuid.New(), Backing: backing.Backing}
	p = &linuxMutation{
		supervisor: &LinuxSupervisor{config: LinuxSupervisorConfig{WorkRoot: work, OCI: oci}, store: store},
		reserve:    reserve, scope: scope,
		artifacts: runnercontract.TofuArtifacts{ConfigTarball: configTarball(t), Plan: &runnercontract.PlanDescriptor{}},
	}
	fetch := func(_ context.Context, _ runnercontract.BlobRef, _, dest string, _ int64) error {
		return os.WriteFile(dest, []byte("plan"), 0o600)
	}
	err = p.prepareFiles(t.Context(), Job{lock: &providerLockCheck{}}, fetch, reserve.ID, uint32(os.Getuid()), uint32(os.Getgid())) //nolint:gosec // G115: ids of this process
	if !errors.Is(err, errInitRecorded) {
		t.Fatalf("preparing the guarded apply: %v", err)
	}
	for _, kv := range scope.env {
		if value, ok := strings.CutPrefix(kv, "TMPDIR="); ok {
			temp = value
		}
	}
	return p, reserve, temp
}

// The AppArmor profiles let the engine and its providers write below the work root only, and every
// provider opens its socket in TMPDIR.
func TestGuardedEngineTemporaryDirectory(t *testing.T) {
	p, reserve, temp := preparedEngine(t, nil)
	root := p.supervisor.config.WorkRoot
	name, err := filepath.Rel(root, temp)
	if err != nil || !filepath.IsLocal(name) {
		t.Fatalf("TMPDIR = %q, want a folder below the work root %s", temp, root)
	}
	if strings.HasPrefix(temp+"/", filepath.Join(root, reserve.ID.String())+"/") {
		t.Errorf("TMPDIR %s lies in the folder of the uploaded configuration", temp)
	}
	info, err := os.Lstat(temp)
	if err != nil {
		t.Fatal(err)
	}
	if owner, ok := info.Sys().(*syscall.Stat_t); !info.IsDir() || info.Mode().Perm() != 0o700 || !ok || int(owner.Uid) != os.Getuid() {
		t.Errorf("%s has mode %v and owner %+v, want a 0700 folder of the engine's user", temp, info.Mode(), info.Sys())
	}

	// go-plugin names the socket "plugin" and up to ten digits. The kernel takes 107 bytes and a NUL.
	for _, work := range []string{"/var/lib/stackweaver-recovery/work", "/var/lib/stackweaver-recovery/pool/slot-00/work"} {
		if socket := filepath.Join(work, name, "plugin4294967295"); len(socket) > 107 {
			t.Errorf("a provider socket %s is %d bytes, over the kernel's 107", socket, len(socket))
		}
	}
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", filepath.Join(temp, "p"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()

	if err := p.supervisor.removeWork(t.Context(), reserve); err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(root); err != nil || len(left) != 0 {
		t.Errorf("after disposal the work root holds %v, %v", left, err)
	}
}

// The SELinux policy is the other way around: a provider may only read the work root, and writes to the
// /tmp of its own container.
func TestGuardedEngineTemporaryDirectoryUnderSELinux(t *testing.T) {
	oci := &OCIRecoveryPlacement{Scope: retention.OCIScopeConfig{Policy: retention.OCIProcessPolicy{SELinuxContext: "fixture"}}}
	if _, _, temp := preparedEngine(t, oci); temp != "" {
		t.Errorf("TMPDIR = %s, want the container's own /tmp", temp)
	}
	oci.Scope.Policy = retention.OCIProcessPolicy{AppArmorProfile: "fixture"}
	if _, _, temp := preparedEngine(t, oci); temp == "" {
		t.Error("a container under AppArmor got no TMPDIR")
	}
}
