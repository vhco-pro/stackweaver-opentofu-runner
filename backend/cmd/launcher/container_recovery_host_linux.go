// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"golang.org/x/sys/unix"
)

// containerRecoveryHostConfig is owned by the installation on the engine
// host. The template supplies the protected per-container supervisor fields.
type containerRecoveryHostConfig struct {
	EngineSocket      string
	RecordDirectory   string
	AuthorityID       string
	Signer            ed25519.PrivateKey
	DisposalKey       ed25519.PublicKey
	Slot              driver.ContainerRecoverySlot
	PlacementTemplate map[string]any
	HostUID           int
	HostGID           int
	ContainerRootUID  int
}

type containerRecoveryHost struct {
	cfg     containerRecoveryHostConfig
	inspect driver.ContainerRecoveryInspector
	placed  driver.ContainerRecoveryLookup
	vault   *retention.Store
	root    *os.Root
	mu      sync.Mutex
}

type containerRecoveryAllocation struct {
	ID          string `json:"id"`
	RunID       string `json:"run_id"`
	Attempt     int    `json:"attempt"`
	ContainerID string `json:"container_id,omitempty"`
	BootID      string `json:"boot_id,omitempty"`
	Group       string `json:"group,omitempty"`
	StoppedAt   string `json:"stopped_at,omitempty"`
	Driver      string `json:"driver,omitempty"`
	// ReservedAt is zero in a record written before it existed.
	ReservedAt time.Time `json:"reserved_at,omitzero"`
}

type containerRecoveryController interface {
	driver.ContainerRecovery
	Dispose(context.Context, retention.SignedDisposalAuthorization) (retention.DisposalReceipt, error)
}

func openContainerRecoveryHost(cfg containerRecoveryHostConfig, vault *retention.Store) (containerRecoveryController, func(), error) {
	if vault == nil || cfg.HostUID <= 0 || cfg.HostGID <= 0 || cfg.ContainerRootUID < 0 || cfg.AuthorityID == "" || len(cfg.Signer) != ed25519.PrivateKeySize || !cfg.Slot.Qualified() ||
		len(cfg.DisposalKey) != ed25519.PublicKeySize || cfg.DisposalKey.Equal(cfg.Signer.Public()) ||
		!filepath.IsAbs(cfg.RecordDirectory) || !filepath.IsAbs(cfg.EngineSocket) {
		return nil, nil, driver.ErrContainerRecoveryUnavailable
	}
	if cfg.Slot.Driver == "" {
		cfg.Slot.Driver = driver.NameContainer
	}
	if cfg.Slot.Driver != driver.NameContainer && cfg.Slot.Driver != driver.NameInProcess {
		return nil, nil, driver.ErrContainerRecoveryUnavailable
	}
	root, err := os.OpenRoot(cfg.RecordDirectory)
	if err != nil {
		return nil, nil, err
	}
	dir, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, nil, err
	}
	info, err := dir.Stat()
	if err != nil {
		_ = dir.Close()
		_ = root.Close()
		return nil, nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0o077 != 0 {
		_ = dir.Close()
		_ = root.Close()
		return nil, nil, driver.ErrContainerRecoveryUnavailable
	}
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = dir.Close()
		_ = root.Close()
		return nil, nil, err
	}
	host := &containerRecoveryHost{cfg: cfg, inspect: driver.NewContainerRecoveryInspector(cfg.EngineSocket), placed: driver.NewContainerRecoveryLookup(cfg.EngineSocket), vault: vault, root: root}
	return host, func() {
		_ = dir.Close()
		_ = root.Close()
	}, nil
}

func (h *containerRecoveryHost) Reserve(ctx context.Context, req driver.ContainerRecoveryRequest) (driver.ContainerRecoverySlot, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	slot := h.cfg.Slot
	if req.Driver == "" {
		req.Driver = driver.NameContainer
	}
	if ctx.Err() != nil || req.Driver != slot.Driver || req.Image != slot.Image || req.User == "" ||
		req.User == "0" || strings.HasPrefix(req.User, "0:") ||
		(req.Driver == driver.NameContainer && (req.Attempt < 1 || req.JobID == "")) ||
		(req.Driver == driver.NameInProcess && (req.Attempt != 0 || req.JobID != "")) {
		return driver.ContainerRecoverySlot{}, driver.ErrContainerRecoveryUnavailable
	}
	allocation, err := h.readAllocation()
	switch {
	case err == nil && allocation.RunID == req.JobID && allocation.Attempt == req.Attempt && allocation.Driver == req.Driver:
		slot.ID = allocation.ID
		if allocation.ContainerID == "" {
			// Asked for again, so its container is about to be created.
			allocation.ReservedAt = time.Now().UTC()
			return slot, h.saveAllocation(allocation)
		}
		return slot, nil
	case !errors.Is(err, os.ErrNotExist) && (err != nil || !h.abandoned(ctx, allocation)):
		return driver.ContainerRecoverySlot{}, errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	allocation = containerRecoveryAllocation{ID: uuid.NewString(), RunID: req.JobID, Attempt: req.Attempt, Driver: req.Driver, ReservedAt: time.Now().UTC()}
	if err := h.saveAllocation(allocation); err != nil {
		return driver.ContainerRecoverySlot{}, err
	}
	slot.ID = allocation.ID
	return slot, nil
}

// abandonedAfter is how long a launcher may take from its reservation to its container, which follow each
// other at once.
const abandonedAfter = 2 * time.Minute

// abandoned reports whether a reservation never got a container: its launcher could not create one, or
// stopped first. Nothing ran and nothing was retained for it, so the slot is free. A container that
// appears for it later may see the next reservation's placement record, because both mount the same
// control directory. It still starts nothing: it is not attached, and the supervisor compares the
// claim's placement with the container that the record names.
func (h *containerRecoveryHost) abandoned(ctx context.Context, a containerRecoveryAllocation) bool {
	if a.Driver != driver.NameContainer || a.ContainerID != "" || time.Since(a.ReservedAt) < abandonedAfter {
		return false
	}
	placed, err := h.placed(ctx, a.ID)
	return err == nil && !placed
}

func (h *containerRecoveryHost) Attach(ctx context.Context, allocationID, containerID string, attempt int) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	data, err := h.readAllocation()
	if err != nil || data.ID != allocationID || data.Attempt != attempt || (data.ContainerID != "" && data.ContainerID != containerID) {
		return errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	running, pid, err := h.inspectAllocation(ctx, data, containerID)
	if err != nil || !running || pid < 1 {
		return errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	if err := verifyContainerProcess(pid, h.cfg.HostUID, h.cfg.HostGID); err != nil {
		return err
	}
	if err := verifyContainerRoot(pid, h.cfg.ContainerRootUID); err != nil {
		return err
	}
	membership, err := readContainerCgroup(pid)
	if err != nil || !containerCgroupMatches(membership, containerID) {
		return errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	group := filepath.Join("/sys/fs/cgroup", membership)
	relative, err := filepath.Rel(h.cfg.Slot.CgroupSource, group)
	if err != nil || !filepath.IsLocal(relative) || relative == "." {
		return errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	boot, err := retention.LinuxBootID()
	if err != nil {
		return err
	}
	if data.Group != "" && (data.Group != group || data.BootID != boot) {
		return driver.ErrContainerRecoveryUnavailable
	}
	data.ContainerID, data.Group, data.BootID = containerID, group, boot
	child := "state-" + data.ID
	if err := h.delegateProcessScope(group, child); err != nil {
		return err
	}
	if err := h.saveAllocation(data); err != nil {
		return err
	}
	return h.sealPlacement(data, relative, child)
}

func (h *containerRecoveryHost) inspectAllocation(ctx context.Context, a containerRecoveryAllocation, id string) (bool, int, error) {
	slot := h.cfg.Slot
	slot.ID, slot.Driver = a.ID, a.Driver
	return h.inspect(ctx, id, slot, a.RunID, a.Attempt)
}

func containerCgroupMatches(membership, id string) bool {
	switch filepath.Base(membership) {
	case "docker-" + id + ".scope", id, "libpod-" + id + ".scope":
		return true
	case "container":
		return filepath.Base(filepath.Dir(membership)) == "libpod-"+id+".scope"
	default:
		return false
	}
}

func readContainerCgroup(pid int) (string, error) {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cgroup")) //nolint:gosec // the PID comes from the exact Docker inspect response
	membership, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "0::/")
	if err != nil || !ok || !filepath.IsLocal(membership) || strings.ContainsAny(membership, "\r\n") {
		return "", errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	return "/" + membership, nil
}

func verifyContainerProcess(pid, uid, gid int) error {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status")) //nolint:gosec // the PID comes from the exact Docker inspect response
	if err != nil {
		return err
	}
	required := map[string]string{
		"Uid": strconv.Itoa(uid), "Gid": strconv.Itoa(gid),
		"NoNewPrivs": "1", "CapEff": "0000000000000000", "CapPrm": "0000000000000000", "CapBnd": "0000000000000000",
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		key, value, _ := strings.Cut(line, ":")
		if expected, ok := required[key]; ok {
			ids := strings.Fields(value)
			if ((key == "Uid" || key == "Gid") && (len(ids) != 4 || ids[1] != expected)) ||
				((key != "Uid" && key != "Gid") && strings.TrimSpace(value) != expected) {
				return driver.ErrContainerRecoveryUnavailable
			}
			delete(required, key)
		}
	}
	if len(required) > 0 {
		return driver.ErrContainerRecoveryUnavailable
	}
	return nil
}

func verifyContainerRoot(pid, uid int) error {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "uid_map")) //nolint:gosec // the PID comes from the exact Docker inspect response
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "0" && fields[1] == strconv.Itoa(uid) && fields[2] != "0" {
			return nil
		}
	}
	return driver.ErrContainerRecoveryUnavailable
}

func (h *containerRecoveryHost) delegateProcessScope(group, name string) error {
	root, err := os.OpenRoot(group)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := root.Mkdir(name, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	for _, file := range []string{"cgroup.procs", name + "/cgroup.procs", name + "/cgroup.kill"} {
		object, err := root.OpenFile(file, os.O_RDONLY, 0)
		if err != nil {
			return err
		}
		if err := errors.Join(object.Chown(h.cfg.HostUID, h.cfg.HostGID), object.Close()); err != nil {
			return err
		}
	}
	return nil
}

func (h *containerRecoveryHost) sealPlacement(a containerRecoveryAllocation, relative, name string) error {
	document := make(map[string]any, len(h.cfg.PlacementTemplate)+5)
	for key, value := range h.cfg.PlacementTemplate {
		document[key] = value
	}
	document["driver"] = a.Driver
	document["container_id"] = a.ContainerID
	document["original_boot"] = a.BootID
	document["delegated_group"] = filepath.Join("/run/stackweaver-recovery/scopes", relative, name)
	document["membership"] = "/" + name
	control, err := os.OpenRoot(h.cfg.Slot.ControlSource)
	if err != nil {
		return err
	}
	defer func() { _ = control.Close() }()
	return writeContainerRecoveryRecord(control, "placement.json", document, 0o640, h.cfg.ContainerRootUID, h.cfg.HostGID)
}

func (h *containerRecoveryHost) readAllocation() (containerRecoveryAllocation, error) {
	var out containerRecoveryAllocation
	raw, err := h.root.ReadFile("allocation.json")
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(raw, &out)
}

func (h *containerRecoveryHost) saveAllocation(record containerRecoveryAllocation) error {
	return writeContainerRecoveryRecord(h.root, "allocation.json", record, 0o600, os.Geteuid(), os.Getegid())
}

func writeContainerRecoveryRecord(root *os.Root, path string, value any, mode os.FileMode, uid, gid int) error {
	name := ".write-" + uuid.NewString()
	out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		_ = out.Close()
		_ = root.Remove(name)
	}()
	if err := out.Chown(uid, gid); err != nil {
		return err
	}
	if err := out.Chmod(mode); err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(value); err != nil {
		return err
	}
	if err := errors.Join(out.Sync(), out.Close()); err != nil {
		return err
	}
	if err := root.Rename(name, path); err != nil {
		return err
	}
	return syncRecoveryDirectory(root)
}

func syncRecoveryDirectory(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (h *containerRecoveryHost) Placement(ctx context.Context, jobID string, attempt int, p driver.Placement) (runnercontract.MutationPlacement, error) {
	a, err := h.readAllocation()
	if err != nil || (a.Driver == driver.NameContainer && (a.RunID != jobID || a.Attempt != attempt || (p.ID != "" && a.ContainerID != p.ID))) {
		return runnercontract.MutationPlacement{}, errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	placementID := ""
	if a.Driver == driver.NameInProcess {
		placementID = p.ID
	}
	record, err := h.vault.Placement(ctx, jobID, attempt, placementID)
	if err != nil || !allocationBindsReservation(a, record) {
		return runnercontract.MutationPlacement{}, errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	return record.Placement.Original, nil
}

func (h *containerRecoveryHost) Isolation(ctx context.Context, p driver.Placement, holdID string) (runnercontract.MutationIsolationRequest, error) {
	var out runnercontract.MutationIsolationRequest
	id, err := uuid.Parse(holdID)
	if err != nil {
		return out, err
	}
	a, err := h.readAllocation()
	if err != nil {
		return out, errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	res, err := h.vault.Reservation(ctx, id)
	if err != nil || !allocationBindsReservation(a, res) || (p.ID != a.ContainerID && p.ID != res.Placement.Original.PlacementID) {
		return out, errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	if err := h.CanRemove(ctx, driver.Placement{ID: a.ContainerID, Labels: p.Labels}); err != nil {
		return out, err
	}
	placement := res.Placement
	evidence := runnercontract.MutationIsolationEvidence{
		MutationPlacement: placement.Original, EvidenceID: uuid.NewString(), HoldID: holdID,
		WorkspaceID: placement.WorkspaceID, OrganizationID: placement.OrganizationID.String(), PoolID: placement.PoolID.String(),
		LauncherID: placement.LauncherID.String(), RunID: placement.RunID, Observation: runnercontract.IsolationContainerStopped, ObservedAt: time.Now().UTC(),
	}
	wire, err := json.Marshal(evidence)
	if err != nil {
		return out, err
	}
	return runnercontract.MutationIsolationRequest{
		AuthorityID: h.cfg.AuthorityID, Evidence: wire,
		Signature: ed25519.Sign(h.cfg.Signer, append([]byte(runnercontract.MutationIsolationDomain), wire...)),
	}, nil
}

func allocationBindsReservation(a containerRecoveryAllocation, res retention.Reservation) bool {
	original, ok := runnercontract.ParseMutationRuntimeIdentity(res.Placement.Original.Driver, res.Placement.Original.RuntimeIdentity)
	return ok && res.Placement.Original.Driver == a.Driver &&
		(a.Driver == driver.NameInProcess || (res.Placement.RunID == a.RunID && res.Placement.Original.Attempt == a.Attempt)) &&
		original.ContainerID == a.ContainerID && original.BootID == a.BootID && original.ScopeID == "state-"+a.ID
}

func (h *containerRecoveryHost) CanRemove(ctx context.Context, p driver.Placement) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	a, err := h.readAllocation()
	if err != nil || a.ContainerID != p.ID || a.Group == "" || (p.Labels[driver.LabelRecoveryPlacement] != "" && p.Labels[driver.LabelRecoveryPlacement] != a.ID) {
		return errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	boot, err := retention.LinuxBootID()
	if err != nil || boot != a.BootID {
		return errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	running, pid, err := h.inspectAllocation(ctx, a, p.ID)
	if errors.Is(err, driver.ErrRecoveryContainerMissing) && a.StoppedAt != "" {
		return nil
	}
	if err != nil || running || pid != 0 {
		return errors.Join(driver.ErrStopUnconfirmed, err)
	}
	if err := retention.VerifyOriginalLinuxScope(a.Group, "state-"+a.ID, a.BootID); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("verify stopped container scope: %w", err)
	}
	if a.StoppedAt == "" {
		a.StoppedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return h.saveAllocation(a)
	}
	return nil
}

func (h *containerRecoveryHost) Dispose(ctx context.Context, signed retention.SignedDisposalAuthorization) (retention.DisposalReceipt, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var authorization retention.DisposalAuthorization
	if err := json.Unmarshal(signed.Evidence, &authorization); err != nil {
		return retention.DisposalReceipt{}, driver.ErrContainerRecoveryUnavailable
	}
	record, err := h.readAllocation()
	if errors.Is(err, os.ErrNotExist) || (err == nil && !allocationBindsReservation(record, authorization.Reservation)) {
		// The vault can replay a committed receipt without authorizing any
		// operation against the current physical allocation.
		return h.vault.Dispose(ctx, signed, h.cfg.DisposalKey, func(retention.Reservation) error {
			return driver.ErrContainerRecoveryUnavailable
		}, nil)
	}
	if err != nil || record.StoppedAt == "" {
		return retention.DisposalReceipt{}, errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	if _, _, err := h.inspectAllocation(ctx, record, record.ContainerID); !errors.Is(err, driver.ErrRecoveryContainerMissing) {
		return retention.DisposalReceipt{}, errors.Join(driver.ErrContainerRecoveryUnavailable, err)
	}
	check := func(res retention.Reservation) error {
		boot, err := retention.LinuxBootID()
		if err != nil || boot != record.BootID || !allocationBindsReservation(record, res) {
			return errors.Join(driver.ErrContainerRecoveryUnavailable, err)
		}
		return nil
	}
	cleanup := func(res retention.Reservation) error {
		work := filepath.Join(h.cfg.Slot.RetainedSource, "work")
		if err := h.vault.VerifyBacking(ctx, res, work); err != nil {
			return err
		}
		root, err := os.OpenRoot(work)
		if err != nil {
			return err
		}
		defer func() { _ = root.Close() }()
		return root.RemoveAll(res.ID.String())
	}
	result, err := h.vault.Dispose(ctx, signed, h.cfg.DisposalKey, check, cleanup)
	if err != nil {
		return result, err
	}
	control, err := os.OpenRoot(h.cfg.Slot.ControlSource)
	if err != nil {
		return result, err
	}
	defer func() { _ = control.Close() }()
	if err := control.Remove("placement.json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	if err := syncRecoveryDirectory(control); err != nil {
		return result, err
	}
	if err := h.root.Remove("allocation.json"); err != nil {
		return result, err
	}
	return result, syncRecoveryDirectory(h.root)
}
