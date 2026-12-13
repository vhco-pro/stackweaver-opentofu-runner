// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"golang.org/x/sys/unix"
)

type csiControllerConfig struct {
	APIServer        string                            `json:"api_server"`
	APITrustFile     string                            `json:"api_trust_file"`
	APITokenFile     string                            `json:"api_token_file"`
	NodeName         string                            `json:"node_name"`
	NodeUID          string                            `json:"node_uid"`
	RuntimeClass     string                            `json:"runtime_class"`
	Image            string                            `json:"image"`
	RuntimeSocket    string                            `json:"runtime_socket"`
	RuntimeInspector string                            `json:"runtime_inspector"`
	CgroupSource     string                            `json:"cgroup_source"`
	ControlSource    string                            `json:"control_source"`
	Volume           runnercontract.CSIVolumeIdentity  `json:"volume"`
	Trust            runnercontract.CSIEncryptionTrust `json:"trust"`
	Placement        ociRecoveryConfig                 `json:"placement"`
	Pool             *csiPoolConfig                    `json:"pool,omitempty"`
	Disposal         *csiDisposalConfig                `json:"disposal,omitempty"`
	Isolation        *csiIsolationConfig               `json:"isolation,omitempty"`
}

func sealInstalledCSIPlacement(ctx context.Context, path, podName string) error {
	if os.Geteuid() != 0 || podName == "" {
		return retention.ErrScopeUnavailable
	}
	cfg, err := loadCSIController(path)
	if err != nil {
		return err
	}
	transport, token, err := installedKubernetesAccess(cfg.APIServer, cfg.APITrustFile, cfg.APITokenFile, nodeKubernetesFile)
	if err != nil {
		return err
	}
	client := driver.NewRetainedPodObserver(cfg.APIServer, transport, token)
	if cfg.Pool != nil {
		return cfg.sealPool(ctx, client, podName)
	}
	p := cfg.Placement
	p.Driver = driver.NameKubernetes
	p.CSIVolume, p.CSITrust = &cfg.Volume, &cfg.Trust
	p, err = cfg.bindPod(ctx, client, p, podName, "executor", "/var/lib/stackweaver-recovery", "")
	if err != nil {
		return err
	}
	return cfg.writePlacement(p, p.FirstEngineGID)
}

func (c csiControllerConfig) sealPool(ctx context.Context, client driver.RetainedPodObserver, podName string) error {
	pool := *c.Pool
	if len(pool.Slots) == 0 || len(pool.Slots) > 24 {
		return retention.ErrScopeUnavailable
	}
	for name, slot := range pool.Slots {
		if !validCSISlot(name) || slot.CSIVolume == nil || slot.ProcessPolicy != c.Placement.ProcessPolicy ||
			slot.FirstEngineUID != c.Placement.FirstEngineUID || slot.FirstEngineGID != c.Placement.FirstEngineGID {
			return retention.ErrScopeUnavailable
		}
		slot.Driver = driver.NameInProcess
		slot.CSITrust = &pool.Trust
		bound, err := c.bindPod(ctx, client, slot, podName, "launcher", filepath.Join(csiPoolMount, name), name)
		if err != nil {
			return err
		}
		bound.CSITrust = nil
		pool.Slots[name] = bound
	}
	return c.writePlacement(struct {
		Pool csiPoolConfig `json:"pool"`
	}{Pool: pool}, c.Placement.FirstEngineGID)
}

func (c csiControllerConfig) bindPod(ctx context.Context, client driver.RetainedPodObserver, p ociRecoveryConfig, podName, container, mount, slot string) (ociRecoveryConfig, error) {
	pod, err := client.ObserveRetainedPod(ctx, *p.CSIVolume, runnercontract.CSIPodBinding{
		PodName: podName, ContainerName: container, Image: c.Image, AppArmor: p.ProcessPolicy.AppArmorProfile,
		RuntimeClass: c.RuntimeClass, MountPath: mount,
	}, *p.CSITrust)
	if err != nil || pod.NodeName != c.NodeName || pod.NodeUID != c.NodeUID {
		return p, errors.Join(retention.ErrScopeUnavailable, err)
	}
	pid, err := c.runtimePID(ctx, pod)
	if err != nil {
		return p, err
	}
	identifier, err := uuid.Parse(pod.PodUID)
	if err != nil || identifier == uuid.Nil {
		return p, retention.ErrIsolationUnconfirmed
	}
	if slot != "" {
		identifier = uuid.NewSHA1(identifier, []byte(slot))
	}
	group, err := c.delegatePodScope(pid, pod, identifier.String())
	if err != nil {
		return p, err
	}
	boot, err := retention.LinuxBootID()
	if err != nil {
		return p, err
	}
	p.ContainerID, p.PodName, p.PodUID, p.NodeUID = pod.ContainerID, pod.PodName, pod.PodUID, pod.NodeUID
	p.OriginalBoot, p.DelegatedGroup, p.Membership = boot, group, "/"+filepath.Base(group)
	return p, nil
}

func (c csiControllerConfig) writePlacement(p any, gid uint32) error {
	control, err := os.OpenRoot(c.ControlSource)
	if err != nil {
		return err
	}
	defer func() { _ = control.Close() }()
	lock, err := control.OpenFile(".placement.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	if raw, err := control.ReadFile("placement.json"); err == nil {
		expected, err := json.Marshal(p)
		if err != nil || !bytes.Equal(bytes.TrimSpace(raw), expected) {
			return errors.Join(retention.ErrIsolationUnconfirmed, err)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeContainerRecoveryRecord(control, "placement.json", p, 0o640, 0, int(gid))
}

func loadCSIController(path string) (csiControllerConfig, error) {
	var out csiControllerConfig
	input, err := openProtectedRecoveryFile(path, 256<<10)
	if err != nil {
		return out, err
	}
	defer func() { _ = input.Close() }()
	dec := json.NewDecoder(input)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return out, retention.ErrScopeUnavailable
	}
	if _, err := uuid.Parse(out.NodeUID); err != nil || out.NodeName == "" || out.RuntimeClass == "" || !strings.Contains(out.Image, "@sha256:") ||
		!filepath.IsAbs(out.RuntimeSocket) || !filepath.IsAbs(out.RuntimeInspector) || !filepath.IsAbs(out.ControlSource) ||
		!strings.HasPrefix(out.CgroupSource, "/sys/fs/cgroup/") || out.Placement.ProcessPolicy.AppArmorProfile == "" ||
		out.Placement.ProcessPolicy.SELinuxContext != "" || out.Placement.FirstEngineUID == 0 || out.Placement.FirstEngineGID == 0 {
		return out, retention.ErrScopeUnavailable
	}
	return out, nil
}

func nodeKubernetesFile(path string, limit int64) ([]byte, error) {
	file, err := openProtectedRecoveryFile(path, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.Join(retention.ErrScopeUnavailable, err)
	}
	return data, nil
}

func (c csiControllerConfig) runtimePID(ctx context.Context, pod driver.RetainedPodIdentity) (int, error) {
	cmd := exec.CommandContext(ctx, c.RuntimeInspector, "--runtime-endpoint", "unix://"+c.RuntimeSocket, "inspect", "-o", "json", pod.ContainerID) //nolint:gosec // the node administrator owns the inspector path and crictl receives the exact container ID
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	raw, err := cmd.Output()
	if err != nil || len(raw) > 2<<20 {
		return 0, retention.ErrIsolationUnconfirmed
	}
	defer clear(raw)
	var report struct {
		Status struct {
			ID     string            `json:"id"`
			Labels map[string]string `json:"labels"`
			State  string            `json:"state"`
		} `json:"status"`
		Info struct {
			PID int `json:"pid"`
		} `json:"info"`
	}
	if json.Unmarshal(raw, &report) != nil || report.Status.ID != pod.ContainerID ||
		report.Status.Labels["io.kubernetes.pod.uid"] != pod.PodUID || report.Status.Labels["io.kubernetes.pod.name"] != pod.PodName ||
		report.Status.Labels["io.kubernetes.pod.namespace"] != pod.Namespace || report.Status.State != "CONTAINER_RUNNING" || report.Info.PID < 1 {
		return 0, retention.ErrIsolationUnconfirmed
	}
	return report.Info.PID, nil
}

func (c csiControllerConfig) delegatePodScope(pid int, pod driver.RetainedPodIdentity, slot string) (string, error) {
	if err := verifyContainerProcess(pid, int(c.Placement.FirstEngineUID), int(c.Placement.FirstEngineGID)); err != nil {
		return "", err
	}
	root := filepath.Join("/proc", strconv.Itoa(pid))
	rawLabel, err := os.ReadFile(filepath.Join(root, "attr/apparmor/current")) //nolint:gosec // the exact original CRI process PID was verified
	if err != nil || strings.TrimSpace(string(rawLabel)) != pod.AppArmorPolicy+" (enforce)" {
		return "", errors.Join(retention.ErrIsolationUnconfirmed, err)
	}
	group, err := readContainerCgroup(pid)
	if err != nil || filepath.Base(group) != "cri-containerd-"+pod.ContainerID+".scope" ||
		!strings.Contains(filepath.Dir(group), "pod"+strings.ReplaceAll(pod.PodUID, "-", "_")) {
		return "", errors.Join(retention.ErrIsolationUnconfirmed, err)
	}
	absolute := filepath.Join("/sys/fs/cgroup", group)
	relative, err := filepath.Rel(c.CgroupSource, absolute)
	if err != nil || !filepath.IsLocal(relative) || relative == "." {
		return "", errors.Join(retention.ErrIsolationUnconfirmed, err)
	}
	cgroup, err := os.OpenRoot(absolute)
	if err != nil {
		return "", err
	}
	defer func() { _ = cgroup.Close() }()
	name := "state-" + slot
	if err := cgroup.Mkdir(name, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	for _, file := range []string{"cgroup.procs", name + "/cgroup.procs", name + "/cgroup.kill"} {
		object, err := cgroup.Open(file)
		if err != nil {
			return "", err
		}
		if err := errors.Join(object.Chown(int(c.Placement.FirstEngineUID), int(c.Placement.FirstEngineGID)), object.Close()); err != nil {
			return "", fmt.Errorf("delegate the exact pod scope: %w", err)
		}
	}
	return filepath.Join("/run/stackweaver-recovery/scopes", relative, name), nil
}
