// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

const (
	LabelRecoveryPlacement = "sh.stackweaver.recovery-placement"
	ociRecoveryPath        = "/run/stackweaver-recovery"
	ociRetainedMount       = "/var/lib/stackweaver-recovery"
	ociSELinuxHostEnforce  = "/sys/fs/selinux/enforce"
)

var ErrContainerRecoveryUnavailable = errors.New("qualified container recovery placement is unavailable")

// ContainerRecovery provisions and verifies the original physical placement on
// the engine host. Its allocation and isolation record survive launcher restart.
type ContainerRecovery interface {
	Reserve(context.Context, ContainerRecoveryRequest) (ContainerRecoverySlot, error)
	Attach(context.Context, string, string, int) error
	Placement(context.Context, string, int, Placement) (runnercontract.MutationPlacement, error)
	Isolation(context.Context, Placement, string) (runnercontract.MutationIsolationRequest, error)
	CanRemove(context.Context, Placement) error
}

type ContainerRecoveryRequest struct {
	JobID   string `json:"job_id"`
	Attempt int    `json:"attempt"`
	Image   string `json:"image"`
	User    string `json:"user"`
	Driver  string `json:"driver,omitempty"`
}

// ContainerRecoverySlot contains protected host mounts. Workspace requests
// cannot set the policy, substitute the image or select an arbitrary mount.
type ContainerRecoverySlot struct {
	ID             string `json:"id"`
	Image          string `json:"image"`
	ControlSource  string `json:"control_source"`
	RetainedSource string `json:"retained_source"`
	CgroupSource   string `json:"cgroup_source"`
	CgroupParent   string `json:"cgroup_parent"`
	AppArmor       string `json:"apparmor,omitempty"`
	SELinuxType    string `json:"selinux_type,omitempty"`
	SELinuxLevel   string `json:"selinux_level,omitempty"`
	Driver         string `json:"driver,omitempty"`
}

func isContainerMutation(req Request) bool {
	return req.Kind == "tofu" && (req.RunType == "apply" || req.RunType == "apply-destroy")
}

func (s ContainerRecoverySlot) apply(container *containerConfig) error {
	if s.ID == "" || s.Image != container.Image || !s.Qualified() {
		return ErrContainerRecoveryUnavailable
	}
	container.Labels[LabelRecoveryPlacement] = s.ID
	container.Env = append(container.Env, "STACKWEAVER_OCI_RECOVERY_FILE="+ociRecoveryPath+"/control/placement.json")
	container.HostConfig.CgroupParent, container.HostConfig.CgroupnsMode = s.CgroupParent, "private"
	if s.AppArmor != "" {
		container.HostConfig.SecurityOpt = append(container.HostConfig.SecurityOpt, "apparmor="+s.AppArmor)
	} else {
		container.HostConfig.SecurityOpt = append(container.HostConfig.SecurityOpt, "label=type:"+s.SELinuxType, "label=level:"+s.SELinuxLevel)
	}
	container.HostConfig.Mounts = append(container.HostConfig.Mounts,
		mountSpec{Type: "bind", Source: s.ControlSource, Target: ociRecoveryPath + "/control", ReadOnly: true},
		mountSpec{Type: "bind", Source: s.RetainedSource, Target: ociRetainedMount},
		mountSpec{Type: "bind", Source: s.CgroupSource, Target: ociRecoveryPath + "/scopes"},
	)
	if s.SELinuxType != "" {
		container.HostConfig.Mounts = append(container.HostConfig.Mounts, mountSpec{
			Type: "bind", Source: ociSELinuxHostEnforce, Target: runnercontract.OCIRecoverySELinuxEnforce, ReadOnly: true,
		})
	}
	return nil
}

func (s ContainerRecoverySlot) Qualified() bool {
	return pinnedOCIImage(s.Image) && s.CgroupParent != "" &&
		(s.AppArmor == "") != (s.SELinuxType == "") &&
		(s.SELinuxType == "" || (s.SELinuxType == runnercontract.OCIRecoverySELinuxType && s.SELinuxLevel != "")) &&
		validRecoveryMount(s.ControlSource) && validRecoveryMount(s.RetainedSource) && validRecoveryMount(s.CgroupSource)
}

func pinnedOCIImage(image string) bool {
	digest, ok := strings.CutPrefix(image, "sha256:")
	if !ok {
		_, digest, ok = strings.Cut(image, "@sha256:")
	}
	raw, err := hex.DecodeString(digest)
	return ok && err == nil && len(raw) == 32
}

func validRecoveryMount(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/"
}

func (d *Container) Placement(ctx context.Context, jobID string, attempt int, p Placement) (runnercontract.MutationPlacement, error) {
	if d.Recovery == nil {
		return runnercontract.MutationPlacement{}, ErrContainerRecoveryUnavailable
	}
	return d.Recovery.Placement(ctx, jobID, attempt, p)
}

func (d *Container) Isolation(ctx context.Context, p Placement, holdID string) (runnercontract.MutationIsolationRequest, error) {
	if d.Recovery == nil {
		return runnercontract.MutationIsolationRequest{}, ErrContainerRecoveryUnavailable
	}
	return d.Recovery.Isolation(ctx, p, holdID)
}
