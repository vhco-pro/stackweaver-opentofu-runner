// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

var ErrRecoveryContainerMissing = errors.New("original container is absent from the engine")

type ContainerRecoveryInspector func(ctx context.Context, id string, slot ContainerRecoverySlot, runID string, attempt int) (running bool, pid int, err error)

// NewContainerRecoveryInspector verifies the immutable paths and labels in the
// engine's record before returning only the process identity and live status.
func NewContainerRecoveryInspector(socket string) ContainerRecoveryInspector {
	engine := newEngine(socket)
	return func(ctx context.Context, id string, slot ContainerRecoverySlot, runID string, attempt int) (bool, int, error) {
		return engine.inspectRecovery(ctx, id, slot, runID, attempt)
	}
}

func (e *engine) inspectRecovery(ctx context.Context, id string, slot ContainerRecoverySlot, runID string, attempt int) (bool, int, error) {
	if raw, err := hex.DecodeString(id); err != nil || len(raw) != 32 {
		return false, 0, ErrContainerRecoveryUnavailable
	}
	st, err := e.inspect(ctx, id)
	if isNotFound(err) {
		return false, 0, ErrRecoveryContainerMissing
	}
	if err != nil {
		return false, 0, err
	}
	if !slot.matchesOriginalContainer(st, id, runID, attempt) {
		return false, 0, ErrContainerRecoveryUnavailable
	}
	return st.State.Running, st.State.Pid, nil
}

func (s ContainerRecoverySlot) matchesOriginalContainer(st containerState, id, jobID string, attempt int) bool {
	if st.ID != id || st.Config.Image != s.Image || st.Config.Labels[LabelRecoveryPlacement] != s.ID ||
		st.HostConfig.Privileged || !st.HostConfig.ReadonlyRootfs ||
		(!slices.Contains(st.HostConfig.SecurityOpt, "no-new-privileges:true") &&
			!slices.Contains(st.HostConfig.SecurityOpt, "no-new-privileges")) ||
		st.HostConfig.CgroupParent != s.CgroupParent || st.HostConfig.CgroupnsMode != "private" {
		return false
	}
	if s.Driver == NameContainer && (st.Config.Labels[LabelJob] != jobID || st.Config.Labels[LabelAttempt] != strconv.Itoa(attempt)) {
		return false
	}
	if s.Driver == NameInProcess && (st.Config.Labels[LabelJob] != "" || st.Config.Labels[LabelAttempt] != "") {
		return false
	}
	if s.AppArmor != "" && !slices.Contains(st.HostConfig.SecurityOpt, "apparmor="+s.AppArmor) {
		return false
	}
	if s.SELinuxType != "" && (!containerSELinuxOptions(st.HostConfig.SecurityOpt, s.SELinuxType, s.SELinuxLevel) ||
		!st.boundReadOnly(runnercontract.OCIRecoverySELinuxEnforce, ociSELinuxHostEnforce)) {
		return false
	}
	return st.boundReadOnly(ociRecoveryPath+"/control", s.ControlSource) &&
		containerBindMatches(st, ociRetainedMount, s.RetainedSource) &&
		containerBindMatches(st, ociRecoveryPath+"/scopes", s.CgroupSource)
}

func containerSELinuxOptions(options []string, policy, level string) bool {
	typeOption, levelOption := "label=type:"+policy, "label=level:"+level
	return (slices.Contains(options, typeOption) && slices.Contains(options, levelOption)) ||
		slices.Contains(options, typeOption+","+levelOption)
}

func containerBindMatches(st containerState, target, source string) bool {
	for _, mount := range st.Mounts {
		if mount.Destination == target {
			return mount.Type == "bind" && mount.Source == source && mount.RW
		}
	}
	return false
}

// ContainerRecoveryLookup reports whether the engine has a container, in any state, that was created for
// a recovery reservation.
type ContainerRecoveryLookup func(ctx context.Context, allocationID string) (bool, error)

// NewContainerRecoveryLookup returns the lookup on the engine at socket.
func NewContainerRecoveryLookup(socket string) ContainerRecoveryLookup {
	e := newEngine(socket)
	return func(ctx context.Context, allocationID string) (bool, error) {
		found, err := e.list(ctx, map[string]string{LabelRecoveryPlacement: allocationID})
		return len(found) > 0, err
	}
}
