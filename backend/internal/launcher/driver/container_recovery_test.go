// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestGuardedContainerSlotKeepsInstalledRestrictions(t *testing.T) {
	image := "example.invalid/opentofu@sha256:" + strings.Repeat("a", 64)
	base := ContainerRecoverySlot{
		ID: "allocation", Image: image, ControlSource: "/run/recovery/control",
		RetainedSource: "/mnt/encrypted/recovery", CgroupSource: "/sys/fs/cgroup/recovery.slice", CgroupParent: "recovery.slice",
	}
	for _, family := range []string{"AppArmor", "SELinux"} {
		t.Run(family, func(t *testing.T) {
			place := base
			expected := "apparmor=stackweaver-oci-supervisor"
			mountCount := 3
			if family == "AppArmor" {
				place.AppArmor = "stackweaver-oci-supervisor"
			} else {
				place.SELinuxType, place.SELinuxLevel = "stackweaver_recovery_supervisor_t", "s0:c45,c46"
				expected = "label=type:" + place.SELinuxType
				mountCount++
			}
			cfg := containerConfig{Image: image, User: "1001:1001", Labels: map[string]string{}, HostConfig: hostConfig{
				CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges:true"}, ReadonlyRootfs: true,
			}}
			if err := place.apply(&cfg); err != nil {
				t.Fatal(err)
			}
			runtime := cfg.HostConfig
			if runtime.Privileged || !runtime.ReadonlyRootfs || !slices.Equal(runtime.CapDrop, []string{"ALL"}) ||
				!slices.Contains(runtime.SecurityOpt, "no-new-privileges:true") || !slices.Contains(runtime.SecurityOpt, expected) ||
				runtime.CgroupnsMode != "private" || cfg.User != "1001:1001" {
				t.Fatalf("the guarded placement changed its installed restrictions: %+v", runtime)
			}
			if len(runtime.Mounts) != mountCount || !runtime.Mounts[0].ReadOnly || runtime.Mounts[0].Target != ociRecoveryPath+"/control" ||
				cfg.Labels[LabelRecoveryPlacement] != place.ID {
				t.Fatalf("the guarded placement did not bind protected control and retained storage: %+v", runtime.Mounts)
			}
		})
	}
	base.AppArmor = "stackweaver-oci-supervisor"
	for _, invalid := range []string{"", "tag-only", "example.invalid/another@sha256:" + strings.Repeat("b", 64)} {
		cfg := containerConfig{Image: invalid, Labels: map[string]string{}}
		if err := base.apply(&cfg); !errors.Is(err, ErrContainerRecoveryUnavailable) {
			t.Errorf("guarded configuration accepted a different or unpinned image: %v", err)
		}
	}
}
