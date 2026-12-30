// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// labelToolchainDigest marks a volume that keeps a toolchain, with the digest of its image.
const labelToolchainDigest = "sh.stackweaver.toolchain-digest"

// ToolchainKeeper is a driver that keeps toolchain copies from one job to the next.
type ToolchainKeeper interface {
	// PruneToolchains removes the copies whose digest is not among digests, the toolchains in use,
	// and that no job has.
	PruneToolchains(ctx context.Context, digests []string) error
}

// toolchainDigest is the digest a toolchain's reference pins.
func toolchainDigest(ref string) (string, error) {
	_, digest, ok := strings.Cut(ref, "@")
	if !ok || !strings.HasPrefix(digest, "sha256:") || len(digest) < len("sha256:")+32 {
		return "", fmt.Errorf("the toolchain image %q names no digest", ref)
	}
	return digest, nil
}

// toolchainVolume is the volume of a digest on the engine's platform.
func (d *Container) toolchainVolume(ctx context.Context, digest string) (string, error) {
	info, err := d.engine().info(ctx)
	if err != nil {
		return "", fmt.Errorf("reading the engine's platform: %w", err)
	}
	return "stackweaver-toolchain-" + info.Architecture + "-" + strings.TrimPrefix(digest, "sha256:")[:32], nil
}

// fillToolchain returns the volume holding the toolchain of image, after running the executor of
// executorVolume in that image to copy it. A volume that is complete is left as it is by the
// executor, which also finishes a copy that stopped halfway.
func (d *Container) fillToolchain(ctx context.Context, req Request, executorVolume string) (string, error) {
	e := d.engine()
	digest, err := toolchainDigest(req.Toolchain)
	if err != nil {
		return "", err
	}
	volume, err := d.toolchainVolume(ctx, digest)
	if err != nil {
		return "", err
	}
	if err := e.createVolume(ctx, volume, map[string]string{LabelManaged: "true", labelToolchainDigest: digest}); err != nil {
		return "", fmt.Errorf("creating the toolchain volume: %w", err)
	}
	// As root, because a fresh volume belongs to root; it runs our executor alone, without network.
	id, err := e.create(ctx, containerName(req)+"-toolchain", containerConfig{
		Image:       req.Toolchain,
		Entrypoint:  []string{ExecutorMountPath + "/stackweaver-executor"},
		Cmd:         []string{"toolchain", runnercontract.ToolchainMountPath},
		User:        "0",
		Labels:      map[string]string{LabelManaged: "true", labelRole: roleCopy, LabelJob: req.JobID},
		Healthcheck: noHealthcheck(),
		HostConfig: hostConfig{
			Mounts: []mountSpec{
				{Type: "volume", Source: executorVolume, Target: ExecutorMountPath, ReadOnly: true},
				{Type: "volume", Source: volume, Target: runnercontract.ToolchainMountPath},
			},
			NetworkMode:    "none",
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			ReadonlyRootfs: true,
		},
	})
	if err != nil {
		return "", fmt.Errorf("creating the toolchain copy: %w", err)
	}
	defer func() { _ = e.remove(context.WithoutCancel(ctx), id) }()
	if err := e.start(ctx, id); err != nil {
		return "", fmt.Errorf("starting the toolchain copy: %w", err)
	}
	if code, err := e.wait(ctx, id); err != nil || code != 0 {
		return "", fmt.Errorf("copying the toolchain failed (exit %d): %w", code, err)
	}
	return volume, nil
}

// PruneToolchains removes the toolchain volumes whose digest is not among digests. A volume a job
// has stays, and so does every volume while a job is being placed with one: the next call removes it.
func (d *Container) PruneToolchains(ctx context.Context, digests []string) error {
	// A volume that is not yet named by the job's container must not go, and the caller must not
	// wait for a pull.
	if !d.toolchains.TryLock() {
		return nil
	}
	defer d.toolchains.Unlock()
	e := d.engine()
	filter, err := json.Marshal(map[string][]string{"label": {labelToolchainDigest}})
	if err != nil {
		return err
	}
	var out struct {
		Volumes []struct {
			Name   string
			Labels map[string]string
		}
	}
	if err := e.do(ctx, http.MethodGet, "/volumes", url.Values{"filters": {string(filter)}}, nil, &out); err != nil {
		return fmt.Errorf("listing the toolchain volumes: %w", err)
	}
	var failed []error
	for _, v := range out.Volumes {
		digest := v.Labels[labelToolchainDigest]
		if digest == "" || slices.Contains(digests, digest) {
			continue
		}
		var api *APIError
		if err := e.removeVolume(ctx, v.Name); err != nil && (!errors.As(err, &api) || api.Code != http.StatusConflict) {
			failed = append(failed, fmt.Errorf("removing the toolchain volume %s: %w", v.Name, err))
		}
	}
	return errors.Join(failed...)
}
