// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The container driver's toolchain volume against a real engine (AC-20). Node.js is copied from the
// official toolchain image; the probe stands in for the executor, as in container_integration_test.go.

//go:build integration

package driver

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/preparation"
)

func toolchainReference(t *testing.T) string {
	t.Helper()
	d, ok := preparation.DefaultTable().Lookup("cdk-terrain")
	if !ok {
		t.Fatal("no definition")
	}
	return d.Toolchains[preparation.Musl].Reference
}

// A job sees one read-only copy of the toolchain's Node.js, also when a copy stopped halfway or two
// jobs start together. The volume stays while the API names its digest and goes afterwards.
func TestContainerToolchain(t *testing.T) {
	sfx := uuid.NewString()[:8]
	d := newTestDriver(t, "sw-probe-tc-"+sfx+":1")
	e := d.engine()
	// The job's own image has a shell and no Node.js; the launcher's job image has a shell for
	// the copy of the executor.
	language := "sw-probe-tc-lang-" + sfx + ":1"
	buildToolsImage(t, e, language)
	buildProbeImageFrom(t, e, language, d.JobImages["tofu"], "1001:1001", map[string]string{LabelManaged: "true"})
	toolchain := toolchainReference(t)
	digest, err := toolchainDigest(toolchain)
	if err != nil {
		t.Fatal(err)
	}
	volume, err := d.toolchainVolume(t.Context(), digest)
	if err != nil {
		t.Fatal(err)
	}
	remove := func() { _ = e.removeVolume(context.Background(), volume) }
	remove()
	t.Cleanup(remove)

	// A copy that stopped halfway: a part of the binary and no marker.
	if err := e.createVolume(t.Context(), volume, map[string]string{LabelManaged: "true", labelToolchainDigest: digest}); err != nil {
		t.Fatal(err)
	}
	id, err := e.create(t.Context(), "sw-probe-tc-half-"+sfx, containerConfig{
		Image: language, Entrypoint: []string{"/bin/sh", "-c"}, Cmd: []string{"mkdir -p /v/libexec && echo half > /v/libexec/node"},
		User: "0", Labels: withTestRun(map[string]string{LabelManaged: "true"}),
		HostConfig: hostConfig{Mounts: []mountSpec{{Type: "volume", Source: volume, Target: "/v"}}, NetworkMode: "none"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.start(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if code, err := e.wait(t.Context(), id); err != nil || code != 0 {
		t.Fatalf("leaving half a copy: %d %v", code, err)
	}
	if err := e.remove(t.Context(), id); err != nil {
		t.Fatal(err)
	}

	const look = `"$STACKWEAVER_TOOLCHAIN_DIR/bin/node" --version; echo x > "$STACKWEAVER_TOOLCHAIN_DIR/written" || echo refused`
	var wg sync.WaitGroup
	for _, job := range []string{"tc-a-" + sfx, "tc-b-" + sfx} {
		wg.Go(func() {
			res, _, exit := runProbe(t, d, Request{
				JobID: job, Attempt: 1, Kind: "tofu", Image: language, RunImage: true, PlatformImage: true,
				Toolchain: toolchain, Env: []string{"PROBE_SHELL=" + look}, Labels: withTestRun(map[string]string{LabelJob: job}),
			})
			if exit.Code != 0 || !strings.HasPrefix(res.ExecOutput, "v") || !strings.Contains(res.ExecOutput, "refused") {
				t.Errorf("%s: exit %+v, the toolchain gave %q", job, exit, res.ExecOutput)
			}
		})
	}
	wg.Wait()

	exists := func() bool {
		return e.do(t.Context(), "GET", "/volumes/"+volume, nil, nil, nil) == nil
	}
	// An operator's replaced toolchain stays while the API names it.
	if err := d.PruneToolchains(t.Context(), []string{"sha256:other", digest}); err != nil {
		t.Fatal(err)
	}
	if !exists() {
		t.Fatal("a named toolchain was removed")
	}
	// A volume of an unused digest goes once no container has it; runProbe's are removed at the
	// end of the test.
	removeContainers(t, e, "tc-a-"+sfx, "tc-b-"+sfx)
	if err := d.PruneToolchains(t.Context(), []string{}); err != nil {
		t.Fatal(err)
	}
	if exists() {
		t.Error("an unused toolchain stayed")
	}
}

func removeContainers(t *testing.T, e *engine, jobs ...string) {
	t.Helper()
	for _, job := range jobs {
		all, err := e.list(t.Context(), map[string]string{LabelJob: job})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range all {
			if err := e.remove(t.Context(), c.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
}
