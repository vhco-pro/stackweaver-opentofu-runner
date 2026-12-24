// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// placedOn places req on an engine that answers GET /info with info, and returns the host settings
// of the job container it was asked for.
func placedOn(t *testing.T, info string, req Request) hostConfig {
	t.Helper()
	var created containerConfig
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/info"):
			_, _ = io.WriteString(w, info)
		case strings.Contains(r.URL.Path, "/images/"):
			_, _ = io.WriteString(w, `{"Id":"sha256:1","Config":{"User":"1001"}}`)
		case strings.HasSuffix(r.URL.Path, "/containers/create"):
			_ = json.NewDecoder(r.Body).Decode(&created)
			_, _ = io.WriteString(w, `{"Id":"c"}`)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	socket := engineSocketPath(t)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	req.JobID, req.Kind = "run-1", "tofu"
	d := &Container{Socket: socket, JobImages: map[string]string{"tofu": "job:1"}, JobImagePull: PullMissing, ExecutorPath: "/bin/x"}
	if _, err := d.Place(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	return created.HostConfig
}

// The launcher's limits reach the job container in every spelling a setting allows, and the storage
// limit bounds its writable /tmp.
func TestContainerJobLimits(t *testing.T) {
	const info = `{"CgroupVersion":"2","LoggingDriver":"json-file"}`
	host := placedOn(t, info, Request{Resources: Resources{CPULimit: "1500m", MemoryLimit: "7000k", EphemeralStorageLimit: "8Gi"}})
	if host.NanoCPUs != 1_500_000_000 || host.Memory != 7_000_000 {
		t.Errorf("limits = %d nano CPUs and %d bytes, want 1.5 CPUs and 7000000", host.NanoCPUs, host.Memory)
	}
	if tmp := host.Tmpfs["/tmp"]; tmp != "rw,exec,nosuid,nodev,size=8589934592" {
		t.Errorf("/tmp = %q, want it bounded at 8 GiB", tmp)
	}
	if host = placedOn(t, info, Request{}); host.NanoCPUs != 0 || host.Memory != 0 || host.Tmpfs["/tmp"] != "rw,exec,nosuid,nodev" {
		t.Errorf("without limits = %+v, want none", host)
	}
}

// The engine's json-file logs have no bound of their own. Another log driver keeps its settings,
// which these options may not fit.
func TestContainerJobLogsAreBounded(t *testing.T) {
	host := placedOn(t, `{"LoggingDriver":"json-file"}`, Request{})
	if host.LogConfig == nil || host.LogConfig.Type != "json-file" || host.LogConfig.Config["max-size"] == "" || host.LogConfig.Config["max-file"] == "" {
		t.Errorf("json-file logs = %+v, want a bound", host.LogConfig)
	}
	for _, info := range []string{`{"LoggingDriver":"journald"}`, `{}`} {
		if host := placedOn(t, info, Request{}); host.LogConfig != nil {
			t.Errorf("%s: log settings = %+v, want the engine's own", info, host.LogConfig)
		}
	}
}
