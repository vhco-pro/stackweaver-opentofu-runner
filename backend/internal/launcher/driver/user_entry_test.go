// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// scriptedEngine is an engine API that creates containers c1, c2, ... and records what it is asked.
// inspect answers per container, and refuse names the calls ("DELETE c1", "START c1") it fails.
type scriptedEngine struct {
	mu        sync.Mutex
	created   []containerConfig // the body of every create, in order
	names     []string          // and its name
	calls     []string          // "CREATE c1", "START c1", "DELETE c1", ...
	inspect   map[string]string // container ID -> the JSON of its inspect
	refuse    map[string]bool
	pullError string
}

func (s *scriptedEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	// /vX/containers/create, /vX/containers/{id}[/start|/wait|/json], /vX/images/{ref}/json
	if len(parts) < 3 || parts[1] != "containers" {
		if len(parts) > 3 && parts[1] == "images" && s.pullError != "" {
			http.NotFound(w, r)
			return
		}
		// A pull, with whether it carried a registry credential. Every image is on the engine.
		if len(parts) == 3 && parts[1] == "images" && parts[2] == "create" {
			pull := "PULL " + r.URL.Query().Get("fromImage") + ":" + r.URL.Query().Get("tag")
			if r.Header.Get("X-Registry-Auth") != "" {
				pull += " with a credential"
			}
			s.calls = append(s.calls, pull)
			if s.pullError != "" {
				_ = json.NewEncoder(w).Encode(map[string]string{"error": s.pullError}) //nolint:errchkjson // a test fake's answer
				return
			}
			if s.refuse[pull] {
				http.Error(w, `{"message":"pull access denied"}`, http.StatusNotFound)
				return
			}
		}
		_, _ = io.WriteString(w, `{}`)
		return
	}
	id, call := parts[2], ""
	switch {
	case id == "create":
		var cfg containerConfig
		_ = json.NewDecoder(r.Body).Decode(&cfg)
		s.created = append(s.created, cfg)
		s.names = append(s.names, r.URL.Query().Get("name"))
		id = "c" + strconv.Itoa(len(s.created))
		call = "CREATE " + id
	case r.Method == http.MethodDelete:
		call = "DELETE " + id
	case len(parts) > 3 && parts[3] == "start":
		call = "START " + id
	case len(parts) > 3 && parts[3] == "wait":
		call = "WAIT " + id
	default:
		call = "INSPECT " + id
	}
	s.calls = append(s.calls, call)
	if s.refuse[call] {
		http.Error(w, `{"message":"refused by the test"}`, http.StatusConflict)
		return
	}
	switch strings.Fields(call)[0] {
	case "CREATE":
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"Id":%q}`, id) //nolint:gosec // G705: a test's own container ID, read by the driver under test
	case "WAIT":
		_, _ = io.WriteString(w, `{"StatusCode":0}`)
	case "INSPECT":
		_, _ = io.WriteString(w, s.inspect[id])
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func scriptedDriver(t *testing.T, s *scriptedEngine) *Container {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	return &Container{e: &engine{socket: addr, http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
	}}}}
}

// honoured is the inspect of a job container whose passwd mount the engine took as asked, made
// from the image with the given ID.
func honoured(image string) string {
	return `{"Image":"` + image + `","HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","Target":"/etc/passwd","ReadOnly":true,"VolumeOptions":{"Subpath":"user/passwd"}}]}}`
}

// The step that writes the job's passwd file runs in the run image, and the step that copies the
// executor in the job image. In both, the one program that runs is the driver's own: the image's
// health check is switched off, and the user entry step takes neither the image's working
// directory nor its entrypoint.
func TestHelperStepsRunNothingOfTheImage(t *testing.T) {
	s := &scriptedEngine{inspect: map[string]string{"c1": `{"Image":"sha256:run"}`}}
	d := scriptedDriver(t, s)
	req := Request{JobID: "job-1", Attempt: 1}
	if _, err := d.writeUserEntry(t.Context(), req, "example/run:1", "1000", "vol"); err != nil {
		t.Fatalf("writeUserEntry: %v", err)
	}
	if _, err := d.injectExecutor(t.Context(), req, "example/job:1", "/usr/local/bin/stackweaver-launcher"); err != nil {
		t.Fatalf("injectExecutor: %v", err)
	}
	if len(s.created) != 2 {
		t.Fatalf("%d containers created, want the user entry step and the copy step", len(s.created))
	}
	for i, cfg := range s.created {
		if cfg.Healthcheck == nil || len(cfg.Healthcheck.Test) != 1 || cfg.Healthcheck.Test[0] != "NONE" {
			t.Errorf("%s: health check %+v, want it switched off", s.names[i], cfg.Healthcheck)
		}
		if len(cfg.Entrypoint) == 0 || len(cfg.Cmd) == 0 {
			t.Errorf("%s: entrypoint %v and command %v, want both the driver's", s.names[i], cfg.Entrypoint, cfg.Cmd)
		}
	}
	step := s.created[0]
	if step.WorkingDir != "/" || step.User != "1000" || !step.HostConfig.ReadonlyRootfs || step.HostConfig.NetworkMode != "none" || len(step.HostConfig.Binds) != 0 {
		t.Errorf("the user entry step: working directory %q, user %q, host config %+v", step.WorkingDir, step.User, step.HostConfig)
	}
}

// The job's passwd file reaches the job one way only: as a path inside the executor's volume, which
// the engine resolves within that volume. It is never bound from a path on the engine's host, and
// a job container that did not get it exactly so, or that was made from another revision of the
// image than the file was written in, is replaced by one without it.
func TestCreateWithUserEntry(t *testing.T) {
	cfg := containerConfig{Image: "example/run:1"}
	for name, tc := range map[string]struct {
		inspect   map[string]string
		refuse    map[string]bool
		pullError string
		wantID    string
		mounted   bool
		failed    bool
	}{
		"the engine honours the mount":          {inspect: map[string]string{"c1": honoured("sha256:run")}, wantID: "c1", mounted: true},
		"the engine ignores the subpath":        {inspect: map[string]string{"c1": `{"Image":"sha256:run","HostConfig":{"Mounts":[{"Type":"volume","Source":"vol","Target":"/etc/passwd","ReadOnly":true}]}}`}, wantID: "c2"},
		"the engine refuses the mount":          {refuse: map[string]bool{"CREATE c1": true}, wantID: "c2"},
		"the tag moved to another revision":     {inspect: map[string]string{"c1": honoured("sha256:other")}, wantID: "c2"},
		"the rejected container stays":          {inspect: map[string]string{"c1": honoured("sha256:other")}, refuse: map[string]bool{"DELETE c1": true}, failed: true},
		"the job container cannot be inspected": {refuse: map[string]bool{"INSPECT c1": true}, wantID: "c2"},
	} {
		t.Run(name, func(t *testing.T) {
			s := &scriptedEngine{inspect: tc.inspect, refuse: tc.refuse}
			d := scriptedDriver(t, s)
			id, got, mounted, err := d.createWithUserEntry(t.Context(), "sw-job-1", cfg, userEntry{volume: "vol", image: "sha256:run"})
			if tc.failed {
				if err == nil {
					t.Fatalf("created %s although the rejected container could not be removed: its name is taken", id)
				}
				return
			}
			if err != nil || id != tc.wantID || mounted != tc.mounted {
				t.Fatalf("created %q (mounted %t, %v), want %q (mounted %t); calls %v", id, mounted, err, tc.wantID, tc.mounted, s.calls)
			}
			for _, created := range s.created {
				if len(created.HostConfig.Binds) != 0 {
					t.Errorf("a host path was bound: %v", created.HostConfig.Binds)
				}
			}
			over := false
			for _, m := range got.HostConfig.Mounts {
				over = over || m.Target == passwdPath
			}
			if over != tc.mounted {
				t.Errorf("the configuration returned mounts the file: %t, want %t", over, tc.mounted)
			}
			// A job that runs without the file is told so in its output.
			told := strings.Contains(strings.Join(got.Env, "\n"), noUserEntryReport)
			sent := strings.Contains(strings.Join(s.created[len(s.created)-1].Env, "\n"), noUserEntryReport)
			if told == tc.mounted || sent == tc.mounted {
				t.Errorf("the job is told it runs without the file: %t (sent to the engine: %t), want %t", told, sent, !tc.mounted)
			}
			if !tc.mounted && tc.refuse["CREATE c1"] == false && !strings.Contains(strings.Join(s.calls, ","), "DELETE c1") {
				t.Errorf("the rejected container was not removed: %v", s.calls)
			}
		})
	}

	// Without a file there is one create, of the container as it was asked for.
	s := &scriptedEngine{}
	d := scriptedDriver(t, s)
	if id, _, mounted, err := d.createWithUserEntry(t.Context(), "sw-job-1", cfg, userEntry{}); err != nil || id != "c1" || mounted || len(s.created) != 1 || len(s.created[0].HostConfig.Mounts) != 0 {
		t.Errorf("without a file: %q, mounted %t, %v, %d creates", id, mounted, err, len(s.created))
	}
}

// A line added to the report keeps what the report already says.
func TestWithReportLine(t *testing.T) {
	if got := withReportLine([]string{"A=1"}, "first"); len(got) != 2 || got[1] != EnvLimitsReport+"=first" {
		t.Errorf("without a report: %v", got)
	}
	env := []string{"A=1", EnvLimitsReport + "=limits", "B=2"}
	got := withReportLine(env, "second")
	if got[1] != EnvLimitsReport+"=limits\nStackweaver: second" || env[1] != EnvLimitsReport+"=limits" || len(got) != 3 {
		t.Errorf("with a report: %v (the input is now %v)", got, env)
	}
}

// A job container that the engine made with the passwd file and then refused to start is made
// again without it, when it never ran. One that ran, however briefly, is not started twice.
func TestRecreateWithoutUserEntry(t *testing.T) {
	cfg := containerConfig{Image: "example/run:1", HostConfig: hostConfig{Mounts: []mountSpec{
		{Type: "volume", Source: "vol", Target: ExecutorMountPath, ReadOnly: true},
		{Type: "volume", Source: "vol", Target: passwdPath, ReadOnly: true, VolumeOptions: &volumeOptions{Subpath: userEntryFile}},
	}}}
	for name, tc := range map[string]struct {
		state  string
		refuse map[string]bool
		again  bool
	}{
		"never started":                {state: `{"State":{"Status":"created"}}`, again: true},
		"ran and exited":               {state: `{"State":{"Status":"exited"}}`},
		"running":                      {state: `{"State":{"Status":"running","Running":true,"Pid":7}}`},
		"cannot be inspected":          {refuse: map[string]bool{"INSPECT job": true}},
		"cannot be removed":            {state: `{"State":{"Status":"created"}}`, refuse: map[string]bool{"DELETE job": true}},
		"cannot be made a second time": {state: `{"State":{"Status":"created"}}`, refuse: map[string]bool{"CREATE c1": true}},
	} {
		t.Run(name, func(t *testing.T) {
			s := &scriptedEngine{inspect: map[string]string{"job": tc.state}, refuse: tc.refuse}
			d := scriptedDriver(t, s)
			id, ok := d.recreateWithoutUserEntry(t.Context(), "job", "sw-job-1", cfg)
			if ok != tc.again {
				t.Fatalf("made again: %t (%q), want %t; calls %v", ok, id, tc.again, s.calls)
			}
			if !ok {
				return
			}
			made := s.created[0]
			if len(made.HostConfig.Mounts) != 1 || made.HostConfig.Mounts[0].Target != ExecutorMountPath || !strings.Contains(strings.Join(made.Env, "\n"), noUserEntryReport) {
				t.Errorf("the second container: mounts %+v, environment %v; want the executor alone and the job told", made.HostConfig.Mounts, made.Env)
			}
			if len(cfg.HostConfig.Mounts) != 2 {
				t.Error("the first configuration was changed")
			}
		})
	}
}
