// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Run images use a fixed user by default. The launcher's job images keep their user checks.
func TestJobUser(t *testing.T) {
	declared := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Config": map[string]string{"User": declared}})
	}))
	t.Cleanup(srv.Close)
	for _, tc := range []struct {
		image, launcher string // the image's user and RUNNER_JOB_USER
		own, allowRoot  bool
		want            string // "" for refused
	}{
		{image: "1000", want: "1001:1001"},
		{image: "1000:0", want: "1001:1001"},
		{image: "01000", want: "1001:1001"},
		{image: "", want: "1001:1001"},
		{image: "0", want: "1001:1001"},
		{image: "root", want: "1001:1001"},
		{image: "1000", own: true, want: "1000"},
		{image: "1000:0", own: true, want: "1000:0"},
		{image: "01000", own: true, want: "1000"},
		{image: "stackweaver", own: true, want: "stackweaver"},
		{image: "app", want: "1001:1001"},
		{image: "toor:toor", want: "1001:1001"},
		{image: "", own: true},
		{image: "0", own: true},
		{image: "00", own: true},
		{image: "+0", own: true},
		{image: "0x0", own: true},
		{image: "-1", own: true},
		{image: "0:1000", own: true},
		{image: "root", own: true},
		{image: "root:app", own: true},
		{image: "4294967296", own: true},
		{image: "0", allowRoot: true, want: "0"},
		{image: "0", launcher: "1500", want: "1500"},
		{image: "1000", launcher: "00"},
		{image: "1000", launcher: "toor"},
		{image: "1000", launcher: "0", allowRoot: true, want: "0"},
	} {
		declared = tc.image
		d := &Container{e: tcpEngine(srv.Listener.Addr().String()), User: tc.launcher, AllowRoot: tc.allowRoot}
		got, err := d.jobUser(t.Context(), "image:1", tc.own)
		if (err != nil) != (tc.want == "") || got != tc.want {
			t.Errorf("image user %q, launcher user %q, own %t, root allowed %t: %q, %v; want %q", tc.image, tc.launcher, tc.own, tc.allowRoot, got, err, tc.want)
		}
	}
}

func TestContainerRunImageUser(t *testing.T) {
	for _, user := range []string{"1000:0", "root"} {
		t.Run(user, func(t *testing.T) {
			const image = "example/run:1"
			fake := &scriptedEngine{inspect: map[string]string{
				"c2": `{"Image":"sha256:run"}`,
				"c3": honoured("sha256:run"),
			}}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/images/"+image+"/json") {
					answerJSON(w, map[string]any{"Config": map[string]string{"User": user}})
					return
				}
				fake.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)
			d := &Container{e: tcpEngine(srv.Listener.Addr().String()), JobImages: sameJobImage("example/job:1"), ExecutorPath: "/probe"}
			placement, err := d.Place(t.Context(), Request{JobID: "run-1", Attempt: 1, Kind: "tofu", Image: image, RunImage: true})
			if err != nil {
				t.Fatal(err)
			}
			if placement.ID != "c3" || len(fake.created) != 3 {
				t.Fatalf("placed %q after %d creates, want the job after the executor copy and user entry step", placement.ID, len(fake.created))
			}
			for _, index := range []int{1, 2} {
				cfg := fake.created[index]
				if cfg.Image != image || cfg.User != "1001:1001" {
					t.Errorf("container %q uses image %q and user %q, want %q and 1001:1001", fake.names[index], cfg.Image, cfg.User, image)
				}
			}
		})
	}
}

// Docker answers 304 to the stop of a container that has already stopped.
func TestKillTakesAStoppedContainerForStopped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotModified) }))
	t.Cleanup(srv.Close)
	d := &Container{e: tcpEngine(srv.Listener.Addr().String())}
	if err := d.Kill(t.Context(), Placement{ID: "c"}, 0); err != nil {
		t.Errorf("Kill = %v", err)
	}
}
