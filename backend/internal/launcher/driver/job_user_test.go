// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A job runs as a uid that is a number other than 0, or as the name the launcher's own job image
// declares. Whatever else a run image calls its user is refused or replaced, never handed to the
// engine to resolve.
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
		{image: "1000", want: "1000"},
		{image: "1000:0", want: "1000:0"},
		{image: "01000", want: "1000"},
		{image: "stackweaver", own: true, want: "stackweaver"},
		{image: "app", want: namedUserFallback},
		{image: "toor:toor", want: namedUserFallback},
		{image: ""},
		{image: "0"},
		{image: "00"},
		{image: "+0"},
		{image: "0x0"},
		{image: "-1"},
		{image: "0:1000"},
		{image: "root"},
		{image: "root:app"},
		{image: "4294967296"},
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

// Docker answers 304 to the stop of a container that has already stopped.
func TestKillTakesAStoppedContainerForStopped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotModified) }))
	t.Cleanup(srv.Close)
	d := &Container{e: tcpEngine(srv.Listener.Addr().String())}
	if err := d.Kill(t.Context(), Placement{ID: "c"}, 0); err != nil {
		t.Errorf("Kill = %v", err)
	}
}
