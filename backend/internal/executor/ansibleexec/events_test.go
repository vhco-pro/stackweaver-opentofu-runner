// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
)

// TestReportRefusedByAQueue proves the executor's part of AC-05 of the lock wait queues: a report the
// API answers with 429 is dropped and not sent again, and the job's next report arrives.
func TestReportRefusedByAQueue(t *testing.T) {
	for name, report := range map[string]func(t *testing.T, client *executor.Client, texts ...string){
		"the preparation events": func(t *testing.T, client *executor.Client, texts ...string) {
			sink := apiSink{client: client, jobID: testJobID}
			for _, text := range texts {
				if err := sink.Emit(t.Context(), Event{Event: "playbook_source", Stdout: text}); err != nil {
					t.Errorf("Emit(%q) = %v, want a refused event to be logged", text, err)
				}
			}
		},
		"stdout": func(t *testing.T, client *executor.Client, texts ...string) {
			writeLines(t, &streamWriter{client: client, jobID: testJobID, stream: "stdout"}, texts)
		},
		"stderr": func(t *testing.T, client *executor.Client, texts ...string) {
			writeLines(t, &streamWriter{client: client, jobID: testJobID, stream: "stderr", tail: &executor.Tail{}}, texts)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var received []string // every request's text, the refused one's included
			client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct{ Output, Stdout string }
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("reading the report: %v", err)
				}
				received = append(received, strings.TrimSpace(body.Output+body.Stdout))
				if len(received) == 1 {
					w.Header().Set("Retry-After", "1")
					http.Error(w, `{"errors":[{"status":"429","title":"Too Many Requests"}]}`, http.StatusTooManyRequests)
				}
			}))
			report(t, client, "first", "second", "third")
			if want := []string{"first", "second", "third"}; !slices.Equal(received, want) {
				t.Errorf("the API received %q, want each report once: %q", received, want)
			}
		})
	}
}

// TestExecute_CompletionCarriesTheRecap proves that the completion holds the recap line as the output had
// it, however the play ended, and none for a play that wrote none.
func TestExecute_CompletionCarriesTheRecap(t *testing.T) {
	const recap = `{"_event":"v2_playbook_on_stats","stats":{"web-1":{"ok":1,"changed":0,"failures":0}}}`
	for name, c := range map[string]struct{ script, want string }{
		"completed": {"echo first; echo '" + recap + "'; echo last", recap},
		"failed":    {"echo '" + recap + "'; exit 2", recap},
		"no recap":  {"echo 'v2_playbook_on_stats'; echo '{\"_event\":\"v2_runner_on_ok\",\"msg\":\"v2_playbook_on_stats\"}'", ""},
	} {
		t.Run(name, func(t *testing.T) {
			stubs := newJobStubs(t)
			if err := os.WriteFile(filepath.Join(stubs.dir, "ansible-playbook"), []byte("#!/bin/sh\n"+c.script+"\n"), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
				t.Fatal(err)
			}
			cp := &fakeControlPlane{artifacts: map[string]any{"playbook_path": "site.yml", "playbook_content": "- hosts: all\n"}}
			runJob(t, cp, Options{})
			got, _ := cp.completion["recap"].(string)
			if strings.TrimSpace(got) != c.want {
				t.Errorf("the completion's recap is %q, want %q", got, c.want)
			}
		})
	}
}

func writeLines(t *testing.T, w *streamWriter, lines []string) {
	t.Helper()
	for _, line := range lines {
		if _, err := w.Write([]byte(line + "\n")); err != nil {
			t.Errorf("writing %q: %v, want the job to carry on", line, err)
		}
	}
}
