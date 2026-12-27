// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The inventory with its injected credentials, the vault password and the SSH key are written into
// the job's secret directory, never its working tree, and that directory is gone when the job ends,
// whether the play succeeded or failed (#933, D2, AC25).
func TestRunAnsiblePlaybook_CredentialsLiveInTheShreddedSecretDir(t *testing.T) {
	for _, outcome := range []string{"completed", "failed"} {
		t.Run(outcome, func(t *testing.T) {
			stubs := newJobStubs(t)
			if outcome == "failed" {
				if err := os.WriteFile(filepath.Join(stubs.dir, "fail"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cp := &fakeControlPlane{artifacts: map[string]any{
				"playbook_path":     "site.yml",
				"playbook_content":  "- hosts: all\n",
				"inventory_content": `{"all":{"hosts":{"h1":{"ansible_password":"placeholder-host-password"}}}}`,
				"vaults":            []map[string]any{{"vault_id": "prod", "password": "placeholder-vault-password"}},
				"credential":        map[string]any{"type": "ssh", "username": "deploy", "ssh_key": sshKey(t, newEd25519(t), "")},
			}}

			run := runJob(t, cp, Options{})

			if run.result.Status != outcome {
				t.Fatalf("result = %+v, want %s", run.result, outcome)
			}
			args := strings.Fields(stubs.read(t, "args"))
			var files []string
			for i, a := range args {
				if a == "-i" || a == "--private-key" {
					files = append(files, args[i+1])
				}
				if vault, ok := strings.CutPrefix(a, "--vault-id="); ok {
					_, f, _ := strings.Cut(vault, "@")
					files = append(files, f)
				}
			}
			if len(files) != 3 {
				t.Fatalf("ansible-playbook args %q name %d credential files, want 3", args, len(files))
			}
			for _, f := range files {
				if !inSecretDir(run.root, f) {
					t.Errorf("%s is not in the job's secret directory", f)
				}
				if _, err := os.Stat(f); !os.IsNotExist(err) {
					t.Errorf("%s outlived the job (stat error %v)", f, err)
				}
			}
		})
	}
}

// cleanupJob is a job whose custom credential gives the play a file, a variable of each kind and, by
// injector, one more template.
func cleanupJob(template string) *fakeControlPlane {
	return renderJob(runnercontract.CredentialInjectors{
		Env:       map[string]string{"OWN_FILE": "{{ tower.filename }}", "OWN_VALUE": template},
		ExtraVars: map[string]any{"own": "{{ token }}"},
		File:      map[string]string{"template": "{{ token }}"},
	})
}

// filesUnder lists everything under root.
func filesUnder(t *testing.T, root string) (paths []string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if path != root {
			paths = append(paths, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

// However a job with a custom credential ends, the executor's root holds nothing of it afterwards: no
// rendered file, no variables file and none of the renderer's (#991, AC-10).
func TestCustomCredentialCleanup_NothingIsLeft(t *testing.T) {
	limit := renderTimeout
	t.Cleanup(func() { renderTimeout = limit })
	const listing = `find "$(dirname "$(dirname "$2")")" -type f > "$rec/during"
[ -r "$OWN_FILE" ] && echo readable > "$rec/file"
`
	for name, tt := range map[string]struct {
		template, play string
		timeout        int
		renderTimeout  time.Duration
		status         string
		// cancelAt is the file, of the stubs or under the root, whose existence cancels the job.
		cancelAt string
		noPlay   bool
	}{
		"completed":                {template: "{{ token }}", play: "exit 0", status: "completed"},
		"failed":                   {template: "{{ token }}", play: "exit 2", status: "failed"},
		"canceled":                 {template: "{{ token }}", play: "touch \"$rec/started\"; sleep 60", status: "canceled", cancelAt: "started"},
		"timed out":                {template: "{{ token }}", play: "sleep 60", timeout: 1, status: "failed"},
		"a render failure":         {template: "{{ nope }}", status: "failed", noPlay: true},
		"rendering for too long":   {template: endless, renderTimeout: 2 * time.Second, status: "failed", noPlay: true},
		"canceled while rendering": {template: endless, status: "canceled", cancelAt: "ansible-job-*/secrets/stackweaver-secrets-*/input.json", noPlay: true},
	} {
		t.Run(name, func(t *testing.T) {
			stubs := renderStubs(t)
			stubs.write(t, "ansible-playbook", strings.Replace(stubs.read(t, "ansible-playbook"), "#!/bin/sh\n", "#!/bin/sh\nrec=\"$(dirname \"$0\")\"\n", 1)+"\n"+listing+tt.play+"\n")
			if renderTimeout = limit; tt.renderTimeout != 0 {
				renderTimeout = tt.renderTimeout
			}
			cp := cleanupJob(tt.template)
			if tt.timeout != 0 {
				cp.artifacts["job_config"] = map[string]any{"timeout_seconds": tt.timeout}
			}
			root := t.TempDir()
			if tt.cancelAt != "" {
				go func() {
					for t.Context().Err() == nil {
						inRoot, _ := filepath.Glob(filepath.Join(root, tt.cancelAt))
						inStubs, _ := filepath.Glob(filepath.Join(stubs.dir, tt.cancelAt))
						if len(inRoot)+len(inStubs) > 0 {
							break
						}
						time.Sleep(20 * time.Millisecond)
					}
					cp.mu.Lock()
					defer cp.mu.Unlock()
					cp.jobStatus = "canceled"
				}()
			}
			result := runJob(t, cp, Options{WorkRoot: root}).result
			if result.Status != tt.status || result.TimedOut != (tt.timeout != 0) {
				t.Fatalf("result = %+v, want %s", result, tt.status)
			}
			during := stubs.read(t, "during")
			if tt.noPlay != (during == "") {
				t.Fatalf("the play saw the files %q, want none: %t", during, tt.noPlay)
			}
			if !tt.noPlay && (!strings.Contains(during, "custom_credential_0_0") || !strings.Contains(during, "custom_credential_vars.json") || stubs.read(t, "file") != "readable") {
				t.Errorf("the play did not have the credential's files, so this proves nothing: %s", during)
			}
			if left := filesUnder(t, root); len(left) != 0 {
				t.Errorf("the job left %q", left)
			}
		})
	}
}

// A cleanup that fails does not change how the job ended, and is no secret: the job's final message and its
// output say so.
func TestCustomCredentialCleanup_AFailureIsReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes a file from any directory")
	}
	for status, exit := range map[string]string{"completed": "0", "failed": "2"} {
		t.Run(status, func(t *testing.T) {
			stubs := renderStubs(t)
			// A directory its owner may not change keeps its file.
			stubs.write(t, "ansible-playbook", strings.Replace(stubs.read(t, "ansible-playbook"), "#!/bin/sh\n", "#!/bin/sh\nrec=\"$(dirname \"$0\")\"\n", 1)+
				"\nkept=\"$(dirname \"$2\")/kept\"; mkdir \"$kept\"; echo x > \"$kept/file\"; chmod 500 \"$kept\"; exit "+exit+"\n")
			cp := cleanupJob("{{ token }}")
			root := t.TempDir()
			t.Cleanup(func() {
				kept, _ := filepath.Glob(filepath.Join(root, "*", "*", "kept"))
				for _, dir := range kept {
					_ = os.Chmod(dir, 0o700) //nolint:gosec // G302: a directory, so that the test's own can be removed
				}
			})
			result := runJob(t, cp, Options{WorkRoot: root}).result
			const want = "The files with the job's secrets could not all be removed from the executor"
			if result.Status != status || !strings.Contains(result.ErrorMessage, want) {
				t.Errorf("result = %+v, want %s with a message that says %q", result, status, want)
			}
			if status == "failed" && !strings.HasPrefix(result.ErrorMessage, "Exit code 2") {
				t.Errorf("the message %q lost the job's own failure", result.ErrorMessage)
			}
			if cp.completion["status"] != status || !strings.Contains(fmt.Sprint(cp.completion["error_message"]), want) {
				t.Errorf("the completion %s does not report the cleanup", cp.completionBody)
			}
			if events := fmt.Sprint(cp.recorded()); !strings.Contains(events, want) {
				t.Errorf("the job's output does not say that the cleanup failed: %s", events)
			}
			for _, path := range filesUnder(t, root) {
				if strings.Contains(path, "custom_credential") {
					t.Errorf("the credential's file %s was left as well", path)
				}
			}
		})
	}
}

const (
	killedJobServer = "STACKWEAVER_TEST_KILLED_JOB_SERVER"
	killedJobRoot   = "STACKWEAVER_TEST_KILLED_JOB_ROOT"
)

// TestCustomCredentialCleanup_KilledLauncher is run by the test below as the launcher that is killed: it
// places one job with the in-process driver and waits for its end.
func TestCustomCredentialCleanup_KilledLauncher(t *testing.T) {
	server, root := os.Getenv(killedJobServer), os.Getenv(killedJobRoot)
	if server == "" {
		t.Skip("a helper of TestCustomCredentialCleanup_AfterAKill")
	}
	renderTimeout = 2 * time.Second
	d := &driver.InProcess{Executors: map[string]driver.ExecutorFunc{"ansible": func(ctx context.Context, inv driver.Invocation) int {
		client := executor.NewClient(inv.ServerURL, inv.Token, "runner-1")
		Execute(ctx, client, Job{ID: inv.JobID}, Options{WorkRoot: root})
		return 0
	}}}
	placed, err := d.Place(t.Context(), driver.Request{Server: server, JobID: testJobID, Kind: "ansible", Token: testRunnerToken, Attempt: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.Wait(t.Context(), placed)
}

// A launcher that is killed while it renders runs no cleanup. The files are in the job's own directory, so
// the job's next attempt on that host removes them with it (#991, AC-10).
func TestCustomCredentialCleanup_AfterAKill(t *testing.T) {
	stubs := renderStubs(t)
	root := t.TempDir()
	cp := cleanupJob(endless)
	client, server := newTestClient(t, cp)
	launcher := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCustomCredentialCleanup_KilledLauncher$") //nolint:gosec // G702: the test binary itself
	launcher.Env = append(os.Environ(), killedJobServer+"="+server.URL, killedJobRoot+"="+root)
	if err := launcher.Start(); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(root, "ansible-job-"+testJobID, "secrets", "stackweaver-secrets-*", "input.json")
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if found, _ := filepath.Glob(input); len(found) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the launcher did not start to render")
		}
	}
	renderers := func() (found int) {
		processes, _ := filepath.Glob("/proc/[0-9]*/cmdline")
		for _, process := range processes {
			if line, _ := os.ReadFile(process); strings.Contains(string(line), root) && strings.Contains(string(line), "render_injectors.py") { //nolint:gosec // G304: of /proc
				found++
			}
		}
		return found
	}
	for deadline := time.Now().Add(10 * time.Second); renderers() == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no renderer was started")
		}
	}
	time.Sleep(time.Second) // it says which injector it starts on, which fails once nobody listens
	if err := launcher.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = launcher.Wait()
	left := strings.Join(filesUnder(t, root), "\n")
	if !strings.Contains(left, "input.json") {
		t.Fatalf("the kill left %q and not the renderer's input, so this proves nothing", left)
	}
	// Nobody is left to stop the renderer, which ends itself.
	for deadline := time.Now().Add(15 * time.Second); renderers() != 0; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the renderer outlived its launcher and its time")
		}
	}

	cp.artifacts["custom_credentials"] = cleanupJob("{{ token }}").artifacts["custom_credentials"]
	if result := Execute(t.Context(), client, Job{ID: testJobID}, Options{WorkRoot: root}); result.Status != "completed" {
		t.Fatalf("the next attempt = %+v, want completed", result)
	}
	if stubs.read(t, "args") == "" {
		t.Error("the next attempt did not start the play")
	}
	for _, path := range filesUnder(t, root) {
		if !strings.Contains(path, "stackweaver-home-") { // the home of the killed attempt, which holds no secret
			t.Errorf("the next attempt left %s", path)
		}
	}
}
