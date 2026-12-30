// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// probe stands in for the executor inside a job container in the container driver's integration
// tests: it reports what the container lets it do, as one JSON line, and exits.
package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
)

// stamp tells one build of the probe from another (-ldflags -X main.stamp=...): which job image an
// injected executor was copied from.
var stamp string

func main() {
	// The executor's own step that a driver runs in a run image before the job.
	if len(os.Args) > 1 && os.Args[1] == "user-entry" {
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: user-entry FILE")
			os.Exit(2)
		}
		if err := executor.WriteUserEntry("/etc/passwd", os.Args[2], executor.PlacedHome); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	// The executor's step that a driver runs in a toolchain image before a preparation.
	if len(os.Args) > 1 && os.Args[1] == "toolchain" {
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: toolchain DIR")
			os.Exit(2)
		}
		if err := executor.CopyToolchain("/", os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	out := map[string]any{"args": os.Args[1:], "uid": os.Getuid(), "gid": os.Getgid(), "stamp": stamp}
	if passwd, err := os.ReadFile("/etc/passwd"); err == nil {
		out["passwd"] = string(passwd)
		out["passwd_entry"] = executor.HasPasswdEntry(passwd, os.Getuid())
	}
	// A command line of the image itself, run by the image's shell as the job would run it.
	if line := os.Getenv("PROBE_SHELL"); line != "" {
		output, err := exec.Command("sh", "-c", line).CombinedOutput() //nolint:gosec // G204: the test's own command
		out["exec_output"] = string(output)
		out["exec_failed"] = err != nil
	}
	out["passwd_writable"] = os.WriteFile("/etc/passwd", []byte("x"), 0o600) == nil
	if status, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			for _, k := range []string{"CapEff", "NoNewPrivs", "Seccomp"} {
				if v, ok := strings.CutPrefix(line, k+":"); ok {
					out[k] = strings.TrimSpace(v)
				}
			}
		}
	}
	out["root_writable"] = os.WriteFile("/probe-write", []byte("x"), 0o600) == nil
	out["tmp_writable"] = os.WriteFile("/tmp/probe-write", []byte("x"), 0o600) == nil
	if dir := os.Getenv("STACKWEAVER_CACHE_DIR"); dir != "" {
		out["cache_dir"] = dir
		var files []string
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				rel, _ := filepath.Rel(dir, path)
				files = append(files, rel)
			}
			return nil
		})
		out["cache_files"] = files
		out["cache_writable"] = os.WriteFile(filepath.Join(dir, "probe-write"), []byte("x"), 0o600) == nil
	}
	_, sockErr := os.Stat("/var/run/docker.sock")
	out["docker_socket"] = sockErr == nil
	reach := map[string]bool{}
	for _, addr := range strings.Split(os.Getenv("PROBE_DIAL"), ",") {
		if addr == "" {
			continue
		}
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		reach[addr] = err == nil
		if c != nil {
			_ = c.Close()
		}
	}
	out["reach"] = reach
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		env = append(env, name)
	}
	out["env"] = env
	data, _ := json.Marshal(out)
	fmt.Println(string(data))
	if s := os.Getenv("PROBE_SLEEP"); s != "" {
		d, _ := time.ParseDuration(s)
		time.Sleep(d)
	}
	if os.Getenv("PROBE_EXIT") != "" {
		os.Exit(7)
	}
}
