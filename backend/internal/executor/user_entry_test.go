// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A run image's passwd file gets one line for the job's uid when it has no record for it, and is
// otherwise kept byte for byte: OpenSSH refuses to start for a uid without one. A record is what the
// C library takes as one: seven fields, the third a number.
func TestPasswdWithUser(t *testing.T) {
	const entry = "stackweaver:x:1001:1001:Stackweaver job:/tmp:/bin/sh\n"
	for _, tc := range []struct {
		name, passwd, want string
	}{
		{"no entry", "root:x:0:0:root:/root:/bin/bash\n", "root:x:0:0:root:/root:/bin/bash\n" + entry},
		{"no final newline", "root:x:0:0:root:/root:/bin/bash", "root:x:0:0:root:/root:/bin/bash\n" + entry},
		{"no file", "", entry},
		{"an entry of its own", "root:x:0:0::/root:/bin/sh\napp:x:1001:0::/home/app:/bin/bash\n", "root:x:0:0::/root:/bin/sh\napp:x:1001:0::/home/app:/bin/bash\n"},
		{"an entry with leading zeros", "app:x:01001:0::/home/app:/bin/bash\n", "app:x:01001:0::/home/app:/bin/bash\n"},
		{"an entry with a carriage return", "app:x:1001:0::/home/app:/bin/bash\r\n", "app:x:1001:0::/home/app:/bin/bash\r\n"},
		{"another uid that starts alike", "app:x:10010:0::/home/app:/bin/bash\n", "app:x:10010:0::/home/app:/bin/bash\n" + entry},
		{"a row too short to be a record", "app:x:1001\napp:x:1001:0::/home/app\n", "app:x:1001\napp:x:1001:0::/home/app\n" + entry},
		{"a uid that is no number", "app:x:1001x:0::/home/app:/bin/sh\n", "app:x:1001x:0::/home/app:/bin/sh\n" + entry},
		{"the name is taken", "stackweaver:x:1000:1000::/home/stackweaver:/bin/sh\n", "stackweaver:x:1000:1000::/home/stackweaver:/bin/sh\nstackweaver-1001:x:1001:1001:Stackweaver job:/tmp:/bin/sh\n"},
		{
			"both names are taken", "stackweaver:x:1000:1000::/:/bin/sh\nstackweaver-1001:x:1002:1002::/:/bin/sh\n",
			"stackweaver:x:1000:1000::/:/bin/sh\nstackweaver-1001:x:1002:1002::/:/bin/sh\nstackweaver-1002:x:1001:1001:Stackweaver job:/tmp:/bin/sh\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(PasswdWithUser([]byte(tc.passwd), 1001, 1001, "/tmp")); got != tc.want {
				t.Errorf("PasswdWithUser =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// otherUID is a uid this test process does not run as, for a passwd file without its record.
func otherUID() int { return os.Getuid() + 1 }

// WriteUserEntry writes the file a driver mounts over /etc/passwd: the image's own file with this
// process's user in it, readable by all and writable by none. A missing source is an image without a
// passwd file, and a link to a regular file is an image that keeps it elsewhere.
func TestWriteUserEntry(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "passwd"), filepath.Join(dir, "out")
	own := fmt.Sprintf("other:x:%d:0:other:/root:/bin/bash\n", otherUID())
	if err := os.WriteFile(src, []byte(own), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(src, link); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{src, link, filepath.Join(dir, "missing")} {
		if err := WriteUserEntry(source, dst, "/tmp"); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(dst) //nolint:gosec // a path under the test's own directory
		if err != nil {
			t.Fatal(err)
		}
		if !HasPasswdEntry(got, os.Getuid()) || (source != filepath.Join(dir, "missing") && !strings.HasPrefix(string(got), own)) {
			t.Errorf("from %s: want the source's records and one for uid %d, got\n%s", source, os.Getuid(), got)
		}
		info, err := os.Lstat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0o444 {
			t.Errorf("mode = %v, want a regular file every user of the image can read and none can write", info.Mode())
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".user-entry-*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// The source belongs to the image, so only a regular file of a sane size is read: a pipe would block
// the job before it starts, and a device or a huge file would fill its memory.
func TestWriteUserEntryRefusesASourceThatIsNoPasswdFile(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	huge := filepath.Join(dir, "huge")
	if err := os.WriteFile(huge, bytes.Repeat([]byte("x"), maxPasswdSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	fifoLink := filepath.Join(dir, "fifo-link")
	if err := os.Symlink(fifo, fifoLink); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "out")
	for _, source := range []string{fifo, fifoLink, huge, dir, "/dev/zero"} {
		done := make(chan error, 1)
		go func() { done <- WriteUserEntry(source, dst, "/tmp") }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s was read as a passwd file", source)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("reading %s blocked", source)
		}
		if _, err := os.Lstat(dst); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s left something at the destination: %v", source, err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".user-entry-*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// The destination's directory is the image's to write as well. A link there is replaced, never
// written through, and a directory there fails the step and leaves nothing half written.
func TestWriteUserEntryNeverWritesThroughItsDestination(t *testing.T) {
	dir := t.TempDir()
	victim, dst := filepath.Join(dir, "victim"), filepath.Join(dir, "out")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, dst); err != nil {
		t.Fatal(err)
	}
	if err := WriteUserEntry(filepath.Join(dir, "missing"), dst, "/tmp"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "untouched" { //nolint:gosec // the test's own file
		t.Errorf("the file the link pointed at now holds %q", got)
	}
	if info, err := os.Lstat(dst); err != nil || !info.Mode().IsRegular() {
		t.Errorf("the destination is %v (%v), want the written file in the link's place", info, err)
	}

	blocked := filepath.Join(dir, "blocked")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteUserEntry(filepath.Join(dir, "missing"), blocked, "/tmp"); err == nil {
		t.Error("a directory at the destination was accepted")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".user-entry-*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// A placed job whose uid has no passwd record is told so in its output before it starts, because
// what follows is a bare "No user exists for uid" from ssh, and so is one whose passwd file could not
// be checked. A job with a record, and one in the launcher's own process, gets no such line.
func TestPreflightNamesAMissingPasswdEntry(t *testing.T) {
	type sent struct{ path, stream, output string }
	var mu sync.Mutex
	var lines []sent
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var req runnercontract.JobOutputRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		lines = append(lines, sent{r.URL.Path, req.Stream, req.Output})
		mu.Unlock()
	}))
	defer srv.Close()
	t.Setenv(EnvNetworkGuard, "")
	t.Setenv(EnvLimitsReport, "")
	dir := t.TempDir()
	without, with, fifo := filepath.Join(dir, "without"), filepath.Join(dir, "with"), filepath.Join(dir, "fifo")
	if err := os.WriteFile(without, fmt.Appendf(nil, "other:x:%d:0:other:/root:/bin/sh\n", otherUID()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteUserEntry(without, with, PlacedHome); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { passwdFile = "/etc/passwd" })

	for _, tc := range []struct{ job, placed, passwd string }{
		{"job-1", "1", without},
		{"job-2", "1", with},
		{"job-3", "1", filepath.Join(dir, "missing")},
		{"job-4", "", without},
		{"job-5", "1", fifo},
	} {
		t.Setenv(EnvPlaced, tc.placed)
		passwdFile = tc.passwd
		if !NewClient(srv.URL, "token", "runner-1").Preflight(t.Context(), tc.job, "stdout") {
			t.Fatalf("preflight refused %s", tc.job)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	uid := strconv.Itoa(os.Getuid())
	want := map[string]string{"job-1": "has no entry in /etc/passwd", "job-3": "has no entry in /etc/passwd", "job-5": "could not be checked"}
	if len(lines) != len(want) {
		t.Fatalf("job output = %+v, want one line for each of %v", lines, want)
	}
	for _, line := range lines {
		job := ""
		for name := range want {
			if strings.Contains(line.path, name) {
				job = name
			}
		}
		if job == "" || line.stream != "stdout" {
			t.Errorf("line %+v went to no expected job's stdout", line)
			continue
		}
		if !strings.HasPrefix(line.output, "Stackweaver: ") || !strings.Contains(line.output, "uid "+uid) || !strings.Contains(line.output, want[job]) || !strings.Contains(line.output, "OpenSSH") {
			t.Errorf("%s: line %q, want it to name uid %s, %q and OpenSSH", job, line.output, uid, want[job])
		}
	}
}
