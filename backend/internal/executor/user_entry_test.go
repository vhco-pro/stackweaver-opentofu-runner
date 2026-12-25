// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"bytes"
	"encoding/json"
	"fmt"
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

// A run image's passwd file gets one line for the job's uid when it has no record for it: OpenSSH
// refuses to start for a uid without one. A record it has is kept, with the job's home as its home.
// A record is what the C library takes as one: seven fields, the third a number.
func TestPasswdWithUser(t *testing.T) {
	const entry = "stackweaver:x:1001:1001:Stackweaver job:/tmp:/bin/sh\n"
	for _, tc := range []struct {
		name, passwd, want string
	}{
		{"no entry", "root:x:0:0:root:/root:/bin/bash\n", "root:x:0:0:root:/root:/bin/bash\n" + entry},
		{"no final newline", "root:x:0:0:root:/root:/bin/bash", "root:x:0:0:root:/root:/bin/bash\n" + entry},
		{"no file", "", entry},
		{"an entry of its own", "root:x:0:0::/root:/bin/sh\napp:x:1001:0::/home/app:/bin/bash\n", "root:x:0:0::/root:/bin/sh\napp:x:1001:0::/tmp:/bin/bash\n"},
		{"an entry with leading zeros", "app:x:01001:0::/home/app:/bin/bash\n", "app:x:01001:0::/tmp:/bin/bash\n"},
		{"an entry with a carriage return", "app:x:1001:0::/home/app:/bin/bash\r\n", "app:x:1001:0::/tmp:/bin/bash\r\n"},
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
// the job before it starts, and a device or a huge file would fill its memory. The step still
// leaves a file the job can use: the job's own record, under a line that says the image's file was
// not used, which the job's output then reports. A job that needs no SSH is not stopped by a file
// it never reads.
func TestWriteUserEntryLeavesAUsableFileForASourceThatIsNoPasswdFile(t *testing.T) {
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
	want := fmt.Sprintf("%s\nstackweaver:x:%d:%d:Stackweaver job:/tmp:/bin/sh\n", imageFileUnused, os.Getuid(), os.Getgid())
	for _, source := range []string{fifo, fifoLink, huge, dir, "/dev/zero"} {
		_ = os.Remove(dst)
		done := make(chan error, 1)
		go func() { done <- WriteUserEntry(source, dst, "/tmp") }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s: WriteUserEntry = %v, want a file with the job's own record", source, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("reading %s blocked", source)
		}
		got, err := os.ReadFile(dst) //nolint:gosec // a path under the test's own directory
		if err != nil || string(got) != want {
			t.Errorf("%s: wrote %q (%v), want %q", source, got, err, want)
		}
		if !HasPasswdEntry(got, os.Getuid()) {
			t.Errorf("%s: the file has no record for uid %d", source, os.Getuid())
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".user-entry-*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// A record is a line the C library reads as one. A comment and a line that hands the lookup to a
// network service (NIS) are not, whatever their fields say: they are never the job's record, never
// take a name, and are never rewritten.
func TestPasswdRecordsAreOnlyWhatTheLibraryReadsAsOne(t *testing.T) {
	const other = "#app:x:1001:0::/home/app:/bin/sh\n+app:x:1001:0::/home/app:/bin/sh\n-app:x:1001:0::/home/app:/bin/sh\n:x:1001:0::/home/app:/bin/sh\n+::::::\n"
	if HasPasswdEntry([]byte(other), 1001) {
		t.Error("a comment, a NIS line or a line without a name counts as the record of uid 1001")
	}
	want := other + "stackweaver:x:1001:1001:Stackweaver job:/tmp:/bin/sh\n"
	if got := string(PasswdWithUser([]byte(other), 1001, 1001, "/tmp")); got != want {
		t.Errorf("PasswdWithUser =\n%s\nwant\n%s", got, want)
	}
	withRecord := other + "app:x:1001:0::/home/app:/bin/sh\n"
	if got, want := string(PasswdWithUser([]byte(withRecord), 1001, 1001, "/tmp")), other+"app:x:1001:0::/tmp:/bin/sh\n"; got != want {
		t.Errorf("PasswdWithUser =\n%s\nwant\n%s", got, want)
	}
	// A name such a line seems to hold is free.
	taken := "#stackweaver:x:5:5::/:/bin/sh\n"
	if got, want := string(PasswdWithUser([]byte(taken), 1001, 1001, "/tmp")), taken+"stackweaver:x:1001:1001:Stackweaver job:/tmp:/bin/sh\n"; got != want {
		t.Errorf("PasswdWithUser =\n%s\nwant\n%s", got, want)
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
	// What the step leaves when the image's own file cannot be used.
	minimal := filepath.Join(dir, "minimal")
	if err := WriteUserEntry(fifo, minimal, PlacedHome); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { passwdFile = "/etc/passwd" })

	for _, tc := range []struct{ job, placed, passwd string }{
		{"job-1", "1", without},
		{"job-2", "1", with},
		{"job-3", "1", filepath.Join(dir, "missing")},
		{"job-4", "", without},
		{"job-5", "1", fifo},
		{"job-6", "1", minimal},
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
	want := map[string]string{"job-1": "has no entry in /etc/passwd", "job-3": "has no entry in /etc/passwd", "job-5": "could not be checked", "job-6": "only its own entry"}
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

// A job's home is the one its driver gives it, also where the image has a record for its uid with
// another home: Ansible takes the home of a task that runs on the job itself from the password
// database and not from HOME, and under a read-only root the image's home cannot be written. The
// home of every record of the job's uid becomes the given one. Its other six fields stay as the
// image has them, and so does every other line, byte for byte.
func TestPasswdWithUser_GivesAnExistingRecordTheJobsHome(t *testing.T) {
	for name, tc := range map[string]struct{ passwd, want string }{
		"a record with another home": {
			"root:x:0:0:root:/root:/bin/bash\nrunner:x:1000:0:The EE user,,,:/home/runner:/bin/bash\n",
			"root:x:0:0:root:/root:/bin/bash\nrunner:x:1000:0:The EE user,,,:/tmp:/bin/bash\n",
		},
		"two records of the uid": {
			"runner:x:1000:0::/home/runner:/bin/bash\nalias:x:1000:100:second:/var/empty:/sbin/nologin\n",
			"runner:x:1000:0::/tmp:/bin/bash\nalias:x:1000:100:second:/tmp:/sbin/nologin\n",
		},
		"another uid with the same name prefix and the same digits": {
			"runner2:x:10001:0::/home/runner2:/bin/sh\nrunner:x:1000:0::/home/runner:/bin/sh\nother:x:100:1000::/home/1000:/bin/sh\n",
			"runner2:x:10001:0::/home/runner2:/bin/sh\nrunner:x:1000:0::/tmp:/bin/sh\nother:x:100:1000::/home/1000:/bin/sh\n",
		},
		"no final newline": {
			"root:x:0:0:root:/root:/bin/bash\nrunner:x:1000:0::/home/runner:/bin/bash",
			"root:x:0:0:root:/root:/bin/bash\nrunner:x:1000:0::/tmp:/bin/bash",
		},
		"CRLF line endings": {
			"root:x:0:0:root:/root:/bin/bash\r\nrunner:x:1000:0::/home/runner:/bin/bash\r\n",
			"root:x:0:0:root:/root:/bin/bash\r\nrunner:x:1000:0::/tmp:/bin/bash\r\n",
		},
		"lines that are no records": {
			"# runner:x:1000\n\nrunner:x:1000:0:/home/runner\n+::::::\nrunner:x:1000:0::/home/runner:/bin/bash\n1000:x:abc:0::/home/x:/bin/sh\n",
			"# runner:x:1000\n\nrunner:x:1000:0:/home/runner\n+::::::\nrunner:x:1000:0::/tmp:/bin/bash\n1000:x:abc:0::/home/x:/bin/sh\n",
		},
		"the home it already has": {
			"runner:x:1000:0::/tmp:/bin/bash\n",
			"runner:x:1000:0::/tmp:/bin/bash\n",
		},
		"an empty home": {
			"runner:x:1000:0:::/bin/bash\n",
			"runner:x:1000:0::/tmp:/bin/bash\n",
		},
	} {
		if got := string(PasswdWithUser([]byte(tc.passwd), 1000, 1000, "/tmp")); got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, tc.want)
		}
	}
}

// The file a driver mounts carries the home too: WriteUserEntry writes what PasswdWithUser gives.
func TestWriteUserEntry_GivesAnExistingRecordTheJobsHome(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "passwd"), filepath.Join(dir, "out")
	record := fmt.Sprintf("me:x:%d:%d:The image's user:/home/me:/bin/bash\n", os.Getuid(), os.Getgid())
	// Another user's record, also when the test itself runs as root.
	unrelated := fmt.Sprintf("other:x:%d:0:other:/home/other:/bin/bash\n", otherUID())
	if err := os.WriteFile(src, []byte(unrelated+record), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteUserEntry(src, dst, PlacedHome); err != nil {
		t.Fatalf("WriteUserEntry: %v", err)
	}
	got, err := os.ReadFile(dst) //nolint:gosec // G304: the file this test just wrote
	if err != nil {
		t.Fatal(err)
	}
	want := unrelated + strings.Replace(record, "/home/me", PlacedHome, 1)
	if string(got) != want {
		t.Errorf("wrote %q, want %q", got, want)
	}
}
