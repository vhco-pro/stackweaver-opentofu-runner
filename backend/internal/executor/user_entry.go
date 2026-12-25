// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// A job in a run image runs as a uid the image may know nothing about: the driver replaces the
// image's entrypoint, which is where an execution environment adds its uid to /etc/passwd, and the
// root filesystem is read-only. OpenSSH refuses to start for a uid it cannot resolve, so every SSH
// host is unreachable. WriteUserEntry writes the image's passwd file with the job's user in it, for
// a driver to run inside the run image before the job and to mount read-only over /etc/passwd.
//
// Both the file read here and the directory written to belong to an image the platform does not
// control, so neither is trusted: the read is bounded and takes a regular file only, and the write
// never follows what is at its destination.

// PlacedHome is the home directory a driver gives a job in a container or pod.
const PlacedHome = "/tmp"

// userEntryName is the name the job's uid gets when the image has none for it.
const userEntryName = "stackweaver"

// maxPasswdSize bounds what is read of an image's passwd file. A real one is a few kilobytes.
const maxPasswdSize = 1 << 20

// errNoPasswdFile is an image without a passwd file.
var errNoPasswdFile = errors.New("no passwd file")

// readPasswd reads the passwd file at path: a regular file of at most maxPasswdSize. A link is
// followed, since some images keep the file elsewhere, but what it leads to must be a regular file
// too: a pipe or a device could block the job or fill its memory. The open does not block.
func readPasswd(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: the image's own passwd file, checked below
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNoPasswdFile
	}
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	passwd, err := io.ReadAll(io.LimitReader(f, maxPasswdSize+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if len(passwd) > maxPasswdSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxPasswdSize)
	}
	return passwd, nil
}

// passwdRecords calls yield with the name and the uid of every record of passwd: a line of seven
// fields whose third is a number, which is what the C library takes as one.
func passwdRecords(passwd []byte, yield func(name string, uid uint64)) {
	for line := range strings.SplitSeq(string(passwd), "\n") {
		fields := strings.Split(strings.TrimSuffix(line, "\r"), ":")
		if len(fields) != 7 {
			continue
		}
		if uid, err := strconv.ParseUint(fields[2], 10, 32); err == nil {
			yield(fields[0], uid)
		}
	}
}

// HasPasswdEntry reports whether passwd has a record for uid.
func HasPasswdEntry(passwd []byte, uid int) bool {
	found := false
	passwdRecords(passwd, func(_ string, recorded uint64) {
		found = found || uid >= 0 && recorded == uint64(uid)
	})
	return found
}

// PasswdWithUser is passwd with a record for uid: unchanged when it has one, and otherwise with one
// line added, whose home is the job's and whose shell is one every image with a shell has. Nothing
// of the image's file goes into that line.
func PasswdWithUser(passwd []byte, uid, gid int, home string) []byte {
	if HasPasswdEntry(passwd, uid) {
		return passwd
	}
	taken := map[string]bool{}
	passwdRecords(passwd, func(name string, _ uint64) { taken[name] = true })
	name := userEntryName
	for n := uid; taken[name]; n++ {
		name = userEntryName + "-" + strconv.Itoa(n)
	}
	out := bytes.Clone(passwd)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return fmt.Appendf(out, "%s:x:%d:%d:Stackweaver job:%s:/bin/sh\n", name, uid, gid, home)
}

// WriteUserEntry writes to dst the passwd file at src with a record for this process's user, whose
// home is home. A missing src is an image without a passwd file. Every user may read dst and none
// may write it, as with the file it stands in for. The file is written beside dst under a name of
// its own and renamed into place, so a failed write leaves no part of it at dst and whatever is at
// dst, a link included, is replaced and never written through.
func WriteUserEntry(src, dst, home string) (err error) {
	passwd, err := readPasswd(src)
	if err != nil && !errors.Is(err, errNoPasswdFile) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(dst), ".user-entry-*")
	if err != nil {
		return fmt.Errorf("writing %s: %w", dst, err)
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	// The mode is set on the open file: the job may run under another gid than this step.
	if err = f.Chmod(0o444); err != nil {
		return fmt.Errorf("making %s readable: %w", dst, err)
	}
	if _, err = f.Write(PasswdWithUser(passwd, os.Getuid(), os.Getgid(), home)); err != nil {
		return fmt.Errorf("writing %s: %w", dst, err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("writing %s: %w", dst, err)
	}
	if err = os.Rename(f.Name(), dst); err != nil {
		return fmt.Errorf("writing %s: %w", dst, err)
	}
	return nil
}

// passwdFile is a variable so that a test can stand in for the image's file.
var passwdFile = "/etc/passwd"

// missingUserEntry is what a placed job is told when its uid has no passwd record, or when the file
// could not be checked; "" when it has one, or when the job runs in the launcher's own process, as
// the launcher's user. The job is not refused: one that connects another way than SSH works without
// the record, and the file is not the only place a C library can resolve a uid from.
func missingUserEntry() string {
	if os.Getenv(EnvPlaced) != "1" {
		return ""
	}
	uid := os.Getuid()
	const consequence = "OpenSSH refuses to start for a uid it cannot resolve (\"No user exists for uid %d\"), which fails SSH connections to hosts and module sources fetched over SSH; work that connects another way is not affected."
	passwd, err := readPasswd(passwdFile)
	switch {
	case err != nil && !errors.Is(err, errNoPasswdFile):
		return fmt.Sprintf("whether uid %d, which this job runs as, has an entry in /etc/passwd of its image could not be checked: %v. "+consequence, uid, err, uid)
	case HasPasswdEntry(passwd, uid):
		return ""
	}
	return fmt.Sprintf("uid %d, which this job runs as, has no entry in /etc/passwd of its image. "+consequence, uid, uid)
}
