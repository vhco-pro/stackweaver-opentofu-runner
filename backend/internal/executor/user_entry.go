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

// passwdRecord reads line, without its line ending, as a record of a passwd file: seven fields, a
// name, and a number for a uid, which is what the C library takes as one. A comment and a line
// that hands the lookup to a network service ("+", "-" and what follows) are none, whatever their
// fields hold.
func passwdRecord(line string) (fields []string, uid uint64, ok bool) {
	fields = strings.Split(line, ":")
	if len(fields) != 7 || fields[0] == "" || strings.ContainsAny(fields[0][:1], "#+-") {
		return nil, 0, false
	}
	uid, err := strconv.ParseUint(fields[2], 10, 32)
	return fields, uid, err == nil
}

// passwdRecords calls yield with the name and the uid of every record of passwd.
func passwdRecords(passwd []byte, yield func(name string, uid uint64)) {
	for line := range strings.SplitSeq(string(passwd), "\n") {
		if fields, uid, ok := passwdRecord(strings.TrimSuffix(line, "\r")); ok {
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

// PasswdWithUser is passwd with a record for uid whose home is home. A file that has records for
// uid keeps them, each with home as its home and its six other fields as the image has them: the
// home of a placed job is the one its driver gives it, which under a read-only root is the one it
// can write, and tools that take the home from the password database and not from HOME, as Ansible
// does for a task that runs on the job itself, then find it. Every other line stays byte for byte.
// A file without a record gets one line added, whose shell is one every image with a shell has;
// nothing of the image's file goes into that line.
func PasswdWithUser(passwd []byte, uid, gid int, home string) []byte {
	if HasPasswdEntry(passwd, uid) {
		return passwdWithHome(passwd, uid, home)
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

// passwdWithHome is passwd with home as the home of every record of uid.
func passwdWithHome(passwd []byte, uid int, home string) []byte {
	lines := strings.SplitAfter(string(passwd), "\n")
	for i, line := range lines {
		record := strings.TrimRight(line, "\r\n")
		fields, recorded, ok := passwdRecord(record)
		if !ok || uid < 0 || recorded != uint64(uid) {
			continue
		}
		fields[5] = home
		lines[i] = strings.Join(fields, ":") + line[len(record):]
	}
	return []byte(strings.Join(lines, ""))
}

// imageFileUnused is the first line of a passwd file that holds the job's record only, because the
// image's own file could not be used. A C library reads it as a comment.
const imageFileUnused = "# Written by Stackweaver for this job: the image's own passwd file could not be read."

// WriteUserEntry writes to dst the passwd file at src with a record for this process's user, whose
// home is home. A missing src is an image without a passwd file. A src that cannot be used, because
// it is no regular file or is too large, does not stop the step either: the file then holds the
// job's record alone, under imageFileUnused, which the job's output reports (missingUserEntry). So
// the step fails only when dst cannot be written, and a job is not kept from starting by a passwd
// file it may never read.
//
// Every user may read dst and none may write it, as with the file it stands in for. The file is
// written beside dst under a name of its own and renamed into place, so a failed write leaves no
// part of it at dst and whatever is at dst, a link included, is replaced and never written through.
func WriteUserEntry(src, dst, home string) (err error) {
	passwd, err := readPasswd(src)
	if err != nil && !errors.Is(err, errNoPasswdFile) {
		passwd = []byte(imageFileUnused + "\n")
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

// HasOwnUserEntry reports whether this process's user has a record in /etc/passwd. A file that cannot
// be read has none.
func HasOwnUserEntry() bool {
	passwd, err := readPasswd(passwdFile)
	return err == nil && HasPasswdEntry(passwd, os.Getuid())
}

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
	case HasPasswdEntry(passwd, uid) && bytes.HasPrefix(passwd, []byte(imageFileUnused+"\n")):
		return fmt.Sprintf("/etc/passwd of this job's image could not be read, so uid %d, which this job runs as, has a passwd file with only its own entry. OpenSSH starts; what looks up another user of the image by name does not find it.", uid)
	case HasPasswdEntry(passwd, uid):
		return ""
	}
	return fmt.Sprintf("uid %d, which this job runs as, has no entry in /etc/passwd of its image. "+consequence, uid, uid)
}
