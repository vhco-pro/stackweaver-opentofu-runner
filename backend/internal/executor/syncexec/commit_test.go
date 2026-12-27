// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"unicode/utf8"
)

// cleanGitEnv is the process environment without any GIT_ variable, so a test run from a git hook
// (which sets GIT_DIR and GIT_INDEX_FILE) works on its own repository, not the hook's.
func cleanGitEnv(dir string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			env = append(env, kv)
		}
	}
	return append(env, "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
}

func commitRepo(t *testing.T, subject, author string) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...) //nolint:gosec,noctx // G204: the test runs git on its own repository
		cmd.Dir = dir
		cmd.Env = append(cleanGitEnv(dir), "GIT_AUTHOR_NAME="+author, "GIT_AUTHOR_EMAIL=author@example.com",
			"GIT_COMMITTER_NAME=c", "GIT_COMMITTER_EMAIL=c@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q", "-b", "main")
	if err := os.WriteFile(dir+"/site.yml", []byte("- hosts: all\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "site.yml")
	run("commit", "-q", "-m", subject+"\n\nThe body is not the subject.")
	return dir
}

func TestDescribeCommitReadsSubjectAndAuthorName(t *testing.T) {
	dir := commitRepo(t, "Pin the kernel to 6.8", "Ada Lovelace")
	subject, author, err := describeCommit(t.Context(), dir, cleanGitEnv(dir), nil)
	if err != nil {
		t.Fatal(err)
	}
	if subject != "Pin the kernel to 6.8" {
		t.Errorf("subject = %q", subject)
	}
	if author != "Ada Lovelace" {
		t.Errorf("author = %q, want the name only", author)
	}
	if strings.Contains(subject+author, "@") {
		t.Errorf("an email leaked into %q / %q", subject, author)
	}
}

func TestCleanCommitTextStripsControlsAndCuts(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
		limit          int
	}{
		{"controls", "  fix\x1b[31m red\x07 \t ", "fix[31m red", 500},
		{"newline", "first\nsecond", "firstsecond", 500},
		{"cut by runes", strings.Repeat("é", 600), strings.Repeat("é", 500), 500},
		{"author cut", strings.Repeat("a", 300), strings.Repeat("a", 255), 255},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := cleanCommitText(tc.in, tc.limit, nil)
			if got != tc.want {
				t.Errorf("cleanCommitText(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if !utf8.ValidString(got) {
				t.Errorf("the result is not valid UTF-8")
			}
		})
	}
}
