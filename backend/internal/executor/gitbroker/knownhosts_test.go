// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package gitbroker

import (
	"sort"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// published are the host key fingerprints each provider publishes:
// GitHub https://api.github.com/meta (ssh_key_fingerprints), GitLab
// https://docs.gitlab.com/user/gitlab_com/, Bitbucket
// https://support.atlassian.com/bitbucket-cloud/docs/configure-ssh-and-two-step-verification/ and
// Azure DevOps https://learn.microsoft.com/en-us/azure/devops/repos/git/use-ssh-keys-to-authenticate.
var published = map[string][]string{
	"github.com": {
		"SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
		"SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM",
		"SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
	},
	"gitlab.com": {
		"SHA256:HbW3g8zUjNSksFbqTiUWPWg2Bq1x8xdGUrliXFzSnUw",
		"SHA256:eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8",
		"SHA256:ROQFvPThGrW4RuWLoL9tq9I9zJ42fK4XywyRtbOz/EQ",
	},
	"bitbucket.org": {
		"SHA256:FC73VB6C4OQLSCrjEayhMp9UMxS97caD/Yyi2bhW/J0",
		"SHA256:ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM",
		"SHA256:46OSHA1Rmj8E8ERTC6xkNcmGOw9oFxYr0WF6zWW8l1E",
	},
	"ssh.dev.azure.com": {
		"SHA256:ohD8VZEXGWo6Ez8GSEJQ9WpafgLFsOfLOtGGQCQo6Og",
	},
}

// AC-04: the pinned host keys are exactly the published ones, and no other host is pinned.
func TestPinnedKnownHostsMatchPublishedFingerprints(t *testing.T) {
	got := map[string][]string{}
	rest := []byte(PinnedKnownHosts())
	for len(strings.TrimSpace(string(rest))) > 0 {
		_, hosts, key, _, next, err := ssh.ParseKnownHosts(rest)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hosts {
			got[h] = append(got[h], ssh.FingerprintSHA256(key))
		}
		rest = next
	}
	if len(got) != len(published) {
		t.Fatalf("pinned hosts %v, want %d hosts", got, len(published))
	}
	for host, want := range published {
		have := append([]string{}, got[host]...)
		sort.Strings(have)
		w := append([]string{}, want...)
		sort.Strings(w)
		if strings.Join(have, ",") != strings.Join(w, ",") {
			t.Errorf("%s pinned %v, published %v", host, have, w)
		}
	}
}
