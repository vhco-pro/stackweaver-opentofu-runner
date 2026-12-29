// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/stretchr/testify/require"
)

func TestExecute_ConfigurationSnapshotFollowsRemoteHEAD(t *testing.T) {
	const token = "tok-default-test"
	url, ca, initial, root := gitServerAtWithProtocol(t, "oauth2", token, true)
	work, bare := filepath.Join(root, "work"), filepath.Join(root, "repo.git")
	gitIn(t, bare, "config", "uploadpack.allowReachableSHA1InWant", "false")
	gitIn(t, bare, "config", "uploadpack.allowAnySHA1InWant", "false")
	gitIn(t, work, "checkout", "-q", "-b", "trunk")
	pushed := commitIn(t, work, "- hosts: pushed\n")
	trunk := commitIn(t, work, "- hosts: trunk\n")
	gitIn(t, work, "push", "-q", bare, "trunk")
	gitIn(t, work, "checkout", "-q", "-b", "develop", initial)
	develop := commitIn(t, work, "- hosts: develop\n")
	gitIn(t, work, "push", "-q", bare, "develop")
	caPEM, err := os.ReadFile(ca) //nolint:gosec // G304: the test server's CA
	require.NoError(t, err)

	for _, tc := range []struct {
		name, remoteHEAD, branch, commit, fetchRef, wantCommit, wantBranch, wantContent string
	}{
		{"manual before default moves", "trunk", "", "", "", trunk, "trunk", "- hosts: trunk\n"},
		{"push before default moves", "trunk", "", pushed, "refs/heads/trunk", pushed, "", "- hosts: pushed\n"},
		{"push after default moves", "develop", "", pushed, "refs/heads/trunk", pushed, "", "- hosts: pushed\n"},
		{"manual after default moves", "develop", "", "", "", develop, "develop", "- hosts: develop\n"},
		{"manual tracking an explicit branch", "develop", "trunk", "", "", trunk, "trunk", "- hosts: trunk\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gitIn(t, bare, "symbolic-ref", "HEAD", "refs/heads/"+tc.remoteHEAD)
			api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
				ContractVersion: runnercontract.Version, JobID: "wi-default", Kind: "configuration_snapshot",
				Clone:  &runnercontract.CloneSource{URL: url, Branch: tc.branch, Commit: tc.commit, FetchRef: tc.fetchRef, Username: "oauth2", Token: token},
				Mirror: &runnercontract.Mirror{CACertificates: string(caPEM)},
			}}
			result := Execute(t.Context(), executor.NewClient(api.serve(t).URL, "job-token", "runner"), "wi-default", Options{WorkRoot: t.TempDir()})
			require.Equal(t, "completed", result.Status, result.ErrorMessage)
			require.Equal(t, tc.wantCommit, api.commit)
			require.Equal(t, tc.wantBranch, api.branch)
			dir := t.TempDir()
			require.NoError(t, executor.ExtractTarGz(bytes.NewReader(api.snapshot), dir))
			data, err := os.ReadFile(filepath.Join(dir, "site.yml")) //nolint:gosec // G304: a file in the test's own directory
			require.NoError(t, err)
			require.Equal(t, tc.wantContent, string(data))
			if tc.fetchRef != "" {
				require.Contains(t, api.output.String(), "fetching refs/heads/trunk with its history")
			}
		})
	}
}
