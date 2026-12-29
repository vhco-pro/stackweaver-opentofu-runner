// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"strings"
	"testing"
)

// A play that signs in to Azure with a client secret gets no workload identity token of the machine it
// runs on: azure.azcollection would use the token in place of the secret. Any other play keeps it. The
// job's log names the identity.
func TestExecute_PlayAzureIdentity(t *testing.T) {
	const tokenFile, authority = "/var/run/secrets/azure/tokens/azure-identity-token", "https://login.microsoftonline.com/" //nolint:gosec // G101: a test path, not a credential
	for _, tt := range []struct {
		name      string
		variables map[string]string
		keeps     bool
	}{
		{"a client secret", map[string]string{"AZURE_CLIENT_ID": "c", "AZURE_SECRET": "s", "AZURE_TENANT": "t"}, false},
		{"a client without a secret", map[string]string{"AZURE_CLIENT_ID": "c"}, true},
		{"no credential", nil, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("AZURE_FEDERATED_TOKEN_FILE", tokenFile)
			t.Setenv("AZURE_AUTHORITY_HOST", authority)
			stubs := newJobStubs(t)
			cp := nestedPlaybookJob(t, map[string]any{"environment_vars": tt.variables, "azure_identity": `credential "deploy"`}, nil)
			if run := runJob(t, cp, Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v", run.result)
			}
			env := strings.Split(stubs.read(t, "cloud_env"), "\n")
			for name, value := range map[string]string{"AZURE_FEDERATED_TOKEN_FILE": tokenFile, "AZURE_AUTHORITY_HOST": authority} {
				if got, n := envValue(env, name); (n != 0) != tt.keeps || (tt.keeps && got != value) {
					t.Errorf("%s = %q (set %d times), want it kept: %v", name, got, n, tt.keeps)
				}
			}
			said := false
			for _, ev := range cp.recorded() {
				said = said || ev.Event == "workload_identity" && ev.Stdout == "The job signs in to Azure as credential \"deploy\".\n"
			}
			if !said {
				t.Errorf("the job's log does not name its Azure identity: %+v", cp.recorded())
			}
		})
	}
}
