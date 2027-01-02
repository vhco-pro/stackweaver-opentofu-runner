// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"strings"
	"testing"
)

// A cloud credential's variables (RunnerAgentHandler.openBuiltInCredentials) reach a play that the real
// ansible-playbook runs, and its secrets are masked when the play prints them. In the Ansible job image this
// runs through make test-ansible-job-image.
func TestCloudCredential_ReachesThePlay(t *testing.T) {
	for cloud, tt := range map[string]struct {
		variables map[string]string
		secrets   []string
	}{
		"AWS": {
			map[string]string{ //nolint:gosec // G101: made-up values
				"AWS_ACCESS_KEY_ID": "ASIAEXAMPLE", "AWS_SECRET_ACCESS_KEY": "aws-secret-4f1c",
				"AWS_SESSION_TOKEN": "aws-token-9d2e", "AWS_SECURITY_TOKEN": "aws-token-9d2e",
			},
			[]string{"aws-secret-4f1c", "aws-token-9d2e"},
		},
		"Azure": {
			map[string]string{
				"AZURE_CLIENT_ID": "11111111-1111-1111-1111-111111111111", "AZURE_TENANT": "22222222-2222-2222-2222-222222222222",
				"AZURE_SECRET": "azure-secret-7b3a", "AZURE_CLOUD_ENVIRONMENT": "AzureUSGovernment",
			},
			[]string{"azure-secret-7b3a"},
		},
	} {
		t.Run(cloud, func(t *testing.T) {
			var tasks strings.Builder
			for name := range tt.variables {
				tasks.WriteString("    - ansible.builtin.debug:\n        msg: \"printed {{ lookup('ansible.builtin.env', '" + name + "') }}\"\n")
			}
			cp, record := customCredentialJob(t, nil, map[string]any{"environment_vars": tt.variables}, nil, nil, tasks.String())
			found := runInjected(t, cp, record)
			for name, want := range tt.variables {
				if found.Env[name] != want {
					t.Errorf("the play has %s=%q, want %q", name, found.Env[name], want)
				}
			}
			output := strings.Join(cp.outputs, "\n")
			if !strings.Contains(output, "printed ") {
				t.Fatalf("the play printed nothing:\n%s", output)
			}
			for _, secret := range tt.secrets {
				if strings.Contains(output, secret) {
					t.Errorf("the job's output shows the secret %s", secret)
				}
			}
		})
	}
}
