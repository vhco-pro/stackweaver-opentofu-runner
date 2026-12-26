// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"strings"
	"testing"
)

// ansible-playbook receives the subscription the artifacts carry and no other (#1600, AC-08). The
// binding's pod names the client; the API says which subscription belongs to the job's identity, or
// none for a credential without one.
func TestExecute_PlaySubscription(t *testing.T) {
	const (
		podClient        = "bbbbbbbb-0000-4000-8000-0000000000ff"
		credentialClient = "bbbbbbbb-0000-4000-8000-000000000001"
		subscription     = "aaaaaaaa-0000-4000-8000-00000000000b"
	)
	for _, tt := range []struct {
		name                 string
		variables            map[string]string
		client, subscription string
	}{
		{"the binding's", map[string]string{"AZURE_SUBSCRIPTION_ID": subscription}, podClient, subscription},
		{"a credential's", map[string]string{"AZURE_CLIENT_ID": credentialClient, "AZURE_SUBSCRIPTION_ID": subscription}, credentialClient, subscription},
		{"a credential without one", map[string]string{"AZURE_CLIENT_ID": credentialClient}, credentialClient, ""},
		{"a binding without one", nil, podClient, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			unsetEnv(t, "AZURE_SUBSCRIPTION_ID", "AZURE_CLIENT_ID")
			t.Setenv("AZURE_CLIENT_ID", podClient)
			stubs := newJobStubs(t)
			artifacts := map[string]any{}
			if tt.variables != nil {
				artifacts["environment_vars"] = tt.variables
			}
			if run := runJob(t, nestedPlaybookJob(t, artifacts, nil), Options{}); run.result.Status != "completed" {
				t.Fatalf("result = %+v", run.result)
			}
			env := strings.Split(stubs.read(t, "cloud_env"), "\n")
			if got, _ := envValue(env, "AZURE_CLIENT_ID"); got != tt.client {
				t.Errorf("AZURE_CLIENT_ID = %q, want %q", got, tt.client)
			}
			if got, n := envValue(env, "AZURE_SUBSCRIPTION_ID"); got != tt.subscription || (tt.subscription == "" && n != 0) {
				t.Errorf("AZURE_SUBSCRIPTION_ID = %q (set %d times), want %q", got, n, tt.subscription)
			}
		})
	}
}
