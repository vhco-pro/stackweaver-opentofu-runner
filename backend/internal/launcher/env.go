// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"slices"
	"strconv"
	"strings"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/runenv"
)

// Keep this private startup variable in sync with executor.InvocationFromEnv.
const envCacheRemoteExhausted = "STACKWEAVER_CACHE_REMOTE_EXHAUSTED"

// launcherIdentity are the variables that give the launcher's own process a cloud identity.
var launcherIdentity = []string{
	"AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_SESSION_NAME",
	"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	"AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_AUTHORITY_HOST",
}

// ExecutorInvocation is what a driver hands a placed executor.
type ExecutorInvocation struct {
	ServerURL            string
	JobID                string
	Token                string
	RunType              string
	RunnerID             string
	CacheRemoteExhausted bool
}

// ExecutorEnv is the environment a placed executor starts with (AC1): what every process needs
// from the launcher's own environment (runenv's base list: locale, proxies, CA bundles) and the
// invocation. The launcher's cloud identity stays behind: its variables name token files and
// endpoints of the launcher's own pod, and a job gets its identity from its binding or its
// organization. A name the operator passes through is kept. Nothing else of environ reaches it: the launcher holds its
// registration and runner tokens there, and on an install that has not split them yet, platform
// secrets. PATH is left to the job image: a placed executor runs in its engine's job image, whose
// own PATH finds that engine's tools, and the launcher's is its own image's (one-launcher spec,
// A3).
func ExecutorEnv(environ []string, inv ExecutorInvocation) []string {
	passed := runenv.Passthrough(environ)
	env := slices.DeleteFunc(runenv.Inherit(environ, runenv.Allowlist{}), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return name == "PATH" || name == envCacheRemoteExhausted || slices.Contains(launcherIdentity, name) && !slices.Contains(passed, name)
	})
	// The passthrough list travels with the variables it names: the executor's own allowlist
	// (tofu.RunEnv, ansible.InheritedEnv) reads it to pass them on to the job's tools.
	for _, kv := range environ {
		if strings.HasPrefix(kv, runenv.PassthroughVar+"=") {
			env = append(env, kv)
		}
	}
	env = append(env,
		runnercontract.EnvServer+"="+inv.ServerURL,
		runnercontract.EnvJobID+"="+inv.JobID,
		runnercontract.EnvJobToken+"="+inv.Token,
		runnercontract.EnvRunnerID+"="+inv.RunnerID,
		envCacheRemoteExhausted+"="+strconv.FormatBool(inv.CacheRemoteExhausted),
	)
	if inv.RunType != "" {
		env = append(env, runnercontract.EnvRunType+"="+inv.RunType)
	}
	return env
}
