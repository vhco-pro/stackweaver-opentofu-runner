// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"slices"
	"strconv"
	"strings"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/runenv"
	"github.com/michielvha/stackweaver/core/security/urlredact"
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
	// Hosted is a hosted launcher, whose proxy credentials are the deployment's and stay with it.
	// A customer pool's launcher hands its proxy to its jobs as set.
	Hosted bool
	// Preparation is a job that runs a command of the repository: it gets what every process needs
	// and nothing the operator passes through or a pod's identity adds.
	Preparation bool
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
	inherit := runenv.Inherit
	if inv.Preparation {
		// Without the list itself, the executor passes nothing on either.
		inherit = runenv.Isolated
		environ = slices.DeleteFunc(slices.Clone(environ), func(kv string) bool {
			return strings.HasPrefix(kv, runenv.PassthroughVar+"=")
		})
	}
	passed := runenv.Passthrough(environ)
	env := slices.DeleteFunc(inherit(environ, runenv.Allowlist{}), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return name == "PATH" || name == envCacheRemoteExhausted || slices.Contains(launcherIdentity, name) && !slices.Contains(passed, name)
	})
	if inv.Hosted {
		env = withoutProxyCredentials(env)
	}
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

// proxyVariables are the variables whose address may carry a proxy credential.
var proxyVariables = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}

// withoutProxyCredentials leaves env's proxy addresses without their credentials, and drops one
// that no address is left of.
func withoutProxyCredentials(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		if slices.Contains(proxyVariables, name) && value != "" {
			if value = urlredact.WithoutCredentials(value); value == "" {
				continue
			}
			kv = name + "=" + value
		}
		out = append(out, kv)
	}
	return out
}
