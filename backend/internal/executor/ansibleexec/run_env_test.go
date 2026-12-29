// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What the executor hands the processes that run user-supplied code (#932). ansible-playbook and
// ansible-galaxy run code a user controls: a playbook's env lookup, a module, a collection's
// install hook. The executor's environment may hold a launcher's or a platform's secrets, so each
// test sets them in this process and asserts none reaches the child. The values are placeholders
// that only have to be recognisable.

package ansibleexec

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// runnerSecrets are variables a runner deployment holds for its own use, plus one a future
// deployment might add, which must stay out of a child without anybody listing it.
var runnerSecrets = map[string]string{
	"DATABASE_PASSWORD":        "placeholder-database-password",
	"REDIS_PASSWORD":           "placeholder-redis-password",
	"STORAGE_SECRET_KEY":       "placeholder-storage-secret",
	"ENCRYPTION_KEY":           "placeholder-encryption-key",
	"ANSIBLE_ENCRYPTION_KEY":   "placeholder-ansible-encryption-key",
	"OIDC_SIGNING_KEY":         "placeholder-signing-key",
	"STACKWEAVER_TOKEN":        "placeholder-agent-token",
	"STACKWEAVER_JOB_TOKEN":    "placeholder-job-token",
	"SOME_FUTURE_PLATFORM_KEY": "placeholder-future-secret",
}

// setRunnerSecrets puts runnerSecrets in this process's environment for the rest of the test.
func setRunnerSecrets(t *testing.T) {
	t.Helper()
	for name, value := range runnerSecrets {
		t.Setenv(name, value)
	}
}

// assertNoRunnerSecrets fails for every runner secret env carries, by name or by value. A nil env
// is what os/exec treats as "inherit this process's environment", so it is checked as that.
func assertNoRunnerSecrets(t *testing.T, site string, env []string) {
	t.Helper()
	if env == nil {
		env = os.Environ()
	}
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		if _, secret := runnerSecrets[name]; secret {
			t.Errorf("%s: the child is handed the runner's %s", site, name)
			continue
		}
		for secretName, secretValue := range runnerSecrets {
			if strings.Contains(value, secretValue) {
				t.Errorf("%s: %s carries the value of the runner's %s", site, name, secretName)
			}
		}
	}
}

func TestGalaxyCommand_LeavesRunnerSecretsBehind(t *testing.T) {
	setRunnerSecrets(t)
	for _, in := range []GalaxyInstall{
		{RepoDir: t.TempDir()},
		{RepoDir: t.TempDir(), Env: []string{"ANSIBLE_CONFIG=/job/ansible.cfg"}}, // pointed at the job's ansible.cfg
	} {
		cmd := in.galaxyCommand(t.Context(), "collection", "install", "-r", "requirements.yml")
		assertNoRunnerSecrets(t, "ansible-galaxy", cmd.Env)
	}
}

func TestGalaxyGitUsesOnlyStandardTransports(t *testing.T) {
	stub := newGalaxyStub(t)
	script := `#!/bin/sh
env > "$(dirname "$0")/git.env"
printf '0123456789abcdef0123456789abcdef01234567\tHEAD\n'
`
	if err := os.WriteFile(filepath.Join(stub.dir, "git"), []byte(script), 0o700); err != nil { //nolint:gosec // executable test fixture
		t.Fatal(err)
	}
	install := GalaxyInstall{
		RepoDir: t.TempDir(),
		Env:     []string{"PATH=" + os.Getenv("PATH"), "HTTPS_PROXY=http://proxy.example.test:3128", "GIT_SSL_CAINFO=/test/ca.pem"},
		AuthEnv: []string{"ANSIBLE_GALAXY_SERVER_HUB_TOKEN=fixture-token"},
	}
	want := "file:git:http:https:ssh"
	cmd := install.galaxyCommand(t.Context(), "collection", "install")
	if got, _ := envValue(cmd.Env, "GIT_ALLOW_PROTOCOL"); got != want {
		t.Errorf("Galaxy install Git transport list = %q, want %q", got, want)
	}
	if _, err := install.lsRemote(t.Context(), "https://git.example.test/collection", ""); err != nil {
		t.Fatal(err)
	}
	git := stub.lines(t, "git.env")
	if got, _ := envValue(git, "GIT_ALLOW_PROTOCOL"); got != want {
		t.Errorf("Git ref lookup transport list = %q, want %q", got, want)
	}
	for _, entry := range install.Env[1:] {
		if !slices.Contains(git, entry) {
			t.Errorf("Git ref lookup lacks %s", entry)
		}
	}
	if _, count := envValue(git, "ANSIBLE_GALAXY_SERVER_HUB_TOKEN"); count != 0 {
		t.Error("Git ref lookup received the Galaxy token")
	}
}

// End to end: the stand-in ansible-playbook plays the user's code and records everything it can
// read.
func TestRunAnsiblePlaybook_UserCodeCannotReadRunnerSecrets(t *testing.T) {
	stubs := newJobStubs(t)
	setRunnerSecrets(t)
	const poolProxy = "http://pool-user:pool-password@pool.example.test:3128" //nolint:gosec // G101: a placeholder credential
	const fallback = "http://deployment.example.test:3128"
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", poolProxy)
	// The playbook comes from its snapshot: the executor never clones (#933, decision 18).
	cp := &fakeControlPlane{
		artifacts: map[string]any{
			"playbook_path":   "site.yml",
			"mirror":          &runnercontract.Mirror{HTTPProxy: fallback, HTTPSProxy: fallback},
			"playbook_source": map[string]any{"mode": "cached", "commit": "0123456789abcdef", "captured_at": "2026-10-11T08:15:00Z", "size_bytes": 1},
		},
		snapshot: testSnapshot(t, map[string]string{"site.yml": "- hosts: all\n"}),
	}

	run := runJob(t, cp, Options{})

	if run.result.Status != "completed" {
		t.Fatalf("result = %+v, want completed", run.result)
	}
	seen := stubs.read(t, "full_env")
	if seen == "" {
		t.Fatal("the stand-in ansible-playbook recorded no environment")
	}
	env := strings.Split(seen, "\n")
	assertNoRunnerSecrets(t, "ansible-playbook", env)
	lower, _ := envValue(env, "https_proxy")
	upper, _ := envValue(env, "HTTPS_PROXY")
	httpProxy, _ := envValue(env, "HTTP_PROXY")
	if lower != poolProxy || upper != "" || httpProxy != fallback {
		t.Error("ansible-playbook did not prefer the pool HTTPS proxy and fall back for HTTP")
	}
}

// The SSH settings of a play follow from what its ansible.cfg sets and whether the operator forces
// host key checking. No value the launcher passes on stands in for one the platform leaves to the
// file, and retry files stay off throughout.
func TestPlayEnv_SSHSettings(t *testing.T) {
	const (
		unchecked = "-o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o ControlMaster=auto -o ControlPersist=60s"
		checked   = "-o ControlMaster=auto -o ControlPersist=60s"
		strict    = "-o StrictHostKeyChecking=yes " + checked
		// controlDir stands for the job's own directory of control sockets.
		controlDir = "<the job's>"
	)
	// bound are the variables that keep a file from choosing how, or to where, ssh connects.
	bound := map[string]string{
		"ANSIBLE_SSH_COMMON_ARGS": "", "ANSIBLE_SSH_EXTRA_ARGS": "", "ANSIBLE_SCP_EXTRA_ARGS": "", "ANSIBLE_SFTP_EXTRA_ARGS": "",
		"ANSIBLE_SSH_EXECUTABLE": "ssh", "ANSIBLE_SCP_EXECUTABLE": "scp", "ANSIBLE_SFTP_EXECUTABLE": "sftp",
		"ANSIBLE_SSH_CONTROL_PATH": "", "ANSIBLE_SSH_CONTROL_PATH_DIR": controlDir,
	}
	// plugins are the variables of the connection plugins that do not run ssh.
	plugins := map[string]string{
		"ANSIBLE_PARAMIKO_HOST_KEY_CHECKING": "true", "ANSIBLE_LIBSSH_HOST_KEY_CHECKING": "true", "ANSIBLE_NETCONF_HOST_KEY_CHECKING": "true",
		"ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD": "false", "ANSIBLE_LIBSSH_HOST_KEY_AUTO_ADD": "false", "ANSIBLE_HOST_KEY_AUTO_ADD": "false",
	}
	with := func(sets ...map[string]string) map[string]string {
		all := map[string]string{"ANSIBLE_RETRY_FILES_ENABLED": "false", "STACKWEAVER_HOST_KEY_POLICY": "optional"}
		for _, set := range sets {
			for name, value := range set {
				all[name] = value
			}
		}
		return all
	}
	forced := with(bound, plugins, map[string]string{"ANSIBLE_HOST_KEY_CHECKING": "true", "ANSIBLE_SSH_HOST_KEY_CHECKING": "true", "ANSIBLE_SSH_ARGS": strict, "STACKWEAVER_HOST_KEY_POLICY": "required"})
	names := []string{"ANSIBLE_HOST_KEY_CHECKING", "ANSIBLE_SSH_HOST_KEY_CHECKING", "ANSIBLE_SSH_ARGS", "ANSIBLE_RETRY_FILES_ENABLED", "STACKWEAVER_HOST_KEY_POLICY"}
	for _, set := range []map[string]string{bound, plugins} {
		names = slices.AppendSeq(names, maps.Keys(set))
	}
	slices.Sort(names)

	checks, args := cfgSettings{hostKeyChecking: true, hostKeyCheckingSet: true}, cfgSettings{ssh: []string{"ssh_args"}}
	both := cfgSettings{hostKeyChecking: true, hostKeyCheckingSet: true, ssh: []string{"ssh_args", "ssh_common_args"}}
	for _, tc := range []struct {
		name             string
		forced, callback bool
		file             cfgSettings
		want             map[string]string
	}{
		{"the file sets neither", false, false, cfgSettings{}, with(map[string]string{"ANSIBLE_HOST_KEY_CHECKING": "false", "ANSIBLE_SSH_ARGS": unchecked})},
		{"the file turns checking on", false, false, checks, with(map[string]string{"ANSIBLE_SSH_ARGS": checked})},
		{"the file sets ssh_args", false, false, args, with(map[string]string{"ANSIBLE_HOST_KEY_CHECKING": "false"})},
		{"the file sets both", false, false, both, with()},
		{"forced, the file sets neither", true, false, cfgSettings{}, forced},
		{"forced, the file turns checking on", true, false, checks, forced},
		{"forced, the file sets ssh_args", true, false, args, forced},
		{"forced, the file sets both", true, false, both, forced},
		{"a callback, the file sets neither", false, true, cfgSettings{}, with(bound, map[string]string{"ANSIBLE_HOST_KEY_CHECKING": "false", "ANSIBLE_SSH_ARGS": unchecked})},
		{"a callback, the file sets ssh_args", false, true, args, with(bound, map[string]string{"ANSIBLE_HOST_KEY_CHECKING": "false", "ANSIBLE_SSH_ARGS": unchecked})},
		{"a callback, the file sets both", false, true, both, with(bound, map[string]string{"ANSIBLE_SSH_ARGS": checked})},
		{"a callback, forced, the file sets both", true, true, both, forced},
	} {
		for _, inherited := range []bool{false, true} {
			name := tc.name
			if inherited {
				name += ", with every variable passed on"
			}
			t.Run(name, func(t *testing.T) {
				t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", "")
				for _, name := range names {
					t.Setenv(name, "")
				}
				if inherited {
					t.Setenv("STACKWEAVER_RUN_ENV_PASSTHROUGH", strings.Join(names, ","))
					for _, name := range names {
						t.Setenv(name, "inherited")
					}
				}
				if tc.forced {
					t.Setenv("ANSIBLE_HOST_KEY_CHECKING", "true")
				}
				arts := &runnercontract.AnsibleArtifacts{JobConfig: &runnercontract.AnsibleJobConfig{ProvisioningCallback: tc.callback}}
				secrets := t.TempDir()
				env, _, msg := playEnv(t.Context(), arts, testStage(t, secrets), "", tc.file)
				if msg != "" {
					t.Fatal(msg)
				}
				for _, name := range names {
					got, n := envValue(env, name)
					want, set := tc.want[name]
					if want == controlDir {
						want = filepath.Join(secrets, "cp")
					}
					if (n > 0) != set || got != want {
						t.Errorf("%s = %q (set %d times), want %q (set: %t)", name, got, n, want, set)
					}
				}
			})
		}
	}
}
