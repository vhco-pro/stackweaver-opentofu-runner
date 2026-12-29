// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/core/services/ansible"
)

const (
	hostKeyCheckingVar    = "ANSIBLE_HOST_KEY_CHECKING"
	sshHostKeyCheckingVar = "ANSIBLE_SSH_HOST_KEY_CHECKING"
	sshArgsVar            = "ANSIBLE_SSH_ARGS"
	retryFilesVar         = "ANSIBLE_RETRY_FILES_ENABLED"
	// hostKeyPolicyVar tells the output callback whether the operator requires host key checking. It is
	// Stackweaver's own, so that no setting of Ansible's stands in for it, and is set either way.
	hostKeyPolicyVar = "STACKWEAVER_HOST_KEY_POLICY"
)

// sshSharing are ssh's arguments for one connection per host and play.
const sshSharing = "-o ControlMaster=auto -o ControlPersist=60s"

// pluginChecking makes the connection plugins that do not run ssh check the host's key and never
// accept an unknown one: network_cli, libssh, netconf, and the paramiko plugin, which an execution
// environment can hold. Each has a variable of its own beside ANSIBLE_HOST_KEY_CHECKING, and a setting
// that adds an unknown key and goes on, which an ansible.cfg could turn on.
var pluginChecking = []string{
	"ANSIBLE_PARAMIKO_HOST_KEY_CHECKING=true",
	"ANSIBLE_LIBSSH_HOST_KEY_CHECKING=true",
	"ANSIBLE_NETCONF_HOST_KEY_CHECKING=true",
	"ANSIBLE_HOST_KEY_AUTO_ADD=false", // network_cli
	"ANSIBLE_LIBSSH_HOST_KEY_AUTO_ADD=false",
	"ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD=false",
}

// decidedVars are the variables the executor alone decides. One it leaves out is left to the job's
// ansible.cfg, so no other source may set it.
var decidedVars = []string{hostKeyCheckingVar, sshHostKeyCheckingVar, sshArgsVar, retryFilesVar}

// noPrompts turn off the password prompts an ansible.cfg can ask for: nobody answers them, and one would
// take the login password from standard input or be used in place of the become password's file.
var noPrompts = []string{"ANSIBLE_ASK_PASS=false", "ANSIBLE_BECOME_ASK_PASS=false", "ANSIBLE_ASK_VAULT_PASS=false"}

// inventoryReading makes the play read its inventory with the one reader for what the platform writes, JSON in
// a .json file, whatever readers an ansible.cfg turns on, and end before any task when it cannot, for example
// because of an integer past Python's digit limit (#1274, D5). The output callback takes both variables out of
// the play's environment before a task runs, so an Ansible that a task starts reads every format as usual.
var inventoryReading = []string{"ANSIBLE_INVENTORY_ENABLED=yaml", "ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED=true"}

// boundSSHSetting is a setting of the ssh connection plugin through which an ansible.cfg could change
// how, or to which host, ssh connects. ssh checks no key on a connection that a control socket already
// holds open, so where the sockets are is one of them.
type boundSSHSetting struct {
	// option is the plugin's name for the setting, variable the one that beats the file.
	option, variable string
	// value is Ansible's own default, except for controlPathDir's.
	value string
}

var boundSSHSettings = []boundSSHSetting{
	{"ssh_common_args", "ANSIBLE_SSH_COMMON_ARGS", ""},
	{"ssh_extra_args", "ANSIBLE_SSH_EXTRA_ARGS", ""},
	{"scp_extra_args", "ANSIBLE_SCP_EXTRA_ARGS", ""},
	{"sftp_extra_args", "ANSIBLE_SFTP_EXTRA_ARGS", ""},
	{"ssh_executable", "ANSIBLE_SSH_EXECUTABLE", "ssh"},
	{"scp_executable", "ANSIBLE_SCP_EXECUTABLE", "scp"},
	{"sftp_executable", "ANSIBLE_SFTP_EXECUTABLE", "sftp"},
	{"control_path", "ANSIBLE_SSH_CONTROL_PATH", ""},
	{controlPathDir, "ANSIBLE_SSH_CONTROL_PATH_DIR", ""},
}

// controlPathDir is the option that names the directory of ssh's control sockets. Its value is a
// directory of the job's own.
const controlPathDir = "control_path_dir"

// hostKeyCheckingForced reports whether the operator set ANSIBLE_HOST_KEY_CHECKING=true on the
// launcher. Job hosts are often ephemeral and have no stable host keys, which is why checking is off
// unless the operator or the job's ansible.cfg turns it on (AUD-116).
func hostKeyCheckingForced() bool {
	return strings.EqualFold(os.Getenv(hostKeyCheckingVar), "true")
}

// inheritedEnv is what ansible.InheritedEnv admits of the executor's environment without the SSH
// variables the executor decides, so that a value passed on from the launcher never stands in for
// one that is left to the job's ansible.cfg.
func inheritedEnv() []string {
	names := slices.Clone(decidedVars)
	for _, setting := range boundSSHSettings {
		names = append(names, setting.variable)
	}
	for _, kv := range pluginChecking {
		name, _, _ := strings.Cut(kv, "=")
		names = append(names, name)
	}
	return withoutVars(ansible.InheritedEnv(), names)
}

// stageEnv builds the environment of every command of a job, so that the probes of its ansible.cfg,
// the Galaxy install with its Git lookups and the play run under one policy. A stage adds only what
// is its own.
type stageEnv struct {
	// tool holds the deployment's mirrors, proxy and CA, the job's home and its ANSIBLE_CONFIG.
	tool []string
	// secretDir is the job's secret directory, callback the name of the output callback and
	// callbackPlugins where Ansible finds it.
	secretDir, callback, callbackPlugins string
}

// newStageEnv writes the output callback into secretDir and returns the job's environment for tool.
func newStageEnv(tool []string, secretDir string) (stageEnv, error) {
	name, plugins, err := writeCallback(secretDir)
	return stageEnv{tool: tool, secretDir: secretDir, callback: name, callbackPlugins: plugins}, err
}

// with returns the environment of a stage whose job variables are own: what inheritedEnv admits of the
// executor's environment, never the whole of it, because a play runs code its author controls; then
// tool, own, and last what the platform decides.
func (e stageEnv) with(own ...string) []string {
	env := slices.Concat(ansible.WithoutPodAzureToken(inheritedEnv(), own), e.tool, own)
	// The job's own home, when it has one, wins over a variable of the job.
	for _, name := range []string{"HOME", "ANSIBLE_HOME"} {
		if v := envLookup(e.tool, name); v != "" {
			env = append(env, name+"="+v)
		}
	}
	// The JSONL callback gives structured events as they happen, which the API parses into host
	// facts, task details and stats. The executor brings it, so every image reports alike (#933, D6).
	policy := "optional"
	if hostKeyCheckingForced() {
		policy = "required"
	}
	env = append(withoutVars(env, append(slices.Clone(decidedVars), hostKeyPolicyVar)),
		hostKeyPolicyVar+"="+policy,
		"ANSIBLE_CALLBACK_PLUGINS="+e.callbackPlugins,
		"ANSIBLE_STDOUT_CALLBACK="+e.callback,
		"ANSIBLE_LOAD_CALLBACK_PLUGINS=true",
		retryFilesVar+"=false",
	)
	return withAnsibleDirs(env, e.secretDir)
}

// withAnsibleDirs returns env with Ansible's home and its temporary directory on the machine it runs
// on. The platform image points its home under the writable /tmp; an execution environment may leave
// both at its user's home on the read-only root filesystem, so the job gets its own unless the image
// or operator set them. The temporary directory on managed hosts (remote_tmp) is not set here: a
// variable would apply to every host and beat the job's ansible.cfg.
func withAnsibleDirs(env []string, secretDir string) []string {
	for name, sub := range map[string]string{"ANSIBLE_HOME": ".ansible", "ANSIBLE_LOCAL_TEMP": ".ansible/local"} {
		if envLookup(env, name) == "" {
			env = append(env, name+"="+filepath.Join(secretDir, sub))
		}
	}
	return env
}

// withoutVars returns env without its assignments of names.
func withoutVars(env, names []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(names, name)
	})
}

// sshEnv is the play's SSH settings, given what its ansible.cfg sets. An environment variable beats
// the file, so a setting the file may choose gets no variable.
//
//   - forced, the operator's switch: the ssh, paramiko and network plugins check the host's key,
//     whatever the file says. The ssh arguments, which Ansible gives to scp and sftp as well, state it, so that it
//     does not rest on a default of ssh. A file that selects another connection plugin is outside it.
//   - callback, a job a provisioning callback started: it is for the host that called, so the file's
//     settings of the ssh plugin, which could name another, do not apply.
//   - forced or callback: ssh's control sockets are under controlDir, which is the job's own, so that
//     no connection of another job is reused.
//   - otherwise the file's own ssh_args and a host_key_checking it turns on apply. While checking is
//     off, ssh neither reads nor writes a known_hosts file.
func sshEnv(file cfgSettings, forced, callback bool, controlDir string) []string {
	var env []string
	checking := forced || file.hostKeyChecking
	switch {
	case forced:
		env = append(env, hostKeyCheckingVar+"=true", sshHostKeyCheckingVar+"=true")
		env = append(env, pluginChecking...)
	case !checking:
		env = append(env, hostKeyCheckingVar+"=false")
	}
	if forced || callback || !slices.Contains(file.ssh, "ssh_args") {
		args := sshSharing
		switch {
		case forced:
			args = "-o StrictHostKeyChecking=yes " + args
		case !checking:
			args = "-o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no " + args
		}
		env = append(env, sshArgsVar+"="+args)
	}
	if forced || callback {
		for _, setting := range boundSSHSettings {
			value := setting.value
			if setting.option == controlPathDir {
				value = controlDir
			}
			env = append(env, setting.variable+"="+value)
		}
	}
	return env
}
