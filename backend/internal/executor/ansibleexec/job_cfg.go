// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// playCfg is the ansible.cfg a play runs with.
type playCfg struct {
	path string
	// repository is the file's path in the repository, empty when it is not the repository's.
	repository string
	// level is whose stored file applies to the job, empty for none. The play runs with it when the
	// repository has none of its own.
	level string
}

// selectPlayCfg decides which file configures the play. The repository's own does, untouched and
// where it is, as in AWX. The organization's or project's stored file, which goes to storedPath,
// configures a job without one.
func selectPlayCfg(arts *runnercontract.AnsibleArtifacts, repoDir, playbookDir, storedPath string) (playCfg, error) {
	cfg := playCfg{level: arts.AnsibleCfgLevel}
	if path := repositoryAnsibleCfg(repoDir, playbookDir); path != "" {
		rel, err := filepath.Rel(repoDir, path)
		if err != nil {
			return cfg, fmt.Errorf("locating the repository's ansible.cfg: %w", err)
		}
		cfg.path, cfg.repository = path, filepath.ToSlash(rel)
		return cfg, nil
	}
	// Without a stored file this names one that does not exist, so that no ANSIBLE_CONFIG of the
	// launcher's applies instead.
	cfg.path = storedPath
	if cfg.level != "" {
		if err := os.WriteFile(storedPath, []byte(arts.AnsibleCfg), 0o600); err != nil {
			return cfg, fmt.Errorf("writing ansible.cfg: %w", err)
		}
	}
	return cfg, nil
}

// message says in the job's output which file configures the play.
func (c playCfg) message(hasRepository bool) string {
	switch {
	case c.repository != "" && c.level != "":
		return "ansible.cfg: the repository's " + c.repository + "\nThe " + c.level + "'s stored ansible.cfg is not applied to this play, because the repository has its own.\n"
	case c.repository != "":
		return "ansible.cfg: the repository's " + c.repository + "\n"
	case c.level != "" && hasRepository:
		return "ansible.cfg: the " + c.level + "'s stored file (the repository has none)\n"
	case c.level != "":
		return "ansible.cfg: the " + c.level + "'s stored file (no repository)\n"
	default:
		return "ansible.cfg: none\n"
	}
}

// unreadable is the failure of a job whose configuration Ansible cannot read.
func (c playCfg) unreadable() string {
	owner := "image's"
	if c.repository != "" {
		owner = "repository's"
	} else if c.level != "" {
		owner = c.level + "'s"
	}
	return "Ansible cannot read the " + owner + " ansible.cfg. Check it with `ansible-config dump`."
}

// ansibleCfgEvent is a line of the job's output about its ansible.cfg.
func ansibleCfgEvent(stdout string) Event {
	return Event{Event: "ansible_cfg", Task: "Ansible configuration", Stdout: stdout}
}

// errCfgUnreadable is an ansible.cfg Ansible cannot read. It carries nothing of Ansible's own
// message, which can quote a line of the file.
var errCfgUnreadable = errors.New("ansible-config cannot read the configuration")

// cfgSettings is what the executor needs to know of the ansible.cfg a play runs with.
type cfgSettings struct {
	// hostKeyChecking is whether the ssh plugin checks host keys with the file's settings alone, and
	// hostKeyCheckingSet whether the file says so, either way.
	hostKeyChecking, hostKeyCheckingSet bool
	// remoteUserSet is whether the file, or a variable the launcher passes on, names a login user.
	remoteUserSet bool
	// ssh are the ssh connection plugin's settings the file sets, by the plugin's names.
	ssh []string
}

// overridden names the file's SSH settings a play runs without, given that they are overridden.
func (s cfgSettings) overridden() []string {
	return slices.DeleteFunc(slices.Clone(s.ssh), func(name string) bool {
		return name != "ssh_args" && !slices.ContainsFunc(boundSSHSettings, func(b boundSSHSetting) bool { return b.option == name })
	})
}

// overrideMessage says in the job's output which of the file's SSH settings the play runs without,
// or is empty when it runs with all of them.
func overrideMessage(file cfgSettings, forced, callback bool) string {
	names := file.overridden()
	reason := "a provisioning callback binds this job to the host that called"
	switch {
	case forced:
		reason = "this launcher enforces host key checking"
		if file.hostKeyCheckingSet && !file.hostKeyChecking {
			names = append([]string{"host_key_checking"}, names...)
		}
	case !callback:
		return ""
	}
	if len(names) == 0 {
		return ""
	}
	return "ansible.cfg settings not used, because " + reason + ": " + strings.Join(names, ", ") + "\n"
}

// cfgSetting is one entry of ansible-config dump.
type cfgSetting struct {
	Name  string          `json:"name"`
	Value json.RawMessage `json:"value"`
}

// probeTimeout bounds each question to ansible-config. A variable so tests can shorten it.
var probeTimeout = time.Minute

// maxProbeOutput is far more than a dump of the settings an ansible.cfg changes.
const maxProbeOutput = 1 << 20

// probePins keep ansible-config to what the image ships. A repository's file can name directories of
// plugins, whose code Ansible runs when it loads one, and a log file that Ansible writes.
var probePins = []string{
	"ANSIBLE_CONNECTION_PLUGINS=/usr/share/ansible/plugins/connection",
	"ANSIBLE_DOC_FRAGMENT_PLUGINS=/usr/share/ansible/plugins/doc_fragments",
	"ANSIBLE_COLLECTIONS_PATH=" + ansibleDefaultPaths["ANSIBLE_COLLECTIONS_PATH"],
	"ANSIBLE_LOG_PATH=" + os.DevNull,
	// The dump also defines every server of a Galaxy server_list. None matters here, and a listed
	// server the job has no credential for must not fail it.
	galaxyServerListVar + "=",
}

// probeCfg asks Ansible what the play's ansible.cfg sets, so that every form Ansible accepts is read
// as Ansible reads it. env is the environment of every stage: it holds no credential, and none of the
// SSH variables the answer decides. Ansible's own directories are scratch, which is removed again, so
// that the install that follows finds nothing of the probes. An error says nothing of the file or of
// the system.
func probeCfg(ctx context.Context, repoDir, scratch string, env []string) (cfgSettings, error) {
	var file cfgSettings
	if err := os.Mkdir(scratch, 0o700); err != nil {
		logger.Errorf("Creating the directory of the ansible.cfg probes: %v", err)
		return file, errors.New("preparing ansible-config failed")
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	env = slices.Concat(env, probePins, []string{"ANSIBLE_HOME=" + scratch, "ANSIBLE_LOCAL_TEMP=" + filepath.Join(scratch, "local")})

	var base []json.RawMessage
	if err := dumpCfg(ctx, repoDir, env, &base); err != nil {
		return file, err
	}
	for _, raw := range base {
		var setting cfgSetting // an entry of another shape, the Galaxy servers, has no name
		if json.Unmarshal(raw, &setting) == nil && setting.Name == "DEFAULT_REMOTE_USER" {
			file.remoteUserSet = !slices.Contains([]string{`""`, "null"}, string(setting.Value))
		}
	}
	// Under its full name, ssh is the plugin of ansible-core whatever the file or a collection offers.
	var connection []map[string][]cfgSetting
	if err := dumpCfg(ctx, repoDir, env, &connection, "--type", "connection", "ansible.builtin.ssh"); err != nil {
		return file, err
	}
	for _, plugins := range connection {
		for _, settings := range plugins {
			for _, setting := range settings {
				file.ssh = append(file.ssh, setting.Name)
				// The plugin's own answer is the one that counts: it reads host_key_checking from
				// [defaults] and from [ssh_connection], and the second wins.
				if setting.Name == "host_key_checking" {
					file.hostKeyChecking, file.hostKeyCheckingSet = string(setting.Value) == "true", true
				}
			}
		}
	}
	return file, nil
}

// probeOutput keeps what a probe prints up to maxProbeOutput and calls exceeded at the first byte more.
// The buffer is not embedded: its ReadFrom would take the output past Write and its limit.
type probeOutput struct {
	kept     bytes.Buffer
	exceeded func()
	over     bool
}

func (o *probeOutput) Write(p []byte) (int, error) {
	if o.over || o.kept.Len()+len(p) > maxProbeOutput {
		o.over = true
		o.exceeded()
		return len(p), nil
	}
	return o.kept.Write(p)
}

// dumpCfg decodes what ansible-config dump prints of the settings that differ from the defaults.
func dumpCfg(ctx context.Context, repoDir string, env []string, into any, args ...string) error {
	probe, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	cmd := executor.AuxiliaryCommand(probe, "ansible-config", append([]string{"dump", "--only-changed", "--format", "json"}, args...)...)
	cmd.Dir = repoDir
	cmd.Env = env
	// What it writes to stderr is dropped: it can quote a line of the file.
	out := &probeOutput{exceeded: cancel}
	cmd.Stdout = out
	err := executor.Run(probe, cmd)
	var exitErr *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case out.over:
		return fmt.Errorf("ansible-config printed more than %d bytes", maxProbeOutput)
	case probe.Err() != nil:
		return fmt.Errorf("ansible-config did not finish within %s", probeTimeout)
	case errors.As(err, &exitErr):
		return errCfgUnreadable
	case err != nil:
		logger.Errorf("Running ansible-config: %v", err)
		return errors.New("ansible-config could not be run")
	}
	if err := json.Unmarshal(out.kept.Bytes(), into); err != nil {
		// The decoder's message can quote the output, which holds the file's values.
		return errors.New("ansible-config printed something other than JSON")
	}
	return nil
}
