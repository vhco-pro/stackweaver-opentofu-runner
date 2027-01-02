// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/jsonexact"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// failOnUnparsedSource is ansible-core's INVENTORY_ANY_UNPARSED_IS_FAILED setting, switched on.
//
// Left at its default, the engine treats a source that no inventory plugin could parse as a
// warning: it exits 0 and prints an empty inventory, which is also exactly what a plugin prints
// after reaching its provider and finding no hosts. A wrong password or an unreachable endpoint
// would then be a successful sync of nothing, and a source with overwrite on would remove every
// host and group it owns (#886). With the setting on, the engine exits non-zero in the first
// case and the two can be told apart by the exit code, with no guessing from the host count.
//
// It is the "any" setting and not INVENTORY_UNPARSED_IS_FAILED (ANSIBLE_INVENTORY_UNPARSED_FAILED):
// that one fails a run only when no source at all was parsed. A source sync passes one source,
// where the two agree, but a constructed inventory build passes each input and its rules file as
// separate sources, and there only the "any" setting notices that one of them was skipped.
const failOnUnparsedSource = "ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED=true"

// enabledInventoryPlugins is Ansible's default list without the script plugin, which runs an
// executable inventory file as a program. auto still finds the plugin a configuration names.
const enabledInventoryPlugins = "ANSIBLE_INVENTORY_ENABLED=host_list,auto,yaml,ini,toml"

// Keep verbose diagnostics off the JSON stream that RunAnsibleInventory decodes.
const verboseToStderr = "ANSIBLE_VERBOSE_TO_STDERR=true"

// An image or a launcher can set a cache for its jobs. A sync reads the source itself and the inventory rules
// refuse every other cache, so for a sync both settings are memory.
const (
	factsInMemory     = "ANSIBLE_CACHE_PLUGIN=memory"
	inventoryInMemory = "ANSIBLE_INVENTORY_CACHE_PLUGIN=memory"
)

// InventoryCommandEnv is the environment for an ansible-inventory run whose output will be
// reconciled into the database: base (ansible.InheritedEnv, never the launcher's whole
// environment) without a pod identity that would replace the credentials' own (ansible.WithoutPodAzureToken),
// then the source credentials, then the executor's settings. os/exec keeps the
// last value of a duplicated key, so neither the launcher nor a credential can override them.
func InventoryCommandEnv(base, credentials []string) []string {
	return slices.Concat(ansible.WithoutPodAzureToken(base, credentials), credentials, []string{enabledInventoryPlugins, verboseToStderr, factsInMemory, inventoryInMemory, failOnUnparsedSource})
}

// inventoryRules keeps the templates of a plugin configuration to data and the plugins from starting
// programs. It is part of the executor and not of the image, so a custom job image has it too.
//
//go:embed inventory_rules.py
var inventoryRules []byte

// rulesEnv writes the rules into dir and returns env with what makes Python load them. Ansible refuses
// the value of ANSIBLE_FORKS, so an image whose Python skips them gets no inventory; the rules put
// the setting back.
func rulesEnv(env []string, dir string) ([]string, error) {
	if err := os.WriteFile(filepath.Join(dir, "sitecustomize.py"), inventoryRules, 0o600); err != nil {
		return nil, fmt.Errorf("writing the inventory rules: %w", err)
	}
	var forks string
	pythonPath := dir
	for _, kv := range env {
		if value, ok := strings.CutPrefix(kv, "ANSIBLE_FORKS="); ok {
			forks = value
		}
		if value, ok := strings.CutPrefix(kv, "PYTHONPATH="); ok {
			pythonPath = dir
			if value != "" {
				pythonPath += string(os.PathListSeparator) + value
			}
		}
	}
	return slices.Concat(env, []string{
		"PYTHONPATH=" + pythonPath,
		"STACKWEAVER_INVENTORY_ORIGINAL_FORKS=" + forks,
		"ANSIBLE_FORKS=the inventory rules were not loaded",
	}), nil
}

// RunAnsibleInventory runs ansible-inventory with args and returns the inventory it printed. The
// engine's stderr is copied to diagnostics while it runs and returned whole, error or not.
//
// An error means there is no inventory to act on: the engine could not be run, exited non-zero
// (the error carries its stderr, which is where a plugin says what went wrong), or printed
// something that is not an inventory. An empty inventory with a nil error is a real answer.
// Whether a source the engine could not parse is an error is decided by env: pass
// InventoryCommandEnv, or the engine's default turns such a source into a warning.
//
// This executor is the one place the engine is run (#885): the API ships no Ansible, and a scan
// in core (TestNoEngineExecOutsideTheExecutor) keeps any other caller from appearing.
func RunAnsibleInventory(ctx context.Context, args, env []string, diagnostics io.Writer) (inventory map[string]any, stderr string, err error) {
	dir, err := os.MkdirTemp("", "inventory-rules-")
	if err != nil {
		return nil, "", fmt.Errorf("creating the directory of the inventory rules: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if env, err = rulesEnv(env, dir); err != nil {
		return nil, "", err
	}
	cmd := executor.AuxiliaryCommand(ctx, "ansible-inventory", args...)
	cmd.Env = env
	// Ansible reads files beside its working directory: a configuration, variables and plugins. A sync
	// has an empty one.
	cmd.Dir = filepath.Join(dir, "work")
	if err := os.Mkdir(cmd.Dir, 0o700); err != nil {
		return nil, "", fmt.Errorf("creating the working directory of ansible-inventory: %w", err)
	}

	var stdout, captured bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = io.MultiWriter(&captured, diagnostics)

	if err := executor.Run(ctx, cmd); err != nil {
		return nil, captured.String(), fmt.Errorf("running ansible-inventory: %w\nstderr: %s", err, captured.String())
	}
	// jsonexact keeps every number's literal, so the transport carries the values the engine
	// printed instead of their float64 approximation (#1274).
	if err := jsonexact.Unmarshal(stdout.Bytes(), &inventory); err != nil {
		return nil, captured.String(), fmt.Errorf("parsing ansible-inventory output: %w", err)
	}
	return inventory, captured.String(), nil
}
