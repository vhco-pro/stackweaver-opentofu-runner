// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/michielvha/stackweaver/core/tofu"
)

const (
	managedStateFile     = "terraform.tfstate"
	managedWorkspaceDir  = "terraform.tfstate.d"
	managedEmergencyFile = "errored.tfstate"
)

func prepareManagedTofuDirectory(root, dir string) (string, error) {
	rootPath, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolving the run directory: %w", err)
	}
	dirPath, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("resolving the OpenTofu working directory: %w", err)
	}
	relative, err := filepath.Rel(root, dir)
	if err != nil || !filepath.IsLocal(relative) || dirPath != filepath.Join(rootPath, relative) {
		return "", errors.New("the OpenTofu working directory escapes its assigned location")
	}
	for _, file := range []string{managedStateFile, managedStateFile + ".backup", managedEmergencyFile} {
		if _, err := os.Lstat(filepath.Join(dir, file)); !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("configuration contains a reserved state path %s", file)
		}
	}
	if err := replaceRemoteBackend(dir); err != nil {
		return "", err
	}
	backend, err := os.CreateTemp(dir, "stackweaver-backend-*.tf")
	if err != nil {
		return "", fmt.Errorf("creating the managed local backend: %w", err)
	}
	_, writeErr := io.WriteString(backend, "terraform {\n  backend \"local\" {}\n}\n")
	if err := errors.Join(writeErr, backend.Close()); err != nil {
		return "", fmt.Errorf("writing the managed local backend: %w", err)
	}
	dataDir, err := os.MkdirTemp(rootPath, ".opentofu-data-")
	if err != nil {
		return "", fmt.Errorf("allocating the private OpenTofu data directory: %w", err)
	}
	return dataDir, nil
}

func verifyInitializedBackend(dataDir string) error {
	const maxBackendBytes = 1 << 20
	path := filepath.Join(dataDir, managedStateFile)
	file, err := os.Open(path) //nolint:gosec // G304: the engine metadata file is in the private job data directory
	if err != nil {
		return fmt.Errorf("opening the initialized backend binding: %w", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxBackendBytes+1))
	if err != nil {
		return fmt.Errorf("reading the initialized backend binding: %w", err)
	}
	var initialized struct {
		Backend struct {
			Type   string
			Config json.RawMessage
		}
	}
	if len(data) > maxBackendBytes || json.Unmarshal(data, &initialized) != nil || initialized.Backend.Type != "local" {
		return errors.New("the initialized backend is outside the managed state workspace")
	}
	return verifyJSONLocalBackend(initialized.Backend.Config)
}

func selectedEngineDigest(binary string) (string, error) {
	const maxEngineBytes = 512 << 20
	file, err := os.Open(binary) //nolint:gosec // G304: the engine was selected by the installed version resolver
	if err != nil {
		return "", fmt.Errorf("opening the selected OpenTofu executable: %w", err)
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(file, maxEngineBytes+1))
	if err != nil {
		return "", fmt.Errorf("hashing the selected OpenTofu executable: %w", err)
	}
	if size == 0 || size > maxEngineBytes {
		return "", errors.New("the selected OpenTofu executable has an unsupported size")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// managedInvocationFingerprint compares portable semantics across phases. Each phase separately
// verifies the bytes of its installed executable, allowing different qualified architectures.
func managedInvocationFingerprint(version string) string {
	description := "stackweaver-opentofu-invocation-v1\x00" + version + "\x00local\x00default\x00" +
		managedStateFile + "\x00" + managedStateFile + ".backup\x00" + managedWorkspaceDir + "\x00" +
		managedEmergencyFile + "\x00text-no-color"
	sum := sha256.Sum256([]byte(description))
	return hex.EncodeToString(sum[:])
}

// gitConfigurationVariable names the variables that would replace the executor's Git credential
// helper, SSH command or configuration during tofu init (#1384).
func gitConfigurationVariable(name string) bool {
	if strings.HasPrefix(name, "GIT_CONFIG_KEY_") || strings.HasPrefix(name, "GIT_CONFIG_VALUE_") {
		return true
	}
	switch name {
	case "GIT_ASKPASS", "SSH_ASKPASS", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_CONFIG", "GIT_CONFIG_GLOBAL",
		"GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_TERMINAL_PROMPT":
		return true
	}
	return false
}

// validateWorkspaceEngineEnvironment leaves ordinary provider settings alone. The executor
// supplies the settings that can redirect the engine, backend, workspace or captured output.
func validateWorkspaceEngineEnvironment(environment map[string]string) error {
	for _, name := range slices.Sorted(maps.Keys(environment)) {
		// First: the checks below are about the name the engine's process sees.
		if err := tofu.CheckEnvironmentName(name); err != nil {
			return fmt.Errorf("an environment variable of this run cannot be passed to the engine: %w; rename it in the workspace or the variable set that holds it", err)
		}
		if strings.HasPrefix(name, "TF_CLI_ARGS_") || strings.HasPrefix(name, "TF_LOG_") {
			return fmt.Errorf("workspace environment cannot override runner engine setting %s", name)
		}
		if gitConfigurationVariable(name) {
			return fmt.Errorf("workspace environment cannot set %s: the run's Git credential and SSH configuration come from the organization's Git credentials", name)
		}
		switch name {
		case "TF_CLI_ARGS", "TF_DATA_DIR", "TF_WORKSPACE", "TF_CLI_CONFIG_FILE", "TF_LOG",
			"TF_REATTACH_PROVIDERS", "TF_PLUGIN_CACHE_DIR", "TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE",
			"PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT":
			return fmt.Errorf("workspace environment cannot override runner engine setting %s", name)
		}
	}
	return nil
}

// replaceRemoteBackend keeps the existing cloud and remote rewrite and rejects any effective
// backend that would send state outside the runner's selected local workspace. The same rules
// apply to normal and override files in native and JSON syntax.
func replaceRemoteBackend(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("reading the OpenTofu configuration: %w", err)
	}
	names := make(map[string]bool, len(entries))
	for _, entry := range entries {
		names[entry.Name()] = !entry.IsDir()
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") {
			continue
		}
		isJSON := strings.HasSuffix(name, ".tf.json") || strings.HasSuffix(name, ".tofu.json")
		if !isJSON && !strings.HasSuffix(name, ".tf") && !strings.HasSuffix(name, ".tofu") {
			continue
		}
		if strings.HasSuffix(name, ".tf") && names[strings.TrimSuffix(name, ".tf")+".tofu"] ||
			strings.HasSuffix(name, ".tf.json") && names[strings.TrimSuffix(name, ".tf.json")+".tofu.json"] {
			continue
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("OpenTofu configuration %s must be a regular file", name)
		}
		path := filepath.Join(dir, name)
		content, err := os.ReadFile(path) //nolint:gosec // G304: the regular entry belongs to the job directory
		if err != nil {
			return fmt.Errorf("reading OpenTofu configuration %s: %w", name, err)
		}
		var updated []byte
		if isJSON {
			updated, err = rewriteJSONBackends(content)
		} else {
			updated, err = rewriteNativeBackends(content, name)
		}
		if err != nil {
			return fmt.Errorf("checking the backend in %s: %w", name, err)
		}
		if !bytes.Equal(updated, content) {
			if err := os.WriteFile(path, updated, 0o600); err != nil { //nolint:gosec // G703: validated regular job configuration
				return fmt.Errorf("writing managed OpenTofu configuration %s: %w", name, err)
			}
		}
	}
	return nil
}

func rewriteNativeBackends(content []byte, name string) ([]byte, error) {
	file, diagnostics := hclwrite.ParseConfig(content, name, hcl.InitialPos)
	if diagnostics.HasErrors() {
		return nil, diagnostics
	}
	changed := false
	for _, terraform := range file.Body().Blocks() {
		if terraform.Type() != "terraform" {
			continue
		}
		body := terraform.Body()
		for _, block := range body.Blocks() {
			switch block.Type() {
			case "cloud":
				body.RemoveBlock(block)
				changed = true
			case "backend":
				labels := block.Labels()
				if len(labels) != 1 {
					return nil, errors.New("backend must have one type")
				}
				if labels[0] == "remote" {
					body.RemoveBlock(block)
					changed = true
					continue
				}
				if labels[0] != "local" {
					return nil, fmt.Errorf("backend %q is outside the managed state workspace", labels[0])
				}
				if len(block.Body().Blocks()) != 0 {
					return nil, errors.New("local backend contains unsupported settings")
				}
				for key, attr := range block.Body().Attributes() {
					got, err := strconv.Unquote(strings.TrimSpace(string(attr.Expr().BuildTokens(nil).Bytes())))
					if err != nil || !managedBackendPath(key, got) {
						return nil, fmt.Errorf("local backend setting %s differs from the managed state path", key)
					}
				}
				body.RemoveBlock(block)
				changed = true
			}
		}
	}
	if !changed {
		return content, nil
	}
	return file.Bytes(), nil
}

func rewriteJSONBackends(content []byte) ([]byte, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(content, &root); err != nil {
		return nil, err
	}
	raw, found := root["terraform"]
	if !found {
		return content, nil
	}
	blocks, err := jsonBlocks(raw)
	if err != nil {
		return nil, err
	}
	changed := false
	for _, terraform := range blocks {
		if _, found := terraform["cloud"]; found {
			delete(terraform, "cloud")
			changed = true
		}
		raw, found := terraform["backend"]
		if !found {
			continue
		}
		backends, err := jsonBlocks(raw)
		if err != nil {
			return nil, err
		}
		for _, backend := range backends {
			for typ, config := range backend {
				if typ == "remote" {
					continue
				}
				if typ != "local" {
					return nil, fmt.Errorf("backend %q is outside the managed state workspace", typ)
				}
				if err := verifyJSONLocalBackend(config); err != nil {
					return nil, err
				}
			}
		}
		delete(terraform, "backend")
		changed = true
	}
	if !changed {
		return content, nil
	}
	root["terraform"], err = json.Marshal(blocks)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(root, "", "  ")
}

func jsonBlocks(raw json.RawMessage) ([]map[string]json.RawMessage, error) {
	var blocks []map[string]json.RawMessage
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		if err := json.Unmarshal(raw, &blocks); err != nil {
			return nil, err
		}
	} else {
		var block map[string]json.RawMessage
		if err := json.Unmarshal(raw, &block); err != nil {
			return nil, err
		}
		blocks = append(blocks, block)
	}
	for _, block := range blocks {
		if block == nil {
			return nil, errors.New("configuration block must be an object")
		}
	}
	return blocks, nil
}

func verifyJSONLocalBackend(raw json.RawMessage) error {
	blocks, err := jsonBlocks(raw)
	if err != nil {
		return err
	}
	for _, block := range blocks {
		for key, raw := range block {
			var value string
			if err := json.Unmarshal(raw, &value); err != nil || !managedBackendPath(key, value) {
				return fmt.Errorf("local backend setting %s differs from the managed state path", key)
			}
		}
	}
	return nil
}

func managedBackendPath(key, value string) bool {
	switch key {
	case "path":
		return value == "" || value == managedStateFile
	case "workspace_dir":
		return value == "" || value == managedWorkspaceDir
	default:
		return false
	}
}
