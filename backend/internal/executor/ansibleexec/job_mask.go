// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"encoding/json"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// newJobMask masks the values of the variables the job's artifacts name as secret, its
// credentials and the secrets among its environment variables.
func newJobMask(arts *runnercontract.AnsibleArtifacts) *outputmask.Mask {
	m := &outputmask.Mask{}
	for _, name := range arts.SecretExtraVars {
		m.Add(outputmask.LeafTexts(arts.ExtraVars[name])...)
		m.Add(booleans(arts.ExtraVars[name])...)
	}
	if c := arts.Credential; c != nil {
		m.Add(c.Password, c.SSHKey, c.SSHKeyPassphrase, c.VaultToken, c.BecomePassword)
	}
	for _, vault := range arts.Vaults {
		m.Add(vault.Password)
	}
	if arts.GCPServiceAccount != "" {
		var account struct {
			PrivateKey string `json:"private_key"`
		}
		_ = json.Unmarshal([]byte(arts.GCPServiceAccount), &account)
		m.Add(arts.GCPServiceAccount, account.PrivateKey)
	}
	// The stored Galaxy servers' credentials, whether or not the job's install uses them. They are at
	// least eight characters, so the mask leaves none of them out.
	if arts.StoredGalaxy != nil {
		for _, s := range arts.StoredGalaxy.Servers {
			m.Add(s.Token, s.Password, s.ClientSecret)
			m.AddURLs(s.URL)
			m.AddURLs(s.AuthURL)
		}
	}
	// The rest of a stored ansible.cfg can configure a plugin with a credential of its own.
	for line := range strings.Lines(arts.AnsibleCfg) {
		i := strings.IndexAny(line, "=:")
		if i < 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(line[:i])) {
		case "token", "password", "client_secret":
			m.Add(line[i+1:])
		}
	}
	m.AddURLs(arts.AnsibleCfg)
	// The password of a machine credential can reach the job in the inventory only.
	var inventory any
	if json.Unmarshal([]byte(arts.InventoryContent), &inventory) == nil {
		m.AddVariables(inventory)
	}
	for name, value := range arts.EnvironmentVars {
		m.AddEnv([]string{name + "=" + value})
	}
	return m
}

// booleans lists the booleans a variable's value holds, as JSON and as Ansible writes them into a text.
// The output shows them, and a publication that repeats one counts as marked.
func booleans(v any) (texts []string) {
	switch v := v.(type) {
	case bool:
		if v {
			return []string{"true", "True"}
		}
		return []string{"false", "False"}
	case []any:
		for _, item := range v {
			texts = append(texts, booleans(item)...)
		}
	case map[string]any:
		for _, item := range v {
			texts = append(texts, booleans(item)...)
		}
	}
	return texts
}
