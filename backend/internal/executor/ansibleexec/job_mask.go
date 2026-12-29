// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/jsonexact"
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
	for _, custom := range arts.CustomCredentials {
		for _, field := range custom.SecretFields {
			m.AddWords(outputmask.LeafTexts(custom.Values[field])...)
			m.Add(booleans(custom.Values[field])...)
		}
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
	// The passwords an inventory names itself.
	var inventory any
	if jsonexact.Unmarshal([]byte(arts.InventoryContent), &inventory) == nil {
		m.AddVariables(inventory)
	}
	for name, value := range arts.EnvironmentVars {
		m.AddEnv([]string{name + "=" + value})
	}
	return m
}

// maskRendered masks the values rendered from the environment and extra variable templates of credential
// that mention a secret field. The template's text decides, not the value: any use of the field can put
// something of its secret, or only what depends on it, into the value.
func maskRendered(m *outputmask.Mask, credential *runnercontract.CustomCredential, rendered *runnercontract.CredentialInjectors) {
	for name, template := range credential.Injectors.Env {
		maskMentions(m, credential.SecretFields, template, rendered.Env[name])
	}
	maskMentions(m, credential.SecretFields, credential.Injectors.ExtraVars, rendered.ExtraVars)
}

// maskMentions compares a template, or a tree of them, with what was rendered from it.
func maskMentions(m *outputmask.Mask, secretFields []string, template, value any) {
	switch template := template.(type) {
	case string:
		names := strings.FieldsFunc(template, func(r rune) bool {
			return r != '_' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z')
		})
		if slices.ContainsFunc(names, func(name string) bool { return slices.Contains(secretFields, name) }) {
			m.AddDerived(outputmask.LeafTexts(value)...)
		}
	case []any:
		values, _ := value.([]any)
		for i := range min(len(template), len(values)) {
			maskMentions(m, secretFields, template[i], values[i])
		}
	case map[string]any:
		values, _ := value.(map[string]any)
		for name := range template {
			maskMentions(m, secretFields, template[name], values[name])
		}
	}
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
