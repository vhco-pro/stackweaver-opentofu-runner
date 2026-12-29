// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

func ephemeralVariables(dir string) ([]string, error) {
	names, _, err := variablesWithFlag(dir, "ephemeral")
	return names, err
}

// applyTFCEnvironment supplies the inputs needed before or during saved-plan evaluation.
func applyTFCEnvironment(dir string, generated map[string]string, ephemeral []string) (map[string]string, error) {
	if len(generated) == 0 {
		return generated, nil
	}
	constants, encrypted, err := variablesWithFlag(dir, "const")
	if err != nil {
		return nil, err
	}
	// Encryption is evaluated before the saved plan can supply any inputs. Its
	// expressions can refer to root inputs indirectly through locals.
	if encrypted {
		return generated, nil
	}
	result := maps.Clone(generated)
	maps.DeleteFunc(result, func(key, _ string) bool {
		name, input := strings.CutPrefix(key, "TF_VAR_")
		return input && !slices.Contains(ephemeral, name) && !slices.Contains(constants, name)
	})
	return result, nil
}

func variablesWithFlag(dir, flag string) ([]string, bool, error) {
	files, err := rootConfigFiles(dir)
	if err != nil {
		return nil, false, err
	}
	// Read all base declarations first, then merge overrides in filename order.
	parser := hclparse.NewParser()
	enabled := map[string]bool{}
	schema := &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "variable", LabelNames: []string{"name"}}}}
	var encrypted bool
	if flag == "const" {
		schema.Blocks = append(schema.Blocks, hcl.BlockHeaderSchema{Type: "terraform"})
	}
	for _, overrides := range []bool{false, true} {
		for _, name := range files {
			stem := strings.TrimSuffix(name, ".json")
			stem = strings.TrimSuffix(strings.TrimSuffix(stem, ".tf"), ".tofu")
			if (stem == "override" || strings.HasSuffix(stem, "_override")) != overrides {
				continue
			}
			path := filepath.Join(dir, name)
			isJSON := strings.HasSuffix(name, ".json")
			parse := parser.ParseHCLFile
			if isJSON {
				parse = parser.ParseJSONFile
			}
			file, diagnostics := parse(path)
			if diagnostics.HasErrors() {
				return nil, false, fmt.Errorf("reading variable declarations in %s: %w", name, diagnostics)
			}
			content, _, diagnostics := file.Body.PartialContent(schema)
			if diagnostics.HasErrors() {
				return nil, false, fmt.Errorf("reading variable names in %s: %w", name, diagnostics)
			}
			for _, block := range content.Blocks {
				if block.Type == "terraform" {
					settings, _, diagnostics := block.Body.PartialContent(&hcl.BodySchema{
						Blocks: []hcl.BlockHeaderSchema{{Type: "encryption"}},
					})
					if diagnostics.HasErrors() {
						return nil, false, fmt.Errorf("reading encryption settings in %s: %w", name, diagnostics)
					}
					encrypted = encrypted || len(settings.Blocks) > 0
					continue
				}
				attrs, _, diagnostics := block.Body.PartialContent(&hcl.BodySchema{
					Attributes: []hcl.AttributeSchema{{Name: flag}},
				})
				if diagnostics.HasErrors() {
					return nil, false, fmt.Errorf("reading %s settings in %s: %w", flag, name, diagnostics)
				}
				if attr := attrs.Attributes[flag]; attr != nil {
					_, literal := attr.Expr.(*hclsyntax.LiteralValueExpr)
					on := false
					if flag == "const" {
						var value bool
						diagnostics := gohcl.DecodeExpression(attr.Expr, nil, &value)
						on = !diagnostics.HasErrors() && value
					} else if literal || isJSON {
						value, diagnostics := attr.Expr.Value(nil)
						on = !diagnostics.HasErrors() && value.RawEquals(cty.True)
					}
					enabled[block.Labels[0]] = on
				}
			}
		}
	}
	maps.DeleteFunc(enabled, func(_ string, on bool) bool { return !on })
	return slices.Sorted(maps.Keys(enabled)), encrypted, nil
}
