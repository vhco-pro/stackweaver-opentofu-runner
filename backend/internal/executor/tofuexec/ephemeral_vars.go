// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

func ephemeralVariables(dir string) ([]string, error) {
	files, err := rootConfigFiles(dir)
	if err != nil {
		return nil, err
	}
	// Read all base declarations first, then merge overrides in filename order.
	parser := hclparse.NewParser()
	ephemeral := map[string]bool{}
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
				return nil, fmt.Errorf("reading variable declarations in %s: %w", name, diagnostics)
			}
			content, _, diagnostics := file.Body.PartialContent(&hcl.BodySchema{
				Blocks: []hcl.BlockHeaderSchema{{Type: "variable", LabelNames: []string{"name"}}},
			})
			if diagnostics.HasErrors() {
				return nil, fmt.Errorf("reading variable names in %s: %w", name, diagnostics)
			}
			for _, block := range content.Blocks {
				attrs, _, diagnostics := block.Body.PartialContent(&hcl.BodySchema{
					Attributes: []hcl.AttributeSchema{{Name: "ephemeral"}},
				})
				if diagnostics.HasErrors() {
					return nil, fmt.Errorf("reading ephemeral settings in %s: %w", name, diagnostics)
				}
				if attr := attrs.Attributes["ephemeral"]; attr != nil {
					_, literal := attr.Expr.(*hclsyntax.LiteralValueExpr)
					enabled := false
					if literal || isJSON {
						value, diagnostics := attr.Expr.Value(nil)
						enabled = !diagnostics.HasErrors() && value.RawEquals(cty.True)
					}
					ephemeral[block.Labels[0]] = enabled
				}
			}
		}
	}
	maps.DeleteFunc(ephemeral, func(_ string, enabled bool) bool { return !enabled })
	return slices.Sorted(maps.Keys(ephemeral)), nil
}
