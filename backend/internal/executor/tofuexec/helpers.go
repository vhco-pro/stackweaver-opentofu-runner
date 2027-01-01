// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"bytes"
	"encoding/json"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/models"
)

// ExtractTarGz unpacks a run's configuration tarball into destDir with the executor's shared,
// bounded extraction: an entry over the per-file limit fails the run instead of being cut short.
func ExtractTarGz(data []byte, destDir string) error {
	return executor.ExtractTarGz(bytes.NewReader(data), destDir)
}

// planMetadata holds parsed resource counts from a plan JSON
type planMetadata struct {
	Additions     int
	Changes       int
	Destructions  int
	OutputChanges int
	HasChanges    bool
}

// parsePlanJSON extracts resource and output change counts from terraform show -json output
func parsePlanJSON(planJSON string, refreshOnly bool) planMetadata {
	var plan map[string]interface{}
	if err := json.Unmarshal([]byte(planJSON), &plan); err != nil {
		logger.Warnf("Failed to parse plan JSON: %v", err)
		return planMetadata{}
	}

	meta := planMetadata{}

	// Count resource changes
	if resourceChanges, ok := plan["resource_changes"].([]interface{}); ok && !refreshOnly {
		for _, rc := range resourceChanges {
			change, ok := rc.(map[string]interface{})
			if !ok {
				continue
			}
			changeDetail, ok := change["change"].(map[string]interface{})
			if !ok {
				continue
			}
			actions, ok := changeDetail["actions"].([]interface{})
			if !ok {
				continue
			}
			for _, action := range actions {
				actionStr, ok := action.(string)
				if !ok {
					continue
				}
				switch actionStr {
				case "create":
					meta.Additions++
				case "update":
					meta.Changes++
				case "delete":
					meta.Destructions++
				}
			}
		}
	}

	// Count output changes (output_changes is a map of name -> change object)
	if outputChanges, ok := plan["output_changes"].(map[string]interface{}); ok {
		for _, oc := range outputChanges {
			changeMap, ok := oc.(map[string]interface{})
			if !ok {
				continue
			}
			actions, ok := changeMap["actions"].([]interface{})
			if !ok {
				continue
			}
			for _, a := range actions {
				if actionStr, ok := a.(string); ok && actionStr != "no-op" {
					meta.OutputChanges++
					break
				}
			}
		}
	}

	if refreshOnly {
		meta.HasChanges = models.PlanOutput(plan).RefreshOnlyIndicatesChanges()
		return meta
	}
	meta.HasChanges = meta.Additions > 0 || meta.Changes > 0 || meta.Destructions > 0 || meta.OutputChanges > 0
	return meta
}
