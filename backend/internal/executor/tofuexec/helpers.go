// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"bytes"
	"encoding/json"
	"io"
	"sync"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/models"
)

// ExtractTarGz unpacks a run's configuration tarball into destDir with the executor's shared,
// bounded extraction: an entry over the per-file limit fails the run instead of being cut short.
func ExtractTarGz(data []byte, destDir string) error {
	return executor.ExtractTarGz(bytes.NewReader(data), destDir)
}

// lockedWriter serializes writes to an io.Writer that is not safe for concurrent use.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// jobOutputWriters returns the writers for a tofu process's stdout and stderr. Both feed the
// same streamer and output buffer, which are not goroutine-safe (AUD-028): os/exec only shares
// one copy goroutine when Stdout and Stderr are the identical value, and here they differ
// (each also tees to its own console stream), so exec copies the two pipes on two goroutines.
// The shared sinks therefore sit behind one mutex; only the console tees stay unsynchronized,
// as os.Stdout and os.Stderr are safe for concurrent writes.
func jobOutputWriters(streamer, fullOutput, stdout, stderr io.Writer) (io.Writer, io.Writer) {
	shared := &lockedWriter{w: io.MultiWriter(streamer, fullOutput)}
	return io.MultiWriter(shared, stdout), io.MultiWriter(shared, stderr)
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
