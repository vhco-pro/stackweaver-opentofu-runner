// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"golang.org/x/mod/semver"
)

// comparesPlannedVariables reports whether the engine compares the inputs it finds at apply with
// those of the saved plan. OpenTofu does so from 1.11 on, and refuses the apply when one differs.
// Before that it takes no variable file beside a saved plan.
func comparesPlannedVariables(version string) bool {
	return semver.Compare("v"+version, "v1.11.0") >= 0
}

// plannedVariables returns the inputs the saved plan was made with, as the content of a JSON
// variable file, or nil when the engine takes none. They come from the plan and not from the
// workspace: a variable edited while the run waited for its confirmation must not stop its apply.
// The plan never holds an ephemeral value, so none is in the result.
func plannedVariables(version string, planJSON []byte) ([]byte, error) {
	if !comparesPlannedVariables(version) {
		return nil, nil
	}
	var plan struct {
		Variables map[string]struct {
			Value json.RawMessage `json:"value"`
		} `json:"variables"`
	}
	if err := json.Unmarshal(planJSON, &plan); err != nil {
		return nil, fmt.Errorf("reading the variables of the saved plan: %w", err)
	}
	if len(plan.Variables) == 0 {
		return nil, nil
	}
	values := make(map[string]json.RawMessage, len(plan.Variables))
	for name, variable := range plan.Variables {
		values[name] = variable.Value
	}
	content, err := json.Marshal(values)
	if err != nil {
		return nil, fmt.Errorf("encoding the variables of the saved plan: %w", err)
	}
	return content, nil
}

// writePlannedVariables writes plannedVariables into the secret directory and returns the file, or
// "" when the apply gets none. The engine reads the committed variable files again at apply, and
// only a file on its command line wins over them. A plan that does not read as expected gives no file
// and not an error: most applies work without one.
func writePlannedVariables(secrets *executor.SecretDir, version string, planJSON []byte) (string, error) {
	content, err := plannedVariables(version, planJSON)
	if err != nil {
		// The error can quote the plan.
		logger.Warnf("The saved plan's variables could not be read, so its apply reads the committed variable files alone")
		return "", nil
	}
	if content == nil {
		return "", nil
	}
	return secrets.Write("planned.tfvars.json", content)
}

// withPlannedVariables adds the file to an apply's arguments, before the plan they end with.
func withPlannedVariables(args []string, file string) []string {
	if file == "" {
		return args
	}
	return slices.Insert(slices.Clone(args), len(args)-1, "-var-file="+file)
}

// planJSONBuffer holds a plan's JSON up to a limit. The buffer is a field and not embedded, because
// io.Copy would read through its ReadFrom, past the limit.
type planJSONBuffer struct {
	content bytes.Buffer
	limit   int
}

func (b *planJSONBuffer) Write(data []byte) (int, error) {
	if len(data) > b.limit-b.content.Len() {
		return 0, errors.New("the saved plan is too large to read")
	}
	return b.content.Write(data)
}
