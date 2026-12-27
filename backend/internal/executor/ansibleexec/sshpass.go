// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"encoding/json"
	"strings"
)

// sshpassRemedy is added once to the output of a job that failed after a host needed sshpass, which
// the job image does not have.
const sshpassRemedy = "SSH password authentication requires sshpass in the job image. Install it (e.g. apt install sshpass or yum install sshpass) and try again."

// sshpassEvent names the line with which the output callback tells the executor that a task failed
// because sshpass is missing. The callback decides that, where it sees who raised the error. The line
// is no part of the job's output.
const sshpassEvent = "stackweaver_sshpass_missing" //nolint:gosec // G101: the name of an event, not a credential

// toldSSHPassMissing reports whether line is that line of the callback.
func toldSSHPassMissing(line string) bool {
	if !strings.HasPrefix(line, "{") || len(line) > 1<<10 || !strings.Contains(line, sshpassEvent) {
		return false
	}
	var said struct {
		Event string `json:"_event"`
	}
	return json.Unmarshal([]byte(line), &said) == nil && said.Event == sshpassEvent
}
