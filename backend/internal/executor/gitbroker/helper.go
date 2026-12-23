// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package gitbroker

import (
	"bufio"
	"io"
	"strings"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// CredentialMain is the launcher's git-credential mode: Git's credential helper. On "get" it reads
// Git's request, asks the broker and prints the username and password, or nothing, so Git fails
// without prompting. "store" and "erase" do nothing: no credential outlives the request.
func CredentialMain(args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) == 0 || args[len(args)-1] != "get" {
		return 0
	}
	fields := map[string]string{}
	scanner := bufio.NewScanner(stdin)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			fields[k] = v
		}
	}
	if fields["protocol"] != "https" || fields["host"] == "" || fields["path"] == "" {
		return 0
	}
	answer, ok := request(runnercontract.GitCredentialRequest{Protocol: "https", Host: fields["host"], Path: fields["path"]})
	if !ok || answer.Password == "" {
		return 0
	}
	_, _ = io.WriteString(stdout, "username="+answer.Username+"\npassword="+answer.Password+"\n")
	return 0
}
