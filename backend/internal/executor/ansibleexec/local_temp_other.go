// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !unix

package ansibleexec

// mayWriteAndEnter answers yes where there is no Unix access check: the note it feeds concerns jobs
// on Unix, where Ansible runs.
func mayWriteAndEnter(string) bool { return true }
