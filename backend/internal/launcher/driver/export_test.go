// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"testing"

	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
)

// UseCluster makes NewKubernetes reach client, with namespace as the launcher's own, for a test
// that builds the driver as a launcher in a cluster does.
func UseCluster(t *testing.T, client *k8s.Client, namespace string) {
	t.Helper()
	real := inCluster
	inCluster = func() (*k8s.Client, string, error) { return client, namespace, nil }
	t.Cleanup(func() { inCluster = real })
}
