// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"fmt"
	"strings"
)

// NetworkMirrorCLIConfig is an OpenTofu CLI configuration installing every provider from the network
// mirror at url, which OpenTofu requires to end with a slash.
func NetworkMirrorCLIConfig(url string) string {
	if !strings.HasSuffix(url, "/") {
		url += "/"
	}
	return fmt.Sprintf("provider_installation {\n  network_mirror {\n    url = %q\n  }\n}\n", url)
}
