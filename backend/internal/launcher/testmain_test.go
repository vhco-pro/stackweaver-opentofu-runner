// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"os"
	"testing"

	"github.com/michielvha/stackweaver/core/audit/audittest"
)

// TestMain drops the package's migrated audit template when its tests have finished; the tests take
// copies of it with Fixture.CloneTemplate (audit feature 1a, D2).
func TestMain(m *testing.M) {
	os.Exit(audittest.Run(m))
}
