// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A launcher whose name is in use asks again at least every 10 seconds, so that it takes over from one
// that crashed before the API gives up that launcher's jobs.
func TestANameInUseIsRetriedSoon(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{backoff: Backoff{Initial: time.Second, Max: time.Minute}}
		began, last, longest := time.Now(), time.Now(), time.Duration(0)
		err := c.retry(t.Context(), func() error {
			longest, last = max(longest, time.Since(last)), time.Now()
			if time.Since(began) > 5*time.Minute {
				return nil
			}
			return &StatusError{Code: http.StatusConflict, ErrorCode: runnercontract.ErrorCodeLauncherNameInUse}
		}, nil)
		if err != nil || longest > 10*time.Second {
			t.Errorf("the longest wait was %s (%v), want at most 10s", longest, err)
		}
	})
}
