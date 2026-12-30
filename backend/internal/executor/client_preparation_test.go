// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The places for uploads are shared, so a prepared upload waits for one longer than other writes do.
func TestUploadPreparationWaitsForAPlace(t *testing.T) {
	first, longest, busy := retryFirstWait, retryMaxWait, retryFor
	retryFirstWait, retryMaxWait, retryFor = time.Millisecond, 2*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { retryFirstWait, retryMaxWait, retryFor = first, longest, busy })
	freed := time.Now().Add(80 * time.Millisecond)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if time.Now().Before(freed) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	client := NewClient(server.URL, "token", "runner-1")
	if err := client.UploadPreparation(t.Context(), "wi-1", []byte("archive"), nil); err != nil {
		t.Fatal(err)
	}
}
