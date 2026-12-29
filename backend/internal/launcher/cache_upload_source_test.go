// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/launcher/cache"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The source a verifier fetched from may carry a mirror credential; the upload names the address
// without it.
func TestUploadCacheEntryNamesTheSourceWithoutCredentials(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query().Get("source")
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(srv.Close)
	path := filepath.Join(t.TempDir(), "artifact")
	if err := os.WriteFile(path, []byte("zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewClient(srv.URL, "swa-agent")
	p := runnercontract.CachePromotion{ID: "p", OrganizationID: "o", Entry: runnercontract.CacheEntry{Kind: runnercontract.CacheKindPip, Name: "x", Version: "1"}}
	a := &cache.Artifact{Path: path, SHA256: "abc", Size: 3, SourceURL: "https://reader:mirror-pass@mirror.example/x.tar.gz?token=mirror-query", Verification: cache.Verified} //nolint:gosec // G101: a placeholder credential
	if err := c.UploadCacheEntry(t.Context(), p, a); err != nil {
		t.Fatal(err)
	}
	if got != "https://mirror.example/x.tar.gz" {
		t.Errorf("source = %q", got)
	}
}
