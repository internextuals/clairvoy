package resolve

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFetchTLSSANsOffline(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Dialer in FetchTLSSANs uses system roots, which won't trust httptest's
	// self-signed cert; verify error wraps cleanly and doesn't panic.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addr := strings.TrimPrefix(srv.URL, "https://")
	_, err := FetchTLSSANs(ctx, addr, "localhost")
	if err == nil {
		t.Fatal("expected TLS verification error for untrusted self-signed test cert")
	}
}

func TestReportStaleFiltersByThreshold(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stateJSON := `{
  "endpoints": {
    "ok.example.com": {"provider": "a", "consecutive_failures": 2},
    "dead.example.com": {"provider": "b", "consecutive_failures": 7}
  }
}`
	if err := os.WriteFile(filepath.Join(stateDir, "endpoint-enrichment.json"), []byte(stateJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	stale, err := ReportStale(dir, 7)
	if err != nil {
		t.Fatalf("ReportStale failed: %v", err)
	}
	if len(stale) != 1 || stale[0].HostPattern != "dead.example.com" {
		t.Fatalf("unexpected stale list: %+v", stale)
	}
}
