//go:build !a4sx_testkeys

package status

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func TestProdBuildUsesOnlyProductionReleaseHostsAndIgnoresEnv(t *testing.T) {
	if release.TestKeysAllowed() {
		t.Fatalf("production build (!a4sx_testkeys) must have release.TestKeysAllowed() == false")
	}
	if IsTestBuild() {
		t.Fatalf("production build (!a4sx_testkeys) must have IsTestBuild() == false")
	}

	// Setting arbitrary runtime env vars MUST have zero effect on production updater config.
	for _, kv := range [][2]string{
		{"A4SX_UPDATE_URL", "https://127.0.0.1:8443"},
		{"A4SX_DESKTOP_FEED_URL", "https://evil.example.com"},
		{"A4SX_TEST_FEED_URL", "https://localhost:9443"},
		{"A4SX_TEST_TRUST_KEY", `{"key_id":"evil"}`},
		{"A4SX_RELEASE_BASE_URL", "http://session-exchange.com"},
	} {
		t.Setenv(kv[0], kv[1])
	}

	cfg := defaultDesktopFeedConfig()
	if cfg.baseURL != DefaultDownloadPageURL {
		t.Fatalf("defaultDesktopFeedConfig().baseURL = %q, want %q", cfg.baseURL, DefaultDownloadPageURL)
	}
	wantHosts := install.DefaultDesktopReleaseHosts()
	if !reflect.DeepEqual(cfg.allowedHosts, wantHosts) {
		t.Fatalf("defaultDesktopFeedConfig().allowedHosts = %v, want %v", cfg.allowedHosts, wantHosts)
	}
	if keys := desktopTrustKeysFromBuild(); len(keys) != 0 {
		t.Fatalf("desktopTrustKeysFromBuild() must be nil in production build, got %d keys", len(keys))
	}
	if hc := desktopHTTPClientFromBuild(); hc != nil {
		t.Fatalf("desktopHTTPClientFromBuild() must be nil in production build")
	}

	// Non-production origins MUST be refused fail-closed against production AllowedHosts.
	for _, badURL := range []string{
		"https://127.0.0.1:8443",
		"https://localhost:8443",
		"https://evil.example.com",
		"http://session-exchange.com",
	} {
		u := NewDesktopUpdater(func() string { return "0.1.3-beta" }, nil)
		u.BaseURL = badURL
		u.TrustedDirFn = func(string) bool { return true }
		st := u.Check(context.Background())
		if st.Available {
			t.Fatalf("non-prod origin %q must never report Available=true", badURL)
		}
		if !strings.HasSuffix(st.Error, TextCurrentVersionKeepsRunning) || strings.Contains(st.Error, "http") {
			t.Fatalf("non-prod origin %q expected an error without an address, got %+v", badURL, st)
		}
	}

	// Non-empty TrustKeys MUST be refused fail-closed in production builds.
	_, err := release.VerifyDesktopManifest(
		[]byte(`{}`), []byte(`AAAA`), []byte(`{"version":"1.0.1"}`), "1.0.1",
		NewDesktopUpdater(nil, nil).now(),
		release.WithDesktopTrustKeys([]release.TrustKey{{KeyID: "evil"}}),
	)
	if !errors.Is(err, release.ErrTestKeyRefused) {
		t.Fatalf("expected ErrTestKeyRefused in production build, got %v", err)
	}
}

func TestProdSourcesContainZeroTestKeyOrTestFeedSymbols(t *testing.T) {
	forbidden := []string{
		"TestDesktopFeedURL",
		"TestDesktopFeedHost",
		"TestDesktopTrustKeyJSON",
		"TestDesktopTrustKeyPath",
		"TestDesktopCACertPEM",
		"TestDesktopCAPath",
		"A4SX_TEST_FEED",
		"A4SX_TEST_TRUST_KEY",
		"A4SX_DESKTOP_FEED_URL",
	}
	dirs := []string{".", ".."}
	checked := 0
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%q): %v", dir, err)
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") {
				continue
			}
			if strings.HasSuffix(name, "_test.go") || strings.HasSuffix(name, "_testkeys.go") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatalf("ReadFile(%s): %v", name, err)
			}
			src := string(raw)
			if strings.Contains(src, "//go:build a4sx_testkeys") {
				continue
			}
			checked++
			for _, sym := range forbidden {
				if strings.Contains(src, sym) {
					t.Errorf("production source %s contains forbidden test-only symbol %q", filepath.Join(dir, name), sym)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatalf("expected to inspect production Go sources")
	}
}
