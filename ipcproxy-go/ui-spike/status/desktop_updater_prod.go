//go:build !a4sx_testkeys

package status

import (
	"net/http"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

// defaultDesktopFeedConfig returns the compiled-in production release origin and host allowlist.
// Production builds (!a4sx_testkeys) NEVER accept runtime env/flag overrides, non-production
// hosts, custom TLS roots, or test signing keys.
func defaultDesktopFeedConfig() desktopFeedConfig {
	return desktopFeedConfig{
		baseURL:      DefaultDownloadPageURL,
		allowedHosts: install.DefaultDesktopReleaseHosts(),
	}
}

func desktopTrustKeysFromBuild() []release.TrustKey {
	return nil
}

func desktopHTTPClientFromBuild() *http.Client {
	return nil
}

// IsTestBuild always returns false in production (!a4sx_testkeys) builds.
func IsTestBuild() bool {
	return false
}
