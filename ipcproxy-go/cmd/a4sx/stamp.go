package main

import (
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

const releaseStampPrefix = "a4sx-release-stamp:"

// version may be stamped at build time via -ldflags "-X main.version=X.Y.Z"
// (in addition to release.StampedVersionMarker and internal/cli.Version).
var version = ""

func init() {
	applyStampedVersion()
}

func applyStampedVersion() {
	// Single source of truth for release stamping (A-S1 / S3):
	// tools/build_ipc_proxy_go.sh stamps release.StampedVersionMarker with
	// "a4sx-release-stamp:<X.Y.Z>". Derive cli.Version directly from that marker
	// when stamped so the marker check proves cli.Version itself was stamped.
	if v, ok := strings.CutPrefix(release.StampedVersionMarker, releaseStampPrefix); ok && v != "" && v != "unstamped" {
		cli.Version = v
		version = v
		return
	}
	if version != "" && version != "0.0.0-go" {
		cli.Version = version
	}
}
