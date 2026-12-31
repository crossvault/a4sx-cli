package main

import (
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// AppVersion is stamped at build time via:
//
//	-ldflags "-X main.AppVersion=<version>"
//
// Defaults to "dev" for un-stamped local builds.
var AppVersion = "dev"

func resolvedAppVersion() string {
	v := strings.TrimSpace(AppVersion)
	if v == "" {
		return "dev"
	}
	return strings.TrimPrefix(v, "v")
}

// versionLine is the first line of the tray menu; the window shows the same words (renderRunningVersions in app.js).
func versionLine() string {
	s := []rune(strings.Join(strings.Fields(status.SanitizeOutputWithLimit(appName+" "+resolvedAppVersion(), 0)), " "))
	if len(s) > 60 {
		s = append(s[:59], '…')
	}
	return string(s)
}
