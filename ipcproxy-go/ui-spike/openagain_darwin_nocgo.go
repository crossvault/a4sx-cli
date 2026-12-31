//go:build darwin && !cgo

package main

import (
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

// againSystem returns nil when built for darwin without CGO (e.g. -tags purego cross-compile).
func againSystem(time.Time) openagain.System { return nil }
