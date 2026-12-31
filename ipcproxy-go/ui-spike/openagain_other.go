//go:build !darwin && !windows && !linux

package main

import (
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

// againSystem: other systems have no part of their own yet.
func againSystem(time.Time) openagain.System { return nil }
