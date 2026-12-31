package main

import (
	"os"
	"strings"
)

const envAppProgramsLive = "A4SX_APP_PROGRAMS_LIVE"

// programsLiveEnabled reports whether the read-only More > Programs live
// scanner & panel (Part 1) is on. It is, unless A4SX_APP_PROGRAMS_LIVE says "0",
// "false", "off" or "no". Restart and Update have switches of their own, both off.
func programsLiveEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(envAppProgramsLive))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}
