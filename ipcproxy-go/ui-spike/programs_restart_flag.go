package main

import (
	"os"
	"strings"
)

const envAppProgramsRestart = "A4SX_APP_PROGRAMS_RESTART"

// programsRestartEnabled reports whether the safe More > Programs "Restart"
// flow (Part 2, Antigravity and Claude Code only) is enabled via
// A4SX_APP_PROGRAMS_RESTART. Default is OFF: only "1" or case-insensitive "true"
// enables it.
func programsRestartEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(envAppProgramsRestart))) {
	case "1", "true":
		return true
	}
	return false
}
