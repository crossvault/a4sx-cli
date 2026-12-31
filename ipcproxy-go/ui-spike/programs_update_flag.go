package main

import (
	"os"
	"strings"
)

const envAppProgramsUpdate = "A4SX_APP_PROGRAMS_UPDATE"

// programsUpdateEnabled reports whether the safe More > Programs "Update"
// flow (Part 3) is enabled via A4SX_APP_PROGRAMS_UPDATE. Default is OFF: only
// "1" or case-insensitive "true" enables it.
func programsUpdateEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(envAppProgramsUpdate))) {
	case "1", "true":
		return true
	}
	return false
}
