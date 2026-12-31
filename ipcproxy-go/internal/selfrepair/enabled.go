// Package selfrepair provides silent CLI/proxy auto-healing for clearly stale
// runtime artifacts (dead-PID locks/PID files, dead Unix sockets, stale temps),
// loose private-directory permissions, and dropped links for active cells.
//
// Safety invariants (always enforced):
//  1. Never delete a user file, key, or sign-in record.
//  2. Never start or reconnect a cell that the user explicitly stopped.
//  3. Healed faults stay silent; unhealable faults emit one clear plain-English sentence.
//  4. A4SX_SELF_REPAIR=0 (or false/no/off) turns self-repair off cleanly.
package selfrepair

import (
	"os"
	"strings"
)

// EnvSelfRepair gates self-repair (default ON; 0/false/no/off turns it OFF).
const EnvSelfRepair = "A4SX_SELF_REPAIR"

// Enabled reports whether self-repair is enabled (default ON; =0 turns it off).
func Enabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvSelfRepair))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}
