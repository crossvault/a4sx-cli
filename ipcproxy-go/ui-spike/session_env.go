package main

import "os"

// sessionMarkers say that a command runs inside a session. What a person clicks in the window doesn't.
var sessionMarkers = []string{"A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"}

func dropSessionMarkers() {
	for _, k := range sessionMarkers {
		_ = os.Unsetenv(k)
	}
}
