//go:build !linux && !darwin

package update

import "time"

// unusedBuilds: no look at processes here; every folder is named, as before.
func unusedBuilds(paths []string, _ string, _ time.Time) []string { return paths }
