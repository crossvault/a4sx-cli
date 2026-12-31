//go:build windows

package pf

import (
	"os"
	"strings"
)

const noCurrentDirEnv = "NoDefaultCurrentDirectoryInExePath"

// NoCurrentDirPrograms is env (nil: this process's own) with the variable that makes cmd.exe look for programs only on
// PATH.
func NoCurrentDirPrograms(env []string) []string {
	if env == nil {
		env = os.Environ()
	}
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if k, _, _ := strings.Cut(kv, "="); !strings.EqualFold(k, noCurrentDirEnv) {
			out = append(out, kv)
		}
	}
	return append(out, noCurrentDirEnv+"=1")
}
