//go:build !windows

package orchestrator

import "os/exec"

func hideConsoleWindow(_ *exec.Cmd) {}
