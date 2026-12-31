package proxy

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const guardTempEnv = "A4SX_GO_TEST_GUARD_TEMP"

// TestGuardTempHelper is the child of TestGuardRefusesTheTempDirOnWindowsAndMac; on its own it does nothing.
func TestGuardTempHelper(t *testing.T) {
	rt := os.Getenv(guardTempEnv)
	if rt == "" {
		t.Skip("child process only")
	}
	d := os.Getenv(guardTempEnv + "_DIR")
	GuardIsolation(filepath.Join(d, "cfg"), rt, filepath.Join(d, "state"), "", nil)
	os.Exit(0)
}

// M1a review M1: on Windows and macOS Claude Code keeps its live cc-socks in the temp dir when XDG_RUNTIME_DIR is
// unset, so the temp dir (and its cc-socks) is a default runtime dir the guard refuses, as Python's guard_isolation.
func TestGuardRefusesTheTempDirOnWindowsAndMac(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		t.Skip("the temp dir is a default runtime dir on Windows and macOS only")
	}
	d, tmp := t.TempDir(), t.TempDir() // testiso's own temp dir holds HOME, which the guard refuses for another reason
	cmd := exec.Command(os.Args[0], "-test.run=^TestGuardTempHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), guardTempEnv+"="+tmp, guardTempEnv+"_DIR="+d, "XDG_RUNTIME_DIR=",
		"CLAUDE_CONFIG_DIR=", "TMPDIR="+tmp, "TEMP="+tmp, "TMP="+tmp)
	out, _ := cmd.CombinedOutput()
	want := strings.SplitN(DefaultRuntimeDirText, "%s", 2)[1]
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != ExitGuard || !strings.Contains(string(out), want) {
		t.Fatalf("the temp dir as runtime dir: exit %v, %s", cmd.ProcessState, out)
	}
}
