package proxy

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const guardSocksEnv = "A4SX_GO_TEST_GUARD_SOCKS"

// TestGuardSocksHelper is the child of TestGuardCountsCcSocksOnlyWhereSocketsAreMadeThere.
func TestGuardSocksHelper(t *testing.T) {
	d := os.Getenv(guardSocksEnv)
	if d == "" {
		t.Skip("child process only")
	}
	GuardIsolation(filepath.Join(d, "cfg"), os.Getenv(guardSocksEnv+"_RT"), filepath.Join(d, "state"), "Iaid",
		[]string{os.Getenv(guardSocksEnv + "_SOCK")})
	os.Exit(0)
}

// Windows needs no unix socket in cc-socks (named pipes), so a runtime dir too long for one is fine there; the socket
// the proxy does make still counts.
func TestGuardCountsCcSocksOnlyWhereSocketsAreMadeThere(t *testing.T) {
	d := t.TempDir()
	rt := filepath.Join(d, strings.Repeat("r", max(1, 100-len(d))))
	for p, m := range map[string]string{filepath.Join(d, "cfg"): OverlayMarker, rt: HrunMarker} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, m), []byte("Iaid\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(sock string) (int, string) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestGuardSocksHelper$", "-test.count=1")
		cmd.Env = append(os.Environ(), guardSocksEnv+"="+d, guardSocksEnv+"_RT="+rt, guardSocksEnv+"_SOCK="+sock,
			"XDG_RUNTIME_DIR=", "CLAUDE_CONFIG_DIR=")
		out, _ := cmd.CombinedOutput()
		return cmd.ProcessState.ExitCode(), string(out)
	}
	want := ExitGuard
	if runtime.GOOS == "windows" {
		want = 0
	}
	if rc, out := run("s"); rc != want {
		t.Fatalf("a long runtime dir: exit %d, want %d: %s", rc, want, out)
	}
	if rc, out := run(strings.Repeat("s", SockPathMax+1)); rc != ExitGuard || !strings.Contains(out, "is longer than") {
		t.Fatalf("a long socket path: exit %d: %s", rc, out)
	}
}
