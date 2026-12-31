package proxy

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Every start needs room for a mirror's <pid>.sock in cc-socks, no more: a guard that asked for the notice socket's
// longer name (#2509) refused cells that had always run, below a home folder of 25 to 33 bytes on macOS.
func TestGuardAsksForAMirrorsNameOnly2509(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows binds no unix socket in cc-socks (named pipes)")
	}
	run := func(sockLen int) (int, string) {
		d, err := os.MkdirTemp("/tmp", "g2509") // short: the runtime dir's length is set below
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(d) })
		d = Realpath(d)
		n := SockPathMax - len(d) - len("//cc-socks/") - sockLen // d/<n>/cc-socks/<name>
		if n < 1 {
			t.Skipf("temp dir %s too long", d)
		}
		rt := filepath.Join(d, strings.Repeat("r", n))
		for p, m := range map[string]string{filepath.Join(d, "cfg"): OverlayMarker, rt: HrunMarker} {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p, m), []byte("Iaid\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := len(filepath.Join(rt, "cc-socks", strings.Repeat("x", sockLen))); got != SockPathMax {
			t.Fatalf("socket path %d bytes, want %d", got, SockPathMax)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestGuardSocksHelper$", "-test.count=1")
		cmd.Env = append(os.Environ(), guardSocksEnv+"="+d, guardSocksEnv+"_RT="+rt, guardSocksEnv+"_SOCK=s",
			"XDG_RUNTIME_DIR=", "CLAUDE_CONFIG_DIR=")
		out, _ := cmd.CombinedOutput()
		return cmd.ProcessState.ExitCode(), string(out)
	}
	if rc, out := run(len("4194304.sock")); rc != 0 {
		t.Fatalf("room for 4194304.sock: exit %d, want 0: %s", rc, out)
	}
	if rc, out := run(len("4194304.sock") - 1); rc != ExitGuard || !strings.Contains(out, "is longer than") {
		t.Fatalf("one byte less: exit %d, want %d: %s", rc, ExitGuard, out)
	}
}

// Where the notice socket's own name doesn't fit, it gets a mirror's kind of name, and it answers.
func TestNoteSockTakesTheShortNameWhereTheLongOneDoesNotFit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows makes a named pipe")
	}
	for _, c := range []struct {
		room int
		want string
	}{{len("4194304.sock"), fmt.Sprintf("%d.sock", os.Getpid())}, {len("4194304-ffffffff.sock"), fmt.Sprintf("%d-", os.Getpid())}} {
		d, err := os.MkdirTemp("/tmp", "g2509")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(d) })
		d = Realpath(d)
		dir := filepath.Join(d, strings.Repeat("r", SockPathMax-len(d)-2-c.room)) // dir/<a name of c.room bytes> just fits
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := &Proxy{sockdir: dir}
		p.bindNoteSock()
		if !strings.HasPrefix(filepath.Base(p.noteSock), c.want) {
			t.Fatalf("room for %d bytes: notice socket %q, want %s…", c.room, p.noteSock, c.want)
		}
		conn, err := net.Dial("unix", p.noteSock)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
}
