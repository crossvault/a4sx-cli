//go:build windows

package attachcmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// #3348 S1 / #3349 B1: a file passed to spawnDetached reaches the child as an inherited handle (the key's
// --mesh-key-handle). The child is this test binary again (TestMain's helper mode), which reads the handle it was
// given and writes what it read to its stderr log. Before the fix CreateProcess failed with ERROR_INVALID_PARAMETER.
func TestSpawnDetachedPassesAnInheritableHandle(t *testing.T) {
	d := t.TempDir()
	key := filepath.Join(d, "k.key")
	if err := os.WriteFile(key, []byte("the-key-bytes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := pf.OpenNoFollow(key, os.O_RDONLY, 0) // as the proxy start opens the key: not inheritable by itself
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var flags uint32
	gh := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation")
	if r, _, err := gh.Call(f.Fd(), uintptr(unsafe.Pointer(&flags))); r == 0 || flags&windows.HANDLE_FLAG_INHERIT != 0 {
		t.Fatalf("the key handle is inheritable before the spawn (%v %#x): the test proves nothing", err, flags)
	}
	exe, _ := os.Executable()
	log := filepath.Join(d, "child.log")
	env := append(os.Environ(), helperEnv+"=read-handle")
	pid, err := spawnDetached([]string{exe, "-test.run=^$", inheritFD(0, f)}, nil, log, []*os.File{f}, env)
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	sp := spawnedOf(pid)
	deadline := time.Now().Add(20 * time.Second)
	for {
		if code, done := sp.poll(); done {
			b, _ := os.ReadFile(log)
			if code != 0 || !strings.Contains(string(b), "read: the-key-bytes") {
				t.Fatalf("child exit %d, log %q", code, b)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the child didn't end")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// F6: capability probe subprocesses must set HideWindow + CREATE_NO_WINDOW on Windows so a windowless
// MCP server never flashes a console window.
func TestHideConsoleWindowSetsCreateNoWindow(t *testing.T) {
	cmd := exec.Command("cmd.exe")
	hideConsoleWindow(cmd)
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.HideWindow || cmd.SysProcAttr.CreationFlags&windows.CREATE_NO_WINDOW == 0 {
		t.Fatalf("F6 violation: hideConsoleWindow did not set HideWindow+CREATE_NO_WINDOW: %+v", cmd.SysProcAttr)
	}
}

func TestCloneCmdWithoutBreakawayPreservesDir(t *testing.T) {
	wantDir := `C:\Users\Jöhn Doe\work dir`
	orig := exec.Command("cmd.exe", "/c", "echo", "hi")
	orig.Dir = wantDir
	orig.Env = []string{"FOO=bar"}
	hs := []syscall.Handle{syscall.Handle(42)}
	base := uint32(createNoWindow | createNewProcessGroup)
	got := cloneCmdWithoutBreakaway(orig, base, hs)
	if got.Dir != wantDir {
		t.Fatalf("Dir = %q, want %q", got.Dir, wantDir)
	}
	if len(got.Env) != 1 || got.Env[0] != "FOO=bar" {
		t.Fatalf("Env = %q, want [FOO=bar]", got.Env)
	}
	if got.SysProcAttr == nil || !got.SysProcAttr.HideWindow || got.SysProcAttr.CreationFlags != base {
		t.Fatalf("SysProcAttr = %+v, want HideWindow=true CreationFlags=%#x", got.SysProcAttr, base)
	}
	if len(got.SysProcAttr.AdditionalInheritedHandles) != 1 || got.SysProcAttr.AdditionalInheritedHandles[0] != syscall.Handle(42) {
		t.Fatalf("AdditionalInheritedHandles = %v, want [42]", got.SysProcAttr.AdditionalInheritedHandles)
	}
}
