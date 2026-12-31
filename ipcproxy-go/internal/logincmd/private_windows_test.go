package logincmd

import (
	"os/exec"
	"syscall"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func privateFile(t *testing.T, p string) bool { return pf.OwnedPrivatePath(p, 0o077) }

func TestWindowsBrowserStartsHiddenOutOfTheJob(t *testing.T) {
	var flags []uint32
	old := startCmd
	t.Cleanup(func() { startCmd = old })
	startCmd = func(c *exec.Cmd) error {
		flags = append(flags, c.SysProcAttr.CreationFlags)
		if len(flags) == 1 {
			return &exec.Error{Name: c.Path, Err: windows.ERROR_ACCESS_DENIED}
		}
		return nil
	}
	if !startDetached([]string{`C:\Windows\System32\rundll32.exe`, "url.dll,FileProtocolHandler", "https://x"},
		[]string{"PATH=x"}) {
		t.Fatal("not started")
	}
	if len(flags) != 2 || flags[0] != createNoWindow|createBreakawayFromJob || flags[1] != createNoWindow {
		t.Fatalf("flags %x", flags)
	}
	c := browserCmd([]string{"a.exe", "url.dll,FileProtocolHandler", "https://x/?a=1&b=2"}, nil, true, "")
	if !c.SysProcAttr.HideWindow || c.Args[2] != "https://x/?a=1&b=2" {
		t.Fatal(c.Args)
	}
	startCmd = func(*exec.Cmd) error { return syscall.ERROR_FILE_NOT_FOUND }
	if startDetached([]string{"a.exe"}, nil) {
		t.Fatal("a failed start counts as started")
	}
}
