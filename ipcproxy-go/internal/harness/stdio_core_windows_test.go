//go:build windows

package harness

import (
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func TestStdioCoreWindowsCreateNoWindow(t *testing.T) {
	if flags := stdioStartProcFlags(); flags&windows.CREATE_NO_WINDOW == 0 {
		t.Fatalf("stdioStartProcFlags()=0x%x missing CREATE_NO_WINDOW", flags)
	}
	attr := grokSysProcAttr()
	if attr == nil || !attr.HideWindow || attr.CreationFlags&windows.CREATE_NO_WINDOW == 0 {
		t.Fatalf("grokSysProcAttr()=%+v missing HideWindow or CREATE_NO_WINDOW", attr)
	}
}

func stdioHelperSetsidAttr() *syscall.SysProcAttr { return nil }
