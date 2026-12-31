//go:build windows

package install

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procCoCreateInstance = windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")

	clsidShellLink  = windows.GUID{Data1: 0x00021401, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	iidIShellLinkW  = windows.GUID{Data1: 0x000214F9, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	iidIPersistFile = windows.GUID{Data1: 0x0000010B, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
)

// comObject is a COM interface pointer: its first word points to the table of methods.
type comObject struct{ vtbl *[32]uintptr }

// Method numbers, in the order shobjidl_core.h and objidl.h declare them.
const (
	comQueryInterface  = 0
	comRelease         = 2
	shellLinkSetDir    = 9
	shellLinkSetPath   = 20
	persistFileSave    = 6
	clsctxInprocServer = 1
	hresultChangedMode = 0x80010106 // RPC_E_CHANGED_MODE: COM is already set up on this thread, in another mode
)

// call calls one method. Callers pass addresses of their variables as plain numbers, which Go doesn't update when a
// goroutine's stack grows and moves: Windows would then write to the old place. The directive makes the compiler keep
// every such variable on the heap, and alive during the call (check: go build -gcflags=-m says "moved to heap: file").
//
//go:uintptrescapes
func (o *comObject) call(method int, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(o.vtbl[method], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	if int32(r) < 0 {
		return fmt.Errorf("shortcut: HRESULT 0x%08x", uint32(r))
	}
	return nil
}

func (o *comObject) release() {
	_, _, _ = syscall.SyscallN(o.vtbl[comRelease], uintptr(unsafe.Pointer(o)))
}

// writeShellLink writes a .lnk at shortcutPath that starts targetExe. It uses the shell's IShellLinkW:
// WScript.Shell, used before, can't handle letters outside the ANSI code page (C:\Users\<name>\...), and it needed a
// PowerShell process.
func writeShellLink(shortcutPath, targetExe string) error {
	checkPathNotRealForTest("shortcut", shortcutPath)
	target, err := windows.UTF16PtrFromString(targetExe)
	if err != nil {
		return err
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(targetExe))
	if err != nil {
		return err
	}
	lnk, err := windows.UTF16PtrFromString(shortcutPath)
	if err != nil {
		return err
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	switch err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); {
	case err == nil, errors.Is(err, syscall.Errno(1)): // S_OK, S_FALSE: to be balanced
		defer windows.CoUninitialize()
	case errors.Is(err, syscall.Errno(hresultChangedMode)):
	default:
		return fmt.Errorf("shortcut: %w", err)
	}

	var link *comObject
	if r, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsidShellLink)), 0, clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIShellLinkW)), uintptr(unsafe.Pointer(&link))); int32(r) < 0 || link == nil {
		return fmt.Errorf("shortcut: HRESULT 0x%08x", uint32(r))
	}
	defer link.release()
	if err := link.call(shellLinkSetPath, uintptr(unsafe.Pointer(target))); err != nil {
		return err
	}
	if err := link.call(shellLinkSetDir, uintptr(unsafe.Pointer(dir))); err != nil {
		return err
	}
	var file *comObject
	if err := link.call(comQueryInterface, uintptr(unsafe.Pointer(&iidIPersistFile)), uintptr(unsafe.Pointer(&file))); err != nil {
		return err
	}
	defer file.release()
	err = file.call(persistFileSave, uintptr(unsafe.Pointer(lnk)), 1)
	runtime.KeepAlive(target)
	runtime.KeepAlive(dir)
	runtime.KeepAlive(lnk)
	return err
}
