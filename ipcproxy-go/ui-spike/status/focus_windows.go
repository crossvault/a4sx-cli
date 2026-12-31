//go:build windows

package status

import (
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	swShow    = 5
	swRestore = 9

	coinitMultithreaded  = 0x0
	clsctxInprocServer   = 0x1
	treeScopeDescendants = 4
	uiaControlTypePropID = 30003
	uiaEditControlTypeID = 50004
	vtI4                 = 3
	maxUIAEditInspect    = 256
	uiaFocusSettleDelay  = 40 * time.Millisecond
	uiaFocusTimeout      = 350 * time.Millisecond
)

var (
	user32DLL              = windows.NewLazySystemDLL("user32.dll")
	kernel32DLL            = windows.NewLazySystemDLL("kernel32.dll")
	ole32DLL               = windows.NewLazySystemDLL("ole32.dll")
	procEnumWindows        = user32DLL.NewProc("EnumWindows")
	procGetWindowThreadPID = user32DLL.NewProc("GetWindowThreadProcessId")
	procIsWindowVisible    = user32DLL.NewProc("IsWindowVisible")
	procGetWindowTextLenW  = user32DLL.NewProc("GetWindowTextLengthW")
	procGetWindowTextW     = user32DLL.NewProc("GetWindowTextW")
	procIsIconic           = user32DLL.NewProc("IsIconic")
	procShowWindow         = user32DLL.NewProc("ShowWindow")
	procSetForegroundWin   = user32DLL.NewProc("SetForegroundWindow")
	procBringWindowToTop   = user32DLL.NewProc("BringWindowToTop")
	procGetForegroundWin   = user32DLL.NewProc("GetForegroundWindow")
	procAttachThreadInput  = user32DLL.NewProc("AttachThreadInput")
	procGetCurrentThreadID = kernel32DLL.NewProc("GetCurrentThreadId")
	procCoInitializeEx     = ole32DLL.NewProc("CoInitializeEx")
	procCoUninitialize     = ole32DLL.NewProc("CoUninitialize")
	procCoCreateInstance   = ole32DLL.NewProc("CoCreateInstance")
)

var (
	// CLSID_CUIAutomation {FF48DBA4-60EF-4201-AA87-54103EEF594E}
	clsidCUIAutomation = windows.GUID{
		Data1: 0xFF48DBA4,
		Data2: 0x60EF,
		Data3: 0x4201,
		Data4: [8]byte{0xAA, 0x87, 0x54, 0x10, 0x3E, 0xEF, 0x59, 0x4E},
	}
	// IID_IUIAutomation {30CBE57D-D9D0-452A-AB13-7AC5AC4825EE}
	iidIUIAutomation = windows.GUID{
		Data1: 0x30CBE57D,
		Data2: 0xD9D0,
		Data3: 0x452A,
		Data4: [8]byte{0xAB, 0x13, 0x7A, 0xC5, 0xAC, 0x48, 0x25, 0xEE},
	}
)

type comObject struct {
	vtbl *[64]uintptr
}

type comVariant struct {
	vt        uint16
	reserved1 uint16
	reserved2 uint16
	reserved3 uint16
	val       int64
	pad       int64
}

type winRect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

func comRelease(obj *comObject) {
	if obj == nil || obj.vtbl == nil {
		return
	}
	_, _, _ = syscall.SyscallN(obj.vtbl[2], uintptr(unsafe.Pointer(obj)))
}

// focusComposerInput best-effort focuses the bottom-most visible, enabled, keyboard-focusable Edit control
// inside hwnd via native Windows UI Automation (zero synthetic keystrokes), bounded by a 350ms timeout.
func focusComposerInput(hwnd uintptr) {
	if hwnd == 0 || unsafe.Sizeof(uintptr(0)) != 8 {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		focusComposerInputSync(hwnd)
	}()
	select {
	case <-done:
	case <-time.After(uiaFocusTimeout):
	}
}

func focusComposerInputSync(hwnd uintptr) {
	hr, _, _ := procCoInitializeEx.Call(0, coinitMultithreaded)
	if int32(hr) >= 0 {
		defer procCoUninitialize.Call()
	}

	var uia *comObject
	hr, _, _ = procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidCUIAutomation)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIUIAutomation)),
		uintptr(unsafe.Pointer(&uia)),
	)
	if int32(hr) < 0 || uia == nil {
		return
	}
	defer comRelease(uia)

	// IUIAutomation::ElementFromHandle (vtable slot 6)
	var root *comObject
	hr, _, _ = syscall.SyscallN(uia.vtbl[6], uintptr(unsafe.Pointer(uia)), hwnd, uintptr(unsafe.Pointer(&root)))
	if int32(hr) < 0 || root == nil {
		return
	}
	defer comRelease(root)

	// IUIAutomation::CreatePropertyCondition (vtable slot 23): ControlType == Edit (50004)
	val := comVariant{vt: vtI4, val: uiaEditControlTypeID}
	var cond *comObject
	hr, _, _ = syscall.SyscallN(
		uia.vtbl[23],
		uintptr(unsafe.Pointer(uia)),
		uiaControlTypePropID,
		uintptr(unsafe.Pointer(&val)),
		uintptr(unsafe.Pointer(&cond)),
	)
	if int32(hr) < 0 || cond == nil {
		return
	}
	defer comRelease(cond)

	// IUIAutomationElement::FindAll (vtable slot 6)
	var arr *comObject
	hr, _, _ = syscall.SyscallN(
		root.vtbl[6],
		uintptr(unsafe.Pointer(root)),
		treeScopeDescendants,
		uintptr(unsafe.Pointer(cond)),
		uintptr(unsafe.Pointer(&arr)),
	)
	if int32(hr) < 0 || arr == nil {
		return
	}
	defer comRelease(arr)

	// IUIAutomationElementArray::get_Length (vtable slot 3)
	var count int32
	hr, _, _ = syscall.SyscallN(arr.vtbl[3], uintptr(unsafe.Pointer(arr)), uintptr(unsafe.Pointer(&count)))
	if int32(hr) < 0 || count <= 0 {
		return
	}
	if count > maxUIAEditInspect {
		count = maxUIAEditInspect
	}

	var bestEl *comObject
	var bestBottom int32
	var bestWidth int32

	for i := int32(0); i < count; i++ {
		// IUIAutomationElementArray::GetElement (vtable slot 4)
		var el *comObject
		hr, _, _ = syscall.SyscallN(arr.vtbl[4], uintptr(unsafe.Pointer(arr)), uintptr(i), uintptr(unsafe.Pointer(&el)))
		if int32(hr) < 0 || el == nil {
			continue
		}

		// get_CurrentIsOffscreen (slot 38), get_CurrentIsEnabled (slot 28), get_CurrentIsKeyboardFocusable (slot 27)
		var offscreen, enabled, focusable int32
		hrOff, _, _ := syscall.SyscallN(el.vtbl[38], uintptr(unsafe.Pointer(el)), uintptr(unsafe.Pointer(&offscreen)))
		hrEn, _, _ := syscall.SyscallN(el.vtbl[28], uintptr(unsafe.Pointer(el)), uintptr(unsafe.Pointer(&enabled)))
		hrFoc, _, _ := syscall.SyscallN(el.vtbl[27], uintptr(unsafe.Pointer(el)), uintptr(unsafe.Pointer(&focusable)))
		if int32(hrOff) < 0 || offscreen != 0 || int32(hrEn) < 0 || enabled == 0 || int32(hrFoc) < 0 || focusable == 0 {
			comRelease(el)
			continue
		}

		// get_CurrentBoundingRectangle (slot 43)
		var rc winRect
		hrRect, _, _ := syscall.SyscallN(el.vtbl[43], uintptr(unsafe.Pointer(el)), uintptr(unsafe.Pointer(&rc)))
		width := rc.Right - rc.Left
		height := rc.Bottom - rc.Top
		if int32(hrRect) < 0 || width <= 0 || height <= 0 {
			comRelease(el)
			continue
		}

		// Pick the bottom-most visible Edit control (tie-break by wider composer box).
		if bestEl == nil || rc.Bottom > bestBottom || (rc.Bottom == bestBottom && width > bestWidth) {
			comRelease(bestEl)
			bestEl = el
			bestBottom = rc.Bottom
			bestWidth = width
		} else {
			comRelease(el)
		}
	}

	if bestEl != nil {
		defer comRelease(bestEl)
		// IUIAutomationElement::SetFocus (vtable slot 3)
		_, _, _ = syscall.SyscallN(bestEl.vtbl[3], uintptr(unsafe.Pointer(bestEl)))
	}
}

type focusEnumCtx struct {
	exeByPID map[uint32]string
	windows  []visibleWindow
}

var (
	focusEnumMu   sync.Mutex
	focusEnumCur  *focusEnumCtx
	focusEnumCB   uintptr
	focusEnumOnce sync.Once
)

func windowTitle(hwnd uintptr) string {
	tlen, _, _ := procGetWindowTextLenW.Call(hwnd)
	if tlen == 0 {
		return ""
	}
	if tlen > 512 {
		tlen = 512
	}
	buf := make([]uint16, tlen+1)
	n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func exeBaseForPID(pid uint32, cached map[uint32]string) string {
	if cached != nil {
		if name := cached[pid]; name != "" {
			return strings.ToLower(filepath.Base(name))
		}
	}
	if full := procCmdline(int(pid)); full != "" {
		return strings.ToLower(filepath.Base(full))
	}
	return ""
}

func enumFocusWindowCallback(hwnd uintptr, _ uintptr) uintptr {
	vis, _, _ := procIsWindowVisible.Call(hwnd)
	if vis == 0 {
		return 1
	}
	title := windowTitle(hwnd)
	if strings.TrimSpace(title) == "" {
		return 1
	}
	var wpid uint32
	_, _, _ = procGetWindowThreadPID.Call(hwnd, uintptr(unsafe.Pointer(&wpid)))
	c := focusEnumCur
	if c == nil || wpid == 0 {
		return 1
	}

	c.windows = append(c.windows, visibleWindow{
		hwnd:  hwnd,
		pid:   wpid,
		exe:   exeBaseForPID(wpid, c.exeByPID),
		title: title,
	})
	return 1
}

func snapshotProcesses() (parentByPID map[uint32]uint32, exeByPID map[uint32]string, err error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, nil, err
	}
	defer windows.CloseHandle(snap)

	parentByPID = map[uint32]uint32{}
	exeByPID = map[uint32]string{}
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err == nil {
		for {
			parentByPID[entry.ProcessID] = entry.ParentProcessID
			exeByPID[entry.ProcessID] = windows.UTF16ToString(entry.ExeFile[:])
			if err := windows.Process32Next(snap, &entry); err != nil {
				break
			}
		}
	}
	return parentByPID, exeByPID, nil
}

func activateWindowForeground(hwnd uintptr) {
	curThread, _, _ := procGetCurrentThreadID.Call()
	fgHwnd, _, _ := procGetForegroundWin.Call()
	var fgThread uintptr
	if fgHwnd != 0 {
		fgThread, _, _ = procGetWindowThreadPID.Call(fgHwnd, 0)
	}
	attached := false
	if fgThread != 0 && fgThread != curThread {
		if r, _, _ := procAttachThreadInput.Call(curThread, fgThread, 1); r != 0 {
			attached = true
		}
	}
	if attached {
		defer procAttachThreadInput.Call(curThread, fgThread, 0)
	}

	if iconic, _, _ := procIsIconic.Call(hwnd); iconic != 0 {
		_, _, _ = procShowWindow.Call(hwnd, swRestore)
	} else {
		_, _, _ = procShowWindow.Call(hwnd, swShow)
	}
	_, _, _ = procBringWindowToTop.Call(hwnd)
	_, _, _ = procSetForegroundWin.Call(hwnd)
}

// visibleWindows lists the visible windows with a title on this desktop.
func visibleWindows(exeByPID map[uint32]string) []visibleWindow {
	focusEnumOnce.Do(func() {
		focusEnumCB = syscall.NewCallback(enumFocusWindowCallback)
	})

	ctx := &focusEnumCtx{
		exeByPID: exeByPID,
	}

	focusEnumMu.Lock()
	defer focusEnumMu.Unlock()
	focusEnumCur = ctx
	_, _, _ = procEnumWindows.Call(focusEnumCB, 0)
	focusEnumCur = nil
	return ctx.windows
}

// FocusSessionSupported reports whether bringing a session window to the front
// is supported on this operating system.
func FocusSessionSupported() bool {
	return true
}

func focusSessionWindow(pid int, cellName, harness, folder string) error {
	parentByPID, exeByPID, _ := snapshotProcesses()
	var startPID uint32
	if pid > 0 {
		startPID = uint32(pid)
	}

	folderBase := ""
	if trimmed := strings.TrimSpace(folder); trimmed != "" {
		b := filepath.Base(trimmed)
		if b != "" && b != "." && b != `\` && b != "/" {
			folderBase = b
		}
	}

	hwnd := selectFocusWindow(
		visibleWindows(exeByPID),
		startPID,
		parentByPID,
		exeByPID,
		strings.TrimSpace(cellName),
		strings.TrimSpace(harness),
		folderBase,
	)
	if hwnd == 0 {
		return errors.New(TextNoOpenWindowForSession)
	}
	activateWindowForeground(hwnd)
	time.Sleep(uiaFocusSettleDelay)
	focusComposerInput(hwnd)
	return nil
}
