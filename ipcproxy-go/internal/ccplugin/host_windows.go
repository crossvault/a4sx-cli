//go:build windows

package ccplugin

import (
	"math"
	"os"
	"runtime"
	"strconv"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

const (
	processCommandLineInformation = 60
	maxCmdLineBuf                 = 1 << 20
	maxWinArgv                    = 8192
)

var (
	ntdll               = windows.NewLazySystemDLL("ntdll.dll")
	procNtQueryInfoProc = ntdll.NewProc("NtQueryInformationProcess")
)

type unicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

func validWinPID(pid int) bool {
	return pid > 0 && uint64(pid) <= math.MaxUint32
}

func decodeUnicodeStringBuf(buf []byte, needed uint32) (string, bool) {
	minUS := uint32(unsafe.Sizeof(unicodeString{}))
	if needed < minUS || needed > maxCmdLineBuf || len(buf) < int(minUS) {
		return "", false
	}
	limit := uintptr(len(buf))
	if uintptr(needed) < limit {
		limit = uintptr(needed)
	}
	us := (*unicodeString)(unsafe.Pointer(&buf[0]))
	if us.Length == 0 {
		return "", true
	}
	if us.Buffer == nil || us.Length%2 != 0 {
		return "", false
	}
	start := uintptr(unsafe.Pointer(&buf[0]))
	end := start + limit
	bp := uintptr(unsafe.Pointer(us.Buffer))
	if bp%2 != 0 || bp < start || bp > end || uintptr(us.Length) > end-bp {
		return "", false
	}
	u16 := unsafe.Slice(us.Buffer, int(us.Length/2))
	cmdLine := windows.UTF16ToString(u16)
	runtime.KeepAlive(buf)
	return cmdLine, true
}

func collectArgvPtrs(argvPtr *[maxWinArgv]*[maxWinArgv]uint16, argc int32) ([]string, bool) {
	if argvPtr == nil || argc <= 0 {
		return nil, false
	}
	na := clampWinArgc(argc, len(*argvPtr))
	out := make([]string, 0, na)
	for i := 0; i < na; i++ {
		if (*argvPtr)[i] == nil {
			return nil, false
		}
		out = append(out, windows.UTF16PtrToString(&(*argvPtr)[i][0]))
	}
	return out, true
}

func winProcArgv(pid int) ([]string, bool) {
	if !validWinPID(pid) {
		return nil, false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return nil, false
	}
	defer windows.CloseHandle(h)

	var needed uint32
	_, _, _ = procNtQueryInfoProc.Call(
		uintptr(h),
		uintptr(processCommandLineInformation),
		0,
		0,
		uintptr(unsafe.Pointer(&needed)),
	)
	minUS := uint32(unsafe.Sizeof(unicodeString{}))
	if needed < minUS || needed > maxCmdLineBuf {
		return nil, false
	}
	buf := make([]byte, needed)
	status, _, _ := procNtQueryInfoProc.Call(
		uintptr(h),
		uintptr(processCommandLineInformation),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(needed),
		uintptr(unsafe.Pointer(&needed)),
	)
	if uint32(status) != 0 {
		return nil, false
	}
	cmdLine, ok := decodeUnicodeStringBuf(buf, needed)
	if !ok {
		return nil, false
	}
	if cmdLine == "" {
		return []string{}, true
	}
	cmdPtr, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		return nil, false
	}
	var argc int32
	argvPtr, err := windows.CommandLineToArgv(cmdPtr, &argc)
	if err != nil || argvPtr == nil {
		return nil, false
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(argvPtr)))
	return collectArgvPtrs(argvPtr, argc)
}

// clampWinArgc clamps CommandLineToArgvW's argc to x/sys's fixed [8192] array bound
// (matching internal/cli/procfacts_windows.go) and prevents negative slice caps.
func clampWinArgc(argc int32, max int) int {
	if max <= 0 || argc <= 0 {
		return 0
	}
	if int(argc) > max {
		return max
	}
	return int(argc)
}

func readProcFacts(pid int) (procFacts, bool) {
	argv, ok := winProcArgv(pid)
	if !ok {
		return procFacts{}, false
	}
	start, err := pf.ProcStart(pid)
	if err != nil {
		return procFacts{}, false
	}
	ppid, err := pf.PPid(pid)
	if err != nil {
		return procFacts{}, false
	}
	psid, err1 := pf.ProcSID(pid)
	usid, err2 := pf.UserSID()
	mine := err1 == nil && err2 == nil && psid != "" && psid == usid
	return procFacts{argv: argv, ppid: ppid, start: start, mine: mine}, true
}

func startedAfter(child, parent string) bool {
	c, err1 := strconv.ParseUint(child, 10, 64)
	p, err2 := strconv.ParseUint(parent, 10, 64)
	return err1 == nil && err2 == nil && c >= p
}

func parentGoneFunc() (func() bool, func()) {
	pid := os.Getppid()
	before, err1 := pf.ProcStart(pid)
	if err1 != nil || before == "" || before == "0" {
		return func() bool { return false }, func() {}
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return func() bool { return false }, func() {}
	}
	after, err2 := pf.ProcStart(pid)
	if err2 != nil || after != before {
		_ = windows.CloseHandle(h)
		return func() bool { return false }, func() {}
	}
	gone := func() bool {
		ev, err := windows.WaitForSingleObject(h, 0)
		return err == nil && ev == uint32(windows.WAIT_OBJECT_0)
	}
	closeFn := func() { _ = windows.CloseHandle(h) }
	return gone, closeFn
}
