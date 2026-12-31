//go:build windows

package cli

import (
	"math"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// Proc is _proc_facts on Windows: the command line (NtQueryInformationProcess ProcessCommandLineInformation, split
// as CommandLineToArgvW does), the parent, the creation FILETIME and whether its token's user is ours.
func Proc(pid int) *ProcFacts {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return nil
	}
	argv, ok := winCmdline(pid)
	if !ok {
		return nil
	}
	ppid, err := pf.PPid(pid)
	if err != nil {
		return nil
	}
	start, err := pf.ProcStart(pid)
	if err != nil {
		return nil
	}
	me, err1 := pf.UserSID()
	sid, err2 := pf.ProcSID(pid)
	return &ProcFacts{Argv: argv, PPid: ppid, Start: start, Mine: err1 == nil && err2 == nil && sid != "" && sid == me}
}

const (
	processCommandLineInformation = 60
	winMaxCmdlineBytes            = 1 << 20
)

var (
	ntdll                      = windows.NewLazySystemDLL("ntdll.dll")
	procNtQueryInformationProc = ntdll.NewProc("NtQueryInformationProcess")
)

// decodeNTUnicodeString validates and decodes a UNICODE_STRING stored inside buf.
func decodeNTUnicodeString(buf []byte, n uint32) (string, bool) {
	minUS := uint32(unsafe.Sizeof(windows.NTUnicodeString{}))
	if n < minUS || n > winMaxCmdlineBytes || len(buf) < int(minUS) {
		return "", false
	}
	limit := uintptr(len(buf))
	if uintptr(n) < limit {
		limit = uintptr(n)
	}
	us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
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
	// a UNICODE_STRING counts its bytes and needn't end in a NUL
	line := windows.UTF16ToString(unsafe.Slice(us.Buffer, int(us.Length/2)))
	runtime.KeepAlive(buf)
	return line, true
}

// winCmdline is amdx's _pf_win_cmdline: (argv, true), or false when it can't be read.
func winCmdline(pid int) ([]string, bool) {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return nil, false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return nil, false
	}
	defer windows.CloseHandle(h)
	var n uint32
	_, _, _ = procNtQueryInformationProc.Call(uintptr(h), processCommandLineInformation, 0, 0,
		uintptr(unsafe.Pointer(&n)))
	minUS := uint32(unsafe.Sizeof(windows.NTUnicodeString{}))
	if n < minUS || n > winMaxCmdlineBytes {
		return nil, false
	}
	buf := make([]byte, n)
	st, _, _ := procNtQueryInformationProc.Call(uintptr(h), processCommandLineInformation,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(n), uintptr(unsafe.Pointer(&n)))
	if uint32(st) != 0 {
		return nil, false
	}
	line, ok := decodeNTUnicodeString(buf, n)
	if !ok {
		return nil, false
	}
	if line == "" {
		return []string{}, true
	}
	return splitWinCmdline(line)
}

func splitWinCmdline(line string) ([]string, bool) {
	if line == "" {
		return []string{}, true
	}
	p, err := windows.UTF16PtrFromString(line)
	if err != nil {
		return nil, false
	}
	var argc int32
	argvp, err := windows.CommandLineToArgv(p, &argc)
	if err != nil || argvp == nil || argc <= 0 {
		if argvp != nil {
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(argvp)))
		}
		return nil, false
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(argvp)))
	return copyWinArgvStrict(argvp, argc)
}

func copyWinArgvStrict(argvp *[8192]*[8192]uint16, argc int32) ([]string, bool) {
	if argvp == nil || argc <= 0 {
		return nil, false
	}
	na := int(argc)
	if na > len(*argvp) { // x/sys's fixed [8192] array: a longer argv (a 32767-char command line) would panic
		na = len(*argvp)
	}
	out := make([]string, 0, na)
	for i := 0; i < na; i++ {
		if (*argvp)[i] == nil {
			return nil, false
		}
		out = append(out, windows.UTF16PtrToString(&(*argvp)[i][0]))
	}
	return out, true
}

func copyWinArgv(argvp *[8192]*[8192]uint16, argc int32) []string {
	out, ok := copyWinArgvStrict(argvp, argc)
	if !ok {
		return []string{}
	}
	return out
}
