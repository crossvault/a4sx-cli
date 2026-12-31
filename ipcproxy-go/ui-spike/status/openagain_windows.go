//go:build windows

package status

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

// "Open again after a restart" on Windows: which session this is, and the desktop programs. It opens only programs from the
// fixed list below, without arguments and without a shell.

var ( // codes: the page says what they mean (againSaid in assets/app.js)
	errProgramNotFound = errors.New("not_here")
	errProgramNotSafe  = errors.New("not_safe")
)

// desktopProgram is a program a4sx may open. Its paths are patterns below %LOCALAPPDATA%, in small letters.
type desktopProgram struct {
	exe     string // the file name of its processes
	start   string // what is started
	runs    string // its processes
	updates []string
	store   storePackage // the same program from the Store, if there is one
}

// desktopPrograms by the harness kind that bindings.json has for their cells.
var desktopPrograms = map[string]desktopProgram{
	cli.ClaudeDesktopHarness: {exe: "claude.exe",
		start: `anthropicclaude\claude.exe`, runs: `anthropicclaude\app-*\claude.exe`,
		updates: []string{`anthropicclaude\update.exe`}, store: claudeDesktopStorePackage},
	cli.AgyAttachHarness: {exe: "antigravity.exe",
		start: `programs\antigravity\antigravity.exe`, runs: `programs\antigravity\antigravity.exe`,
		updates: []string{`antigravity-updater\*.exe`, `antigravity-updater\pending\*.exe`}},
	cli.CursorHarness: {exe: "cursor.exe",
		start: `programs\cursor\cursor.exe`, runs: `programs\cursor\cursor.exe`,
		updates: []string{`programs\cursor\tools\inno_updater.exe`, `cursor-updater\*.exe`, `cursor-updater\pending\*.exe`}},
	cli.ChatGPTHarness: {exe: "chatgpt.exe",
		start: `programs\chatgpt\chatgpt.exe`, runs: `programs\chatgpt\chatgpt.exe`,
		store: chatgptStorePackage},
}

// OpenAgain is what only Windows knows for "open again".
type OpenAgain struct {
	local string
	known sync.Map // the programs found here since a4sx started: an update takes the file away for a while

	// Tests replace these.
	elevated  func() bool
	session   func() (wtsSession, error)
	processes func(session uint32) ([]sessionProcess, error)
	windows   func() []visibleWindow
	packages  func() ([]string, error)
	safe      func(exe string) bool
	run       func(exe string) error
	activate  func(fullName string) error
}

// NewOpenAgain looks at this computer.
func NewOpenAgain() *OpenAgain {
	return &OpenAgain{local: defaultHarnessDetector.localAppData(), elevated: isElevated, session: currentWTSSession,
		processes: sessionProcesses, windows: func() []visibleWindow { return visibleWindows(nil) },
		packages: listStorePackages, safe: isSafeToStartAtSignIn, run: runProgram, activate: activateStoreApp}
}

// SessionKey is the number of the Windows session and when it was signed in to; the number alone comes back.
func (o *OpenAgain) SessionKey() string {
	s, err := o.session()
	if err != nil || s.ID == 0 || s.LogonTime <= 0 || o.elevated() {
		return ""
	}
	return fmt.Sprintf("%d/%d", s.ID, s.LogonTime)
}

var procGetSystemMetrics = user32DLL.NewProc("GetSystemMetrics")

// SessionEnding reports whether Windows is signing the person out, also for a restart or to switch off.
func SessionEnding() bool {
	const smShuttingDown = 0x2000
	r, _, _ := procGetSystemMetrics.Call(smShuttingDown)
	return r != 0
}

func (o *OpenAgain) Away() bool {
	s, err := o.session()
	return err != nil || s.State != windows.WTSActive || s.Flags != wtsUnlocked
}

// Knows reports whether the program of these cells can be opened here. One that was seen since a4sx started stays known
// while its file is away.
func (o *OpenAgain) Knows(kind string) bool {
	if _, ok := desktopPrograms[kind]; !ok {
		return false
	}
	o.find(kind)
	_, ok := o.known.Load(kind)
	return ok
}

// find says where the program is: its file, or the full name of its Store package. Both are "" when it isn't here, or
// when a link leads elsewhere: then its processes couldn't be recognised by their path.
func (o *OpenAgain) find(kind string) (exe, pkg string) {
	p := desktopPrograms[kind]
	defer func() {
		if exe != "" || pkg != "" {
			o.known.Store(kind, true)
		}
	}()
	if p.start != "" {
		if local, err := realPath(o.local); err == nil {
			want := filepath.Join(local, p.start)
			if real, err := realPath(want); err == nil && strings.EqualFold(real, want) {
				if fi, statErr := os.Stat(real); statErr == nil && fi.Mode().IsRegular() {
					return real, ""
				}
			}
		}
	}
	if p.store.name == "" {
		return "", ""
	}
	names, err := o.packages()
	if err != nil {
		return "", ""
	}
	best, _ := p.store.highestVersion(names)
	for _, n := range names {
		if v, ok := p.store.highestVersion([]string{n}); ok && v == best {
			return "", n
		}
	}
	return "", ""
}

// OpenAgainSnapshot caches session info, running processes, visible windows, and the
// resolved LOCALAPPDATA path across multiple LookWithSnapshot calls in a single pass.
// Not safe for concurrent use across goroutines.
type OpenAgainSnapshot struct {
	sessionDone bool
	sess        wtsSession
	sessErr     error
	procsDone   bool
	procs       []sessionProcess
	procsErr    error
	winsDone    bool
	wins        []visibleWindow
	localDone   bool
	local       string
	localErr    error
}

// Snapshot returns an empty single-pass snapshot container for LookWithSnapshot.
func (o *OpenAgain) Snapshot() *OpenAgainSnapshot {
	return &OpenAgainSnapshot{}
}

func (o *OpenAgain) sessionFrom(snap *OpenAgainSnapshot) (wtsSession, error) {
	if snap == nil {
		return o.session()
	}
	if !snap.sessionDone {
		snap.sess, snap.sessErr = o.session()
		snap.sessionDone = true
	}
	return snap.sess, snap.sessErr
}

func (o *OpenAgain) processesFrom(snap *OpenAgainSnapshot, sessionID uint32) ([]sessionProcess, error) {
	if snap == nil {
		return o.processes(sessionID)
	}
	if !snap.procsDone {
		snap.procs, snap.procsErr = o.processes(sessionID)
		snap.procsDone = true
	}
	return snap.procs, snap.procsErr
}

func (o *OpenAgain) windowsFrom(snap *OpenAgainSnapshot) []visibleWindow {
	if snap == nil {
		return o.windows()
	}
	if !snap.winsDone {
		snap.wins = o.windows()
		snap.winsDone = true
	}
	return snap.wins
}

func (o *OpenAgain) realLocalFrom(snap *OpenAgainSnapshot) (string, error) {
	if snap == nil {
		return realPath(o.local)
	}
	if !snap.localDone {
		snap.local, snap.localErr = realPath(o.local)
		snap.localDone = true
	}
	return snap.local, snap.localErr
}

// Look goes by the full path: Claude Code and Claude Desktop are both claude.exe.
func (o *OpenAgain) Look(kind string) openagain.Look {
	return o.LookWithSnapshot(kind, nil)
}

// LookWithSnapshot behaves like Look, reusing session/process/window snapshots from snap
// when non-nil so checking multiple desktop programs in one tick enumerates processes once.
func (o *OpenAgain) LookWithSnapshot(kind string, snap *OpenAgainSnapshot) openagain.Look {
	p, ok := desktopPrograms[kind]
	if !ok {
		return openagain.Look{}
	}
	exe, pkg := o.find(kind)
	if _, known := o.known.Load(kind); !known {
		return openagain.Look{}
	}
	s, err := o.sessionFrom(snap)
	if err != nil {
		return openagain.Look{}
	}
	procs, err := o.processesFrom(snap, s.ID)
	local, lerr := o.realLocalFrom(snap)
	if err != nil || lerr != nil {
		return openagain.Look{}
	}
	pids := map[uint32]bool{}
	unknown, updating := false, false
	for _, q := range procs {
		switch {
		case q.owner == ownerOther:
		case q.path == "" || q.owner == ownerUnknown:
			unknown = unknown || strings.EqualFold(q.name, p.exe)
		case (p.runs != "" && below(local, q.path, p.runs)) || p.fromStore(q.path):
			pids[q.pid] = true
		default:
			updating = updating || slices.ContainsFunc(p.updates, func(u string) bool { return below(local, q.path, u) })
		}
	}
	switch {
	case len(pids) > 0:
		return openagain.Look{State: openagain.Running,
			Window: slices.ContainsFunc(o.windowsFrom(snap), func(w visibleWindow) bool { return pids[w.pid] })}
	case unknown:
		return openagain.Look{}
	case updating:
		return openagain.Look{State: openagain.Updating}
	case exe == "" && pkg == "": // it was here, and nothing says where it went
		return openagain.Look{}
	}
	return openagain.Look{State: openagain.Missing}
}

// below reports whether path fits the pattern below dir. "*" stands for one name or a part of it.
func below(dir, path, pattern string) bool {
	d := strings.TrimRight(strings.ToLower(dir), `\`)
	if d == "" {
		return false
	}
	rest, ok := strings.CutPrefix(strings.ToLower(path), d+`\`)
	if !ok {
		return false
	}
	ok, err := filepath.Match(pattern, rest)
	return ok && err == nil
}

// realPath is where p really is, as Windows also shows it for a process. filepath.EvalSymlinks doesn't follow junctions.
func realPath(p string) (string, error) {
	p16, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(p16, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	var buf [1024]uint16
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || int(n) >= len(buf) {
		return "", errors.Join(err, errProgramNotFound)
	}
	return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`), nil
}

// fromStore: a program of a Store package lies in a folder named after the package, in any of its versions.
func (p desktopProgram) fromStore(path string) bool {
	if p.store.name == "" || !strings.EqualFold(filepath.Base(path), p.exe) {
		return false
	}
	_, ok := p.store.highestVersion(strings.Split(path, `\`))
	return ok
}

// Open starts the program once and doesn't wait for it.
func (o *OpenAgain) Open(kind string) error {
	if !o.Knows(kind) {
		return errProgramNotFound
	}
	exe, pkg := o.find(kind)
	switch {
	case exe != "" && !o.safe(exe):
		return errProgramNotSafe
	case exe != "":
		return cantOpen(o.run(exe))
	case pkg != "":
		return cantOpen(o.activate(pkg))
	}
	return errProgramNotFound
}

// cantOpen keeps the number of Windows' error only: its text can hold a path.
func cantOpen(err error) error {
	var n syscall.Errno
	if errors.As(err, &n) {
		return fmt.Errorf("refused:%d", uint32(n))
	}
	return err
}

func runProgram(exe string) error {
	install.BlockRealInTests("a desktop program")
	cmd, err := programCmd(exe)
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
}

// programCmd starts exe in its own folder with the person's environment as after a sign-in, not with a4sx's own.
func programCmd(exe string) (*exec.Cmd, error) {
	env, err := windows.GetCurrentProcessToken().Environ(false)
	if err != nil {
		return nil, err
	}
	return &exec.Cmd{Path: exe, Args: []string{exe}, Dir: filepath.Dir(exe), Env: env}, nil
}

var (
	wtsapi32DLL                   = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInfo       = wtsapi32DLL.NewProc("WTSQuerySessionInformationW")
	procWTSEnumerateProcesses     = wtsapi32DLL.NewProc("WTSEnumerateProcessesW")
	procOpenPackageInfoByFullName = kernel32DLL.NewProc("OpenPackageInfoByFullName")
	procGetPackageApplicationIDs  = kernel32DLL.NewProc("GetPackageApplicationIds")
	procClosePackageInfo          = kernel32DLL.NewProc("ClosePackageInfo")
)

const (
	wtsCurrentSession = 0xFFFFFFFF
	wtsSessionInfoEx  = 25
	wtsUnlocked       = 1 // WTS_SESSIONSTATE_UNLOCK
)

// wtsSession is the start of Windows' WTSINFOEXW, up to the last field used here.
type wtsSession struct {
	Level     uint32
	_         uint32
	ID        uint32
	State     uint32
	Flags     int32
	_         [33 + 21 + 18]uint16 // names of the session, the user and the domain
	LogonTime int64
}

func currentWTSSession() (wtsSession, error) {
	var buf *wtsSession
	var n uint32
	r, _, err := procWTSQuerySessionInfo.Call(0, wtsCurrentSession, wtsSessionInfoEx, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return wtsSession{}, err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	if uintptr(n) < unsafe.Sizeof(*buf) || buf.Level != 1 {
		return wtsSession{}, errors.New("session")
	}
	return *buf, nil
}

type processOwner int

const (
	ownerUnknown processOwner = iota
	ownerMe
	ownerOther
)

type sessionProcess struct {
	pid   uint32
	name  string
	path  string // "": Windows doesn't say
	owner processOwner
}

// sessionProcesses lists the processes of one Windows session.
func sessionProcesses(session uint32) ([]sessionProcess, error) {
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	var buf *struct {
		Session, PID uint32
		Name         *uint16
		User         *windows.SID
	}
	var n uint32
	r, _, err := procWTSEnumerateProcesses.Call(0, 0, 1, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return nil, err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	var out []sessionProcess
	for _, p := range unsafe.Slice(buf, n) {
		if p.Session != session {
			continue
		}
		q := sessionProcess{pid: p.PID, name: windows.UTF16PtrToString(p.Name), path: procCmdline(int(p.PID))}
		if p.User != nil {
			q.owner = ownerOther
			if p.User.Equals(me.User.Sid) {
				q.owner = ownerMe
			}
		}
		out = append(out, q)
	}
	return out, nil
}

// storeAppID is the id Windows opens a Store package by. A package with several programs has no single one.
func storeAppID(fullName string) (string, error) {
	name, err := windows.UTF16PtrFromString(fullName)
	if err != nil {
		return "", err
	}
	var ref uintptr
	if r, _, _ := procOpenPackageInfoByFullName.Call(uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&ref))); r != 0 {
		return "", syscall.Errno(r)
	}
	defer procClosePackageInfo.Call(ref)
	var buf [512]*uint16 // the pointers come first, then the texts they point to
	size, count := uint32(unsafe.Sizeof(buf)), uint32(0)
	if r, _, _ := procGetPackageApplicationIDs.Call(ref, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&count))); r != 0 {
		return "", syscall.Errno(r)
	}
	if count != 1 {
		return "", errProgramNotFound
	}
	return windows.UTF16PtrToString(buf[0]), nil
}

var (
	// CLSID_ApplicationActivationManager {45BA127D-10A8-46EA-8AB7-56EA9078943C}
	clsidActivationManager = windows.GUID{Data1: 0x45BA127D, Data2: 0x10A8, Data3: 0x46EA,
		Data4: [8]byte{0x8A, 0xB7, 0x56, 0xEA, 0x90, 0x78, 0x94, 0x3C}}
	// IID_IApplicationActivationManager {2E941141-7F97-4756-BA1D-9DECDE894A3D}
	iidActivationManager = windows.GUID{Data1: 0x2E941141, Data2: 0x7F97, Data3: 0x4756,
		Data4: [8]byte{0xBA, 0x1D, 0x9D, 0xEC, 0xDE, 0x89, 0x4A, 0x3D}}
)

// withActivationManager hands use the part of Windows that opens Store programs.
func withActivationManager(use func(m *comObject) error) error {
	const localServer = 0x4
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if hr, _, _ := procCoInitializeEx.Call(0, coinitMultithreaded); int32(hr) >= 0 {
		defer procCoUninitialize.Call()
	}
	var m *comObject
	hr, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsidActivationManager)), 0, localServer,
		uintptr(unsafe.Pointer(&iidActivationManager)), uintptr(unsafe.Pointer(&m)))
	if int32(hr) < 0 || m == nil {
		return syscall.Errno(uint32(hr))
	}
	defer comRelease(m)
	return use(m)
}

func activateStoreApp(fullName string) error {
	install.BlockRealInTests("a Store program")
	id, err := storeAppID(fullName)
	if err != nil {
		return err
	}
	id16, err := windows.UTF16PtrFromString(id)
	if err != nil {
		return err
	}
	return withActivationManager(func(m *comObject) error {
		const noErrorUI = 0x2
		var pid uint32
		// IApplicationActivationManager::ActivateApplication (vtable slot 3), without arguments
		hr, _, _ := syscall.SyscallN(m.vtbl[3], uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(id16)), 0, noErrorUI, uintptr(unsafe.Pointer(&pid)))
		if int32(hr) < 0 {
			return syscall.Errno(uint32(hr))
		}
		return nil
	})
}
