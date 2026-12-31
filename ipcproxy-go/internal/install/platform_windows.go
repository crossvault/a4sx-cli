//go:build windows

package install

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// DefaultInstallDir returns %LOCALAPPDATA%\Programs\a4sx\native.
// Kept in a dedicated native\ subdirectory off PATH so a4sx.exe never shadows
// Programs\a4sx\a4sx.cmd or amdx.cmd under Windows PATHEXT (.EXE before .CMD).
func DefaultInstallDir() (string, error) {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		local = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(local, "Programs", "a4sx", "native"), nil
}

// DefaultStartMenuDir returns %APPDATA%\Microsoft\Windows\Start Menu\Programs.
func DefaultStartMenuDir() (string, error) {
	roaming := os.Getenv("APPDATA")
	if roaming == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		roaming = filepath.Join(home, "AppData", "Roaming")
	}
	return filepath.Join(roaming, "Microsoft", "Windows", "Start Menu", "Programs"), nil
}

// ExeName returns the installed binary filename for Windows.
func ExeName() string {
	return "a4sx.exe"
}

// ProxyExeName returns the installed IPC proxy binary filename for Windows.
func ProxyExeName() string {
	return "a4sx-ipc-proxy.exe"
}

// TrayExeName returns the installed desktop tray binary filename for Windows.
func TrayExeName() string {
	return "a4sx-mesh.exe"
}

// WatchdogExeName returns the windowless GUI-subsystem watchdog binary filename for Windows.
func WatchdogExeName() string {
	return "a4sx-watchdog.exe"
}

// RecoverExeName returns the windowless post-update recovery starter binary filename for Windows.
func RecoverExeName() string {
	return "a4sx-recover.exe"
}

func ensurePrivateDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	checkPathNotRealForTest("private dir", abs)
	if isReparseOrSymlink(abs) {
		return ErrUnsafePath
	}
	parent := filepath.Dir(abs)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	if err := pf.MkdirPrivate(abs); err != nil && !errors.Is(err, os.ErrExist) && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	return pf.SecureDir(abs, abs)
}

func createPrivateTemp(dir, prefix string) (*os.File, error) {
	checkPathNotRealForTest("file", dir)
	var buf [8]byte
	for i := 0; i < 16; i++ {
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, err
		}
		p := filepath.Join(dir, prefix+hex.EncodeToString(buf[:])+".tmp")
		f, err := pf.CreatePrivate(p)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, os.ErrExist) && !errors.Is(err, windows.ERROR_FILE_EXISTS) {
			return nil, err
		}
	}
	return nil, os.ErrExist
}

func isReparseOrSymlink(path string) bool {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return true
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false
		}
		return true
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func isInUseErr(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

// programRunsFrom reports whether path is a program that runs now, and what the system answered.
// Windows answers a rename onto such a file with ERROR_ACCESS_DENIED, as it does without the rights, so the file itself
// is asked. A running program can't be opened for writing (ERROR_SHARING_VIOLATION, given only to who has the rights),
// though no handle is open on it: opening it with no sharing at all works. While another program holds the file open,
// that fails too, and the answer is no: then nobody can tell.
func programRunsFrom(path string) (bool, PrevLook) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, PrevLook{}
	}
	open := func(access, share uint32) int {
		h, err := windows.CreateFile(p, access, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err == nil {
			_ = windows.CloseHandle(h)
			return 0
		}
		var errno windows.Errno
		if !errors.As(err, &errno) {
			return -1
		}
		return int(errno)
	}
	const all, inUse = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE, int(windows.ERROR_SHARING_VIOLATION)
	look := PrevLook{Write: open(windows.FILE_WRITE_DATA, all), Alone: open(windows.FILE_READ_DATA, 0)}
	// asked again: another program may have let go in between
	return look.Write == inUse && look.Alone == 0 && open(windows.FILE_WRITE_DATA, all) == inUse, look
}

func setExeMode(_ string) error {
	return nil
}

type winRegBackend struct{}

func defaultRegBackend() RegBackend {
	mustNotUseRealSideEffect("RegBackend (Windows Registry Run key)")
	return winRegBackend{}
}

func (winRegBackend) SetString(keyPath, name, value string) error {
	mustNotUseRealSideEffect(fmt.Sprintf("Windows Registry SetString(%q, %q)", keyPath, name))
	k, _, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	return k.SetStringValue(name, value)
}

func (winRegBackend) GetString(keyPath, name string) (string, bool, error) {
	mustNotUseRealSideEffect(fmt.Sprintf("Windows Registry GetString(%q, %q)", keyPath, name))
	k, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	defer func() { _ = k.Close() }()
	val, _, err := k.GetStringValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	return val, true, nil
}

func (winRegBackend) GetStringWithType(keyPath, name string) (RegTypedEntry, bool, error) {
	mustNotUseRealSideEffect(fmt.Sprintf("Windows Registry GetStringWithType(%q, %q)", keyPath, name))
	k, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return RegTypedEntry{}, false, nil
		}
		return RegTypedEntry{}, false, err
	}
	defer func() { _ = k.Close() }()
	val, valType, err := k.GetStringValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return RegTypedEntry{}, false, nil
		}
		return RegTypedEntry{}, false, err
	}
	return RegTypedEntry{Value: val, Type: valType}, true, nil
}

func (winRegBackend) SetStringWithType(keyPath, name, value string, valType uint32) error {
	mustNotUseRealSideEffect(fmt.Sprintf("Windows Registry SetStringWithType(%q, %q)", keyPath, name))
	k, _, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	switch valType {
	case 0, registry.SZ:
		return k.SetStringValue(name, value)
	case registry.EXPAND_SZ:
		return k.SetExpandStringValue(name, value)
	default:
		return fmt.Errorf("unsupported registry string type %d for %s\\%s", valType, keyPath, name)
	}
}

func (winRegBackend) GetBinary(keyPath, name string) ([]byte, bool, error) {
	mustNotUseRealSideEffect(fmt.Sprintf("Windows Registry GetBinary(%q, %q)", keyPath, name))
	k, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer func() { _ = k.Close() }()
	data, _, err := k.GetBinaryValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}

func (winRegBackend) SetBinary(keyPath, name string, data []byte) error {
	mustNotUseRealSideEffect(fmt.Sprintf("Windows Registry SetBinary(%q, %q)", keyPath, name))
	k, _, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	return k.SetBinaryValue(name, data)
}

func (winRegBackend) DeleteValue(keyPath, name string) error {
	mustNotUseRealSideEffect(fmt.Sprintf("Windows Registry DeleteValue(%q, %q)", keyPath, name))
	k, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = k.Close() }()
	err = k.DeleteValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

func defaultCreateShortcut(shortcutPath, targetExe string) error {
	mustNotUseRealSideEffect(fmt.Sprintf("CreateShortcut(%q)", shortcutPath))
	checkPathNotRealForTest("shortcut", shortcutPath)
	checkPathNotRealForTest("shortcut target", targetExe)
	if err := os.MkdirAll(filepath.Dir(shortcutPath), 0o700); err != nil {
		return err
	}
	return writeShellLink(shortcutPath, targetExe)
}

// validateTaskExeSecurity verifies that the watchdog executable exists, is a regular
// non-reparse file, and that neither the executable nor its parent folder grants write,
// delete, or ACL-modification rights to any principal outside the strict allowlist
// {currentUserSID, SYSTEM (SY), Administrators (BA)} (with SDDL alias "LA" matching
// currentUserSID only when currentUserSID is the built-in Local Administrator S-1-5-21-...-500).
func validateTaskExeSecurity(exePath string) error {
	fi, err := os.Lstat(exePath)
	if err != nil {
		return fmt.Errorf("%w: exe_stat", ErrUnsafeTask)
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(exePath) || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: exe_not_regular", ErrUnsafeTask)
	}

	parentDir := filepath.Dir(exePath)
	pfi, err := os.Lstat(parentDir)
	if err != nil || pfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(parentDir) || !pfi.IsDir() {
		return fmt.Errorf("%w: parent_unsafe", ErrUnsafeTask)
	}

	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return fmt.Errorf("%w: current_user_sid", ErrUnsafeTask)
	}
	ownerSID := tu.User.Sid.String()

	for _, target := range []struct {
		path string
		tag  string
	}{
		{exePath, "exe_writable_by_others"},
		{parentDir, "parent_writable_by_others"},
	} {
		sd, err := windows.GetNamedSecurityInfo(
			target.path,
			windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION,
		)
		if err != nil {
			return fmt.Errorf("%w: %s", ErrUnsafeTask, target.tag)
		}
		owner, _, err := sd.Owner()
		if err != nil || owner == nil || !isTrustedWindowsOwner(owner.String(), ownerSID) {
			return fmt.Errorf("%w: %s", ErrUnsafeTask, target.tag)
		}
		if sddlGrantsNonOwnerWrite(sd.String(), ownerSID) {
			return fmt.Errorf("%w: %s", ErrUnsafeTask, target.tag)
		}
	}
	return nil
}

func isBuiltinLocalAdminSID(sid string) bool {
	s := strings.ToUpper(strings.TrimSpace(sid))
	return strings.HasPrefix(s, "S-1-5-21-") && strings.HasSuffix(s, "-500")
}

// isTrustedWindowsOwner reports whether principalSID is SYSTEM (SY / S-1-5-18),
// Builtin Administrators (BA / S-1-5-32-544), or the current user (treating SDDL
// alias "LA" as matching currentUserSID ONLY when currentUserSID is S-1-5-21-...-500).
func isTrustedWindowsOwner(principalSID, currentUserSID string) bool {
	got := strings.ToUpper(strings.TrimSpace(principalSID))
	want := strings.ToUpper(strings.TrimSpace(currentUserSID))
	switch got {
	case "SY", "S-1-5-18", "BA", "S-1-5-32-544", trustedInstallerSID:
		return true
	case "LA":
		return isBuiltinLocalAdminSID(want)
	default:
		return want != "" && got == want
	}
}

// sddlGrantsNonOwnerWrite returns true (fail-closed) if the SDDL has a missing, empty,
// or null DACL (D:NO_ACCESS_CONTROL), or if any non-Deny ACE grants write, delete,
// WRITE_DAC, WRITE_OWNER, FILE_DELETE_CHILD, or generic write/all rights to any trustee
// outside {currentUserSID, SY (S-1-5-18), BA (S-1-5-32-544)} (with SDDL alias "LA"
// matching currentUserSID ONLY when currentUserSID is S-1-5-21-...-500).
func sddlGrantsNonOwnerWrite(sddl, currentUserSID string) bool {
	dIdx := strings.Index(sddl, "D:")
	if dIdx < 0 {
		return true
	}
	dacl := sddl[dIdx+2:]
	if sIdx := strings.Index(dacl, "S:"); sIdx >= 0 {
		dacl = dacl[:sIdx]
	}
	if dacl == "" || strings.HasPrefix(strings.ToUpper(dacl), "NO_ACCESS_CONTROL") {
		return true
	}
	wantOwner := strings.ToUpper(strings.TrimSpace(currentUserSID))
	aceCount := 0
	for {
		open := strings.IndexByte(dacl, '(')
		if open < 0 {
			break
		}
		// Match balanced parentheses so conditional ACEs like (XA;;FA;;;WD;(Exists x))
		// are parsed as a single ACE rather than splitting on inner parens.
		depth := 0
		closeIdx := -1
		for i := open; i < len(dacl); i++ {
			switch dacl[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					closeIdx = i
				}
			}
			if closeIdx >= 0 {
				break
			}
		}
		if closeIdx < 0 {
			return true
		}
		ace := dacl[open+1 : closeIdx]
		dacl = dacl[closeIdx+1:]
		aceCount++
		parts := strings.Split(ace, ";")
		if len(parts) < 6 {
			return true
		}
		aceType := strings.ToUpper(strings.TrimSpace(parts[0]))
		// Skip ONLY explicit deny ACEs; every other ACE type (A, OA, XA, ZA, or unknown)
		// must pass the rights + trustee allowlist check (fail closed).
		if aceType == "D" || aceType == "OD" || aceType == "XD" {
			continue
		}
		if !sddlRightsIncludeWrite(parts[2]) {
			continue
		}
		trustee := strings.ToUpper(strings.TrimSpace(parts[5]))
		// CREATOR OWNER, inherit-only: grants nothing on this object, only to whoever may create something below it.
		if (trustee == "CO" || trustee == "S-1-3-0") && sddlFlagsHave(parts[1], "IO") {
			continue
		}
		if !isTrustedWindowsOwner(trustee, wantOwner) {
			return true
		}
	}
	return aceCount == 0
}

// trustedInstallerSID is NT SERVICE\TrustedInstaller, the owner of C:\Program Files. Only Windows itself runs as it.
const trustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// sddlFlagsHave reports whether the two-letter ACE flags hold flag.
func sddlFlagsHave(flags, flag string) bool {
	f := strings.ToUpper(strings.TrimSpace(flags))
	for i := 0; i+1 < len(f); i += 2 {
		if f[i:i+2] == flag {
			return true
		}
	}
	return false
}

func sddlRightsIncludeWrite(rights string) bool {
	r := strings.ToUpper(strings.TrimSpace(rights))
	if r == "" {
		return false
	}
	if strings.HasPrefix(r, "0X") {
		v, err := strconv.ParseUint(r[2:], 16, 32)
		if err != nil {
			return true
		}
		const fileDeleteChild = 0x00000040
		const writeMask = uint64(windows.GENERIC_ALL | windows.GENERIC_WRITE |
			windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
			windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES |
			fileDeleteChild | windows.DELETE |
			windows.WRITE_DAC | windows.WRITE_OWNER)
		return v&writeMask != 0
	}
	if len(r)%2 != 0 {
		return true
	}
	// Fail closed: allow only explicitly known read/execute-only 2-letter SDDL rights;
	// any write/delete/ACL/generic-all or unknown 2-letter code is treated as writable.
	for i := 0; i+1 < len(r); i += 2 {
		switch r[i : i+2] {
		case "GR", "GX", "FR", "FX", "RC":
			// Read / execute / read-control only.
		default:
			return true
		}
	}
	return false
}

// fileProductVersion reads the ProductVersion string ("0.1.4-beta") from the version resource of the program at path,
// "" when it has none. The file is only read, never run.
func fileProductVersion(path string) string {
	if isReparseOrSymlink(path) {
		return ""
	}
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 || size > maxManifestBytes {
		return ""
	}
	buf := make([]byte, size)
	block := unsafe.Pointer(&buf[0])
	if err := windows.GetFileVersionInfo(path, 0, size, block); err != nil {
		return ""
	}
	var tr *[2]uint16 // language, code page
	var n uint32
	if err := windows.VerQueryValue(block, `\VarFileInfo\Translation`, unsafe.Pointer(&tr), &n); err != nil || n < 4 || tr == nil {
		return ""
	}
	var val *uint16
	key := fmt.Sprintf(`\StringFileInfo\%04x%04x\ProductVersion`, tr[0], tr[1])
	if err := windows.VerQueryValue(block, key, unsafe.Pointer(&val), &n); err != nil || n == 0 || val == nil {
		return ""
	}
	v := windows.UTF16ToString(unsafe.Slice(val, n))
	runtime.KeepAlive(buf)
	return v
}
