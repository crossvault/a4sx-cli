//go:build windows

package install

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func hideConsole(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_NO_WINDOW
}

type taskExecFunc func(exe string, args ...string) ([]byte, error)

type winTaskRunner struct {
	tempDir string
	execFn  taskExecFunc
	// taskFileDir is the folder of Task Scheduler's own task files (tests); empty: System32\Tasks, never with execFn.
	taskFileDir string
	installDir  string                      // folder of this installation; empty: DefaultInstallDir()
	userSID     string                      // tests; empty: the signed-in user
	sidOf       func(account string) string // tests; nil: accountSID
}

func defaultTaskRunner() TaskRunner {
	mustNotUseRealSideEffect("TaskRunner (schtasks)")
	return &winTaskRunner{}
}

func schtasksExePath() string {
	sysDir, err := windows.GetSystemDirectory()
	if err == nil && sysDir != "" {
		return filepath.Join(sysDir, "schtasks.exe")
	}
	return `C:\Windows\System32\schtasks.exe`
}

func defaultTaskUserID() (string, error) {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	sid := u.User.Sid.String()
	if err := ValidateTaskPrincipal(sid); err != nil {
		return "", err
	}
	return sid, nil
}

func (r *winTaskRunner) run(exe string, args ...string) ([]byte, error) {
	if r != nil && r.execFn != nil {
		return r.execFn(exe, args...)
	}
	mustNotUseRealSideEffect(fmt.Sprintf("schtasks (%v)", args))
	cmd := exec.Command(exe, args...)
	hideConsole(cmd)
	return cmd.CombinedOutput()
}

func (r *winTaskRunner) xmlTempDir() (string, error) {
	if r != nil && r.tempDir != "" {
		if err := ensurePrivateDir(r.tempDir); err != nil {
			return "", err
		}
		return r.tempDir, nil
	}
	var dir string
	if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
		dir = filepath.Join(local, "a4sx", "task")
	} else {
		dir = filepath.Join(os.TempDir(), "a4sx-task")
	}
	if err := ensurePrivateDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

func (r *winTaskRunner) CreateFromXML(taskName string, xmlUTF16LE []byte) error {
	if err := ValidateTaskName(taskName); err != nil {
		return err
	}
	if len(xmlUTF16LE) < 2 || xmlUTF16LE[0] != 0xFF || xmlUTF16LE[1] != 0xFE {
		return fmt.Errorf("%w: utf16le_bom", ErrUnsafeTask)
	}
	dir, err := r.xmlTempDir()
	if err != nil {
		return err
	}
	tmp, err := createPrivateTemp(dir, "a4sx-task-")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	if _, err := tmp.Write(xmlUTF16LE); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if _, err := r.run(schtasksExePath(), "/Create", "/TN", taskName, "/XML", tmpPath, "/F"); err != nil {
		return fmt.Errorf("schtasks_create: %w", err)
	}
	return nil
}

func (r *winTaskRunner) Delete(taskName string) error {
	if err := ValidateTaskName(taskName); err != nil {
		return err
	}
	exe := schtasksExePath()
	if _, err := r.run(exe, "/Delete", "/TN", taskName, "/F"); err != nil {
		if _, qerr := r.run(exe, "/Query", "/TN", taskName); qerr != nil {
			if r.isTaskSurelyGone(taskName) {
				return nil
			}
			return fmt.Errorf("schtasks_delete: %w (query: %v)", err, qerr)
		}
		return fmt.Errorf("schtasks_delete: %w", err)
	}
	return nil
}

// isTaskSurelyGone: Task Scheduler lists other tasks but not this one, and has no file of it either. The list leaves out
// tasks this user may not read, and an empty list says nothing: both count as "not sure".
func (r *winTaskRunner) isTaskSurelyGone(taskName string) bool {
	names, err := r.listedTasks()
	if err != nil || containsTaskName(names, taskName) {
		return false
	}
	if !slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, `\`) }) {
		return false
	}
	dir := r.taskFilesDir()
	if dir == "" {
		return r.execFn != nil
	}
	_, err = os.Lstat(filepath.Join(dir, strings.TrimPrefix(taskName, `\`)))
	return os.IsNotExist(err)
}

// isTaskAbsentInCSV checks whether taskName is absent using locale-independent
// CSV enumeration (`schtasks /Query /FO CSV /NH`). Returns (true, nil) only when
// listing succeeds, CSV parses cleanly, and taskName is not listed in column 0.
func (r *winTaskRunner) isTaskAbsentInCSV(taskName string) (bool, error) {
	names, err := r.listedTasks()
	if err != nil {
		return false, err
	}
	return !containsTaskName(names, taskName), nil
}

func containsTaskName(names []string, taskName string) bool {
	want := strings.TrimSpace(taskName)
	return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, want) })
}

// listedTasks returns the full names (`\folder\name`) that `schtasks /Query /FO CSV /NH` prints in column 0.
func (r *winTaskRunner) listedTasks() ([]string, error) {
	out, err := r.run(schtasksExePath(), "/Query", "/FO", "CSV", "/NH")
	if err != nil {
		return nil, err
	}
	var text string
	if bytes.HasPrefix(out, []byte("\xef\xbb\xbf")) {
		text = string(out[3:])
	} else if utf8.Valid(out) {
		text = string(out)
	} else {
		text = decodeOEM(out)
	}
	trimmed := strings.TrimSpace(text)
	cr := csv.NewReader(strings.NewReader(trimmed))
	cr.FieldsPerRecord = -1
	rows, err := cr.ReadAll()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, row := range rows {
		if len(row) > 0 {
			names = append(names, strings.TrimSpace(row[0]))
		}
	}
	return names, nil
}

const cpOEM = 1 // CP_OEMCP

// decodeOEM decodes bytes in the system's OEM code page, "" when that fails.
func decodeOEM(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	n, err := windows.MultiByteToWideChar(cpOEM, 0, &raw[0], int32(len(raw)), nil, 0)
	if err != nil || n <= 0 {
		return ""
	}
	buf := make([]uint16, n)
	if n, err = windows.MultiByteToWideChar(cpOEM, 0, &raw[0], int32(len(raw)), &buf[0], n); err != nil || n <= 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// lossyOEM is what is left of s after schtasks printed it: letters outside the OEM code page become their nearest ones.
func lossyOEM(s string) (string, bool) {
	if s == "" {
		return "", true
	}
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return "", false
	}
	buf := make([]byte, 4*len(u))
	n, _, _ := procWideCharToMultiByte.Call(cpOEM, 0, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	runtime.KeepAlive(u)
	runtime.KeepAlive(buf)
	if n == 0 {
		return "", false
	}
	return decodeOEM(buf[:n]), true
}

var procWideCharToMultiByte = windows.NewLazySystemDLL("kernel32.dll").NewProc("WideCharToMultiByte")

// isRegisteredTask reports whether the task file is the task that schtasks printed. Where the output lost letters, two
// different paths can look the same in it, so the file must then be, in full, the task a4sx makes itself: a program in
// expectDir, for the signed-in user.
func isRegisteredTask(file, printed []byte, expectDir, userSID string, sidOf func(string) string) bool {
	f, ok := readTaskIdentity(file)
	p, ok2 := readTaskIdentity(printed)
	if !ok || !ok2 {
		return false
	}
	if reflect.DeepEqual(f, p) {
		return true
	}
	cmd, okCmd := lossyOEM(f.Command)
	dir, okDir := lossyOEM(f.WorkDir)
	lost := *f
	lost.Command, lost.WorkDir, lost.TriggerUsers = cmd, dir, nil
	for _, u := range f.TriggerUsers {
		l, ok := lossyOEM(u)
		if !ok {
			return false
		}
		lost.TriggerUsers = append(lost.TriggerUsers, l)
	}
	if !okCmd || !okDir || !reflect.DeepEqual(&lost, p) {
		return false
	}
	if expectDir == "" || !sameCleanPath(filepath.Dir(f.Command), expectDir) || (f.WorkDir != "" && !sameCleanPath(f.WorkDir, expectDir)) {
		return false
	}
	return userSID != "" && f.Principal == userSID && !slices.ContainsFunc(f.TriggerUsers, func(u string) bool { return u != userSID && sidOf(u) != userSID })
}

type taskIdentity struct {
	Command, Arguments, WorkDir, Principal string
	TriggerUsers                           []string
}

func readTaskIdentity(raw []byte) (*taskIdentity, bool) {
	text := decodeTaskXMLToUTF8(raw)
	i := strings.Index(text, "<Task")
	if i < 0 {
		return nil, false
	}
	var d struct {
		Principal string   `xml:"Principals>Principal>UserId"`
		Triggers  []string `xml:"Triggers>LogonTrigger>UserId"`
		Exec      []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
			WorkDir   string `xml:"WorkingDirectory"`
		} `xml:"Actions>Exec"`
	}
	if err := xml.Unmarshal([]byte(text[i:]), &d); err != nil || len(d.Exec) != 1 {
		return nil, false
	}
	e := d.Exec[0]
	return &taskIdentity{e.Command, e.Arguments, e.WorkDir, d.Principal, d.Triggers}, true
}

// forInstallDir is the runner for an installation in dir (see isRegisteredTask).
func (r *winTaskRunner) forInstallDir(dir string) TaskRunner {
	c := *r
	c.installDir = dir
	return &c
}

// accountSID is the SID of an account name (Windows stores the trigger's user as COMPUTER\name), "" when unknown.
func accountSID(account string) string {
	sid, _, _, err := windows.LookupSID("", account)
	if err != nil {
		return ""
	}
	return sid.String()
}

func (r *winTaskRunner) isRegisteredTask(file, printed []byte) bool {
	dir := r.installDir
	if dir == "" {
		dir, _ = DefaultInstallDir()
	}
	sid := r.userSID
	if sid == "" {
		sid, _ = defaultTaskUserID()
	}
	sidOf := r.sidOf
	if sidOf == nil {
		sidOf = accountSID
	}
	return isRegisteredTask(file, printed, dir, sid, sidOf)
}

// taskFilesDir is the folder of Task Scheduler's own task files, "" when unknown or when a test runs without one.
func (r *winTaskRunner) taskFilesDir() string {
	if r.taskFileDir != "" || r.execFn != nil {
		return r.taskFileDir
	}
	sysDir, err := windows.GetSystemDirectory()
	if err != nil || sysDir == "" {
		return ""
	}
	return filepath.Join(sysDir, "Tasks")
}

// readTaskFile reads Task Scheduler's own UTF-16LE file of taskName, nil when it can't be used. schtasks prints the
// XML in the OEM code page and replaces every letter that page lacks, so a path with such a letter
// (C:\Users\<name>\...) can't be restored from its output; the file is exact.
func (r *winTaskRunner) readTaskFile(taskName string) []byte {
	dir := r.taskFilesDir()
	if dir == "" {
		return nil
	}
	f, err := pf.OpenRegularRead(filepath.Join(dir, strings.TrimPrefix(taskName, `\`)))
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil || len(raw) > maxManifestBytes || len(raw)%2 != 0 || len(raw) < 2 || raw[0] != 0xFF || raw[1] != 0xFE {
		return nil
	}
	if _, ok := ExtractTaskXMLCommand(raw); !ok {
		return nil
	}
	return raw
}

func normalizeTaskXMLUTF16LE(raw []byte) []byte {
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		if len(raw) == 2 || len(raw)%2 != 0 || strings.TrimSpace(decodeTaskXMLToUTF8(raw)) == "" {
			return nil
		}
		return raw
	}
	text := decodeTaskXMLToUTF8(raw)
	if !utf8.ValidString(text) {
		text = decodeOEM(raw)
	}
	if strings.TrimSpace(text) == "" {
		return nil
	}
	// Ensure header declares UTF-16 when re-encoding to UTF-16LE for schtasks /XML.
	if idx := strings.Index(text, "<Task"); idx >= 0 {
		text = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" + text[idx:]
	}
	return EncodeUTF16LE(text)
}

func (r *winTaskRunner) QueryXML(taskName string) ([]byte, bool, error) {
	if err := ValidateTaskName(taskName); err != nil {
		return nil, false, err
	}
	out, err := r.run(schtasksExePath(), "/Query", "/TN", taskName, "/XML")
	if err != nil {
		absent, listErr := r.isTaskAbsentInCSV(taskName)
		if listErr == nil && absent {
			return nil, false, nil
		}
		if listErr != nil {
			return nil, false, fmt.Errorf("schtasks_query_xml: %w (list: %v)", err, listErr)
		}
		return nil, false, fmt.Errorf("schtasks_query_xml: %w", err)
	}
	xmlBytes := normalizeTaskXMLUTF16LE(out)
	if exact := r.readTaskFile(taskName); exact != nil && r.isRegisteredTask(exact, xmlBytes) {
		return exact, true, nil
	}
	if len(xmlBytes) == 0 {
		return nil, false, fmt.Errorf("%w: empty_task_xml", ErrUnsafeTask)
	}
	return xmlBytes, true, nil
}

// QueryWatchdogTaskXML reads the exact XML definition of taskName (validated against the
// closed allowlist). Returns (nil, false, nil) when the task does not exist.
func QueryWatchdogTaskXML(taskName string) ([]byte, bool, error) {
	return (&winTaskRunner{}).QueryXML(taskName)
}

// consoleCodePages are the pages schtasks may print in: the console's own (chcp), then the system's OEM page.
func consoleCodePages() []codePage {
	pages := []codePage{windowsCodePage(cpOEM)}
	if cp, err := windows.GetConsoleOutputCP(); err == nil && cp != 0 {
		pages = append([]codePage{windowsCodePage(cp)}, pages...)
	}
	return pages
}

func windowsCodePage(cp uint32) codePage {
	decode := func(raw []byte) string {
		if len(raw) == 0 {
			return ""
		}
		n, err := windows.MultiByteToWideChar(cp, 0, &raw[0], int32(len(raw)), nil, 0)
		if err != nil || n <= 0 {
			return ""
		}
		buf := make([]uint16, n)
		if n, err = windows.MultiByteToWideChar(cp, 0, &raw[0], int32(len(raw)), &buf[0], n); err != nil || n <= 0 {
			return ""
		}
		return windows.UTF16ToString(buf[:n])
	}
	return codePage{decode: decode, roundTrip: func(s string) string {
		u, err := windows.UTF16FromString(s)
		if err != nil || len(u) < 2 {
			return ""
		}
		buf := make([]byte, 4*len(u))
		n, _, _ := procWideCharToMultiByte.Call(uintptr(cp), 0, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
		runtime.KeepAlive(u)
		runtime.KeepAlive(buf)
		if n == 0 || n > uintptr(len(buf)) {
			return ""
		}
		return decode(buf[:n])
	}}
}

// EndWatchdogTask requests Windows Task Scheduler to stop any running instance
// of taskName (validated against the closed allowlist). Best-effort: returns nil
// when the task is not currently running or no longer exists.
func EndWatchdogTask(taskName string) error {
	mustNotUseRealSideEffect(fmt.Sprintf("EndWatchdogTask (schtasks /End /TN %q)", taskName))
	if err := ValidateTaskName(taskName); err != nil {
		return err
	}
	cmd := exec.Command(schtasksExePath(), "/End", "/TN", taskName)
	hideConsole(cmd)
	_, _ = cmd.CombinedOutput()
	return nil
}
