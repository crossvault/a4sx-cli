package install

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
)

const (
	taskSchemaVersion      = "1.2"
	taskSchemaNamespace    = "http://schemas.microsoft.com/windows/2004/02/mit/task"
	taskDescription        = "a4sx host watchdog"
	taskWatchdogInterval   = "PT2M"
	taskRestartInterval    = "PT1M"
	taskRestartCount       = 3
	taskLogonInteractive   = "InteractiveToken"
	taskRunLevelLeast      = "LeastPrivilege"
	taskMultipleIgnoreNew  = "IgnoreNew"
	taskExecutionUnlimited = "PT0S"
	taskDefaultPriority    = 7
	taskDefaultArgs        = "orchestrate --no-tray"
)

// WatchdogTaskDefaultArgs returns the default command-line arguments passed to the
// Windows Scheduled Task watchdog executable.
func WatchdogTaskDefaultArgs() string {
	return taskDefaultArgs
}

// TaskRunner abstracts Windows Task Scheduler registration and removal so unit tests
// never touch the host's real Task Scheduler.
type TaskRunner interface {
	CreateFromXML(taskName string, xmlUTF16LE []byte) error
	Delete(taskName string) error
}

// TaskQueryRunner is an optional extension of TaskRunner that captures the exact
// pre-existing Scheduled Task XML before mutation so rollback can restore it verbatim.
type TaskQueryRunner interface {
	QueryXML(taskName string) (xmlUTF16LE []byte, exists bool, err error)
}

// ExtractTaskXMLCommand parses the <Actions><Exec><Command> value from Task Scheduler XML
// (accepting UTF-16LE with BOM, UTF-8 with BOM, or plain UTF-8).
func ExtractTaskXMLCommand(raw []byte) (string, bool) {
	text := decodeTaskXMLToUTF8(raw)
	if text == "" {
		return "", false
	}
	if idx := strings.Index(text, "<Task"); idx >= 0 {
		text = text[idx:]
	}
	var doc struct {
		Actions struct {
			Exec struct {
				Command string `xml:"Command"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	if err := xml.Unmarshal([]byte(text), &doc); err != nil {
		return "", false
	}
	cmd := strings.TrimSpace(strings.Trim(doc.Actions.Exec.Command, `"`))
	if cmd == "" {
		return "", false
	}
	return cmd, true
}

func decodeTaskXMLToUTF8(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		n := (len(raw) - 2) / 2
		u16 := make([]uint16, n)
		for i := 0; i < n; i++ {
			u16[i] = uint16(raw[2+i*2]) | uint16(raw[2+i*2+1])<<8
		}
		return string(utf16.Decode(u16))
	}
	return strings.TrimPrefix(strings.TrimSpace(string(raw)), "\xef\xbb\xbf")
}

var watchdogTaskNameRE = regexp.MustCompile(`^\\a4sx\\host-watchdog-[0-9a-f]{12}$`)

// TaskSpec describes the per-user non-admin Scheduled Task to generate and register.
type TaskSpec struct {
	Name          string   // defaults to WatchdogTaskNameForUser(UserID); validated against closed allowlist
	ExePath       string   // absolute non-wrapper executable path
	Args          string   // defaults to "orchestrate --no-tray" (or empty for verified a4sx-watchdog[.exe])
	WorkDir       string   // defaults to directory of ExePath
	UserID        string   // per-user SID or DOMAIN\User (never SYSTEM); defaults to current Windows user
	ManifestFiles []string // verified install-manifest.json Files allowlist; required to adopt sibling a4sx-watchdog[.exe]

	WatchdogSHA256  string // digest the installer already verified for a4sx-watchdog[.exe]; empty: the build-time stamp decides
	RequireWatchdog bool   // refuse instead of falling back to ExePath when a4sx-watchdog[.exe] can't be used
}

// WatchdogTaskNameForUser returns the deterministic per-user Scheduled Task name
// (\a4sx\host-watchdog-<12-hex>) so multiple Windows users never collide.
func WatchdogTaskNameForUser(userID string) (string, error) {
	uid := strings.TrimSpace(userID)
	if uid == "" {
		var err error
		uid, err = defaultTaskUserID()
		if err != nil {
			return "", err
		}
		uid = strings.TrimSpace(uid)
	}
	if uid == "" {
		return "", fmt.Errorf("%w: empty_user_id", ErrUnsafeTask)
	}
	if err := ValidateTaskPrincipal(uid); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(strings.ToUpper(uid)))
	return WatchdogTaskPrefix + hex.EncodeToString(sum[:6]), nil
}

// ValidateTaskName enforces the closed allowlist for per-user Scheduled Task names.
func ValidateTaskName(name string) error {
	if !watchdogTaskNameRE.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrTaskNameDenied, name)
	}
	return nil
}

// ValidateTaskPrincipal rejects privileged service accounts (SYSTEM, LocalService, NetworkService)
// and control characters so harnesses always run as the interactive user in Session 1.
func ValidateTaskPrincipal(userID string) error {
	if userID == "" {
		return nil
	}
	if hasControlChars(userID) {
		return fmt.Errorf("%w: user_id", ErrUnsafeTask)
	}
	norm := strings.ToUpper(strings.TrimSpace(userID))
	switch norm {
	case "SYSTEM",
		"LOCALSYSTEM",
		"LOCAL SYSTEM",
		`NT AUTHORITY\SYSTEM`,
		"S-1-5-18",
		"LOCALSERVICE",
		"LOCAL SERVICE",
		`NT AUTHORITY\LOCAL SERVICE`,
		"S-1-5-19",
		"NETWORKSERVICE",
		"NETWORK SERVICE",
		`NT AUTHORITY\NETWORK SERVICE`,
		"S-1-5-20":
		return fmt.Errorf("%w: forbidden_principal", ErrUnsafeTask)
	}
	if strings.HasSuffix(norm, `\SYSTEM`) {
		return fmt.Errorf("%w: forbidden_principal", ErrUnsafeTask)
	}
	return nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isAbsWindowsOrHostPath(p string) bool {
	if filepath.IsAbs(p) {
		return true
	}
	// Accept Windows drive paths (e.g. C:\...) even when running unit tests on Unix.
	if len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func isForbiddenWrapperExt(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".com", ".scr":
		return true
	}
	return false
}

func taskDirOf(p string) string {
	idx := strings.LastIndexAny(p, `\/`)
	if idx <= 0 {
		return ""
	}
	// Keep drive root like C:\
	if idx == 2 && p[1] == ':' {
		return p[:3]
	}
	return p[:idx]
}

type taskXMLDocument struct {
	XMLName          xml.Name             `xml:"Task"`
	Version          string               `xml:"version,attr"`
	Xmlns            string               `xml:"xmlns,attr"`
	RegistrationInfo taskRegistrationInfo `xml:"RegistrationInfo"`
	Triggers         taskTriggers         `xml:"Triggers"`
	Principals       taskPrincipals       `xml:"Principals"`
	Settings         taskSettings         `xml:"Settings"`
	Actions          taskActions          `xml:"Actions"`
}

type taskRegistrationInfo struct {
	Description string `xml:"Description"`
	URI         string `xml:"URI"`
}

type taskTriggers struct {
	LogonTrigger taskLogonTrigger `xml:"LogonTrigger"`
}

type taskLogonTrigger struct {
	Repetition taskRepetition `xml:"Repetition"`
	Enabled    bool           `xml:"Enabled"`
	UserId     string         `xml:"UserId,omitempty"`
}

type taskRepetition struct {
	Interval          string `xml:"Interval"`
	StopAtDurationEnd bool   `xml:"StopAtDurationEnd"`
}

type taskPrincipals struct {
	Principal taskPrincipal `xml:"Principal"`
}

type taskPrincipal struct {
	ID        string `xml:"id,attr"`
	UserId    string `xml:"UserId,omitempty"`
	LogonType string `xml:"LogonType"`
	RunLevel  string `xml:"RunLevel"`
}

type taskSettings struct {
	MultipleInstancesPolicy    string               `xml:"MultipleInstancesPolicy"`
	DisallowStartIfOnBatteries bool                 `xml:"DisallowStartIfOnBatteries"`
	StopIfGoingOnBatteries     bool                 `xml:"StopIfGoingOnBatteries"`
	AllowHardTerminate         bool                 `xml:"AllowHardTerminate"`
	StartWhenAvailable         bool                 `xml:"StartWhenAvailable"`
	RunOnlyIfNetworkAvailable  bool                 `xml:"RunOnlyIfNetworkAvailable"`
	AllowStartOnDemand         bool                 `xml:"AllowStartOnDemand"`
	Enabled                    bool                 `xml:"Enabled"`
	Hidden                     bool                 `xml:"Hidden"`
	RunOnlyIfIdle              bool                 `xml:"RunOnlyIfIdle"`
	WakeToRun                  bool                 `xml:"WakeToRun"`
	ExecutionTimeLimit         string               `xml:"ExecutionTimeLimit"`
	Priority                   int                  `xml:"Priority"`
	RestartOnFailure           taskRestartOnFailure `xml:"RestartOnFailure"`
}

type taskRestartOnFailure struct {
	Interval string `xml:"Interval"`
	Count    int    `xml:"Count"`
}

type taskActions struct {
	Context string   `xml:"Context,attr"`
	Exec    taskExec `xml:"Exec"`
}

type taskExec struct {
	Command          string `xml:"Command"`
	Arguments        string `xml:"Arguments,omitempty"`
	WorkingDirectory string `xml:"WorkingDirectory,omitempty"`
}

func isWatchdogExeName(p string) bool {
	base := strings.ToLower(filepath.Base(p))
	return base == "a4sx-watchdog.exe" || base == "a4sx-watchdog"
}

func isRecoverExeName(p string) bool {
	base := strings.ToLower(filepath.Base(p))
	return base == "a4sx-recover.exe" || base == "a4sx-recover"
}

// quoteTaskArg quotes s for Windows Task Scheduler <Arguments> when needed
// (empty string or containing whitespace or double quotes), following CommandLineToArgvW rules.
func quoteTaskArg(s string) string {
	if s == "" {
		return `""`
	}
	needsQuote := false
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' || s[i] == '"' {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			slashes++
		case '"':
			for j := 0; j < slashes*2+1; j++ {
				b.WriteByte('\\')
			}
			slashes = 0
			b.WriteByte('"')
		default:
			for j := 0; j < slashes; j++ {
				b.WriteByte('\\')
			}
			slashes = 0
			b.WriteByte(s[i])
		}
	}
	for j := 0; j < slashes*2; j++ {
		b.WriteByte('\\')
	}
	b.WriteByte('"')
	return b.String()
}

// wrapWatchdogTaskWithRecover wraps the single host-watchdog command line with
// <installDir>/a4sx-recover[.exe] when RollbackJournalEnabled() (A4SX_ROLLBACK_JOURNAL=1)
// is true AND a regular non-symlink a4sx-recover[.exe] passing validateTaskExeSecurity
// exists in installDir. Otherwise returns (cmdPath, args) unchanged.
func wrapWatchdogTaskWithRecover(cmdPath, args, installDir string) (string, string) {
	if !RollbackJournalEnabled() || isRecoverExeName(cmdPath) {
		return cmdPath, args
	}
	dir := installDir
	if dir == "" {
		dir = taskDirOf(cmdPath)
	}
	if dir == "" {
		return cmdPath, args
	}
	recoverExe := filepath.Join(dir, RecoverExeName())
	fi, err := os.Lstat(recoverExe)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(recoverExe) || !fi.Mode().IsRegular() {
		return cmdPath, args
	}
	if validateTaskExeSecurity(recoverExe) != nil {
		return cmdPath, args
	}
	wrappedArgs := fmt.Sprintf("--install-dir %s --watchdog %s --", quoteTaskArg(dir), quoteTaskArg(cmdPath))
	if trimmed := strings.TrimSpace(args); trimmed != "" {
		wrappedArgs += " " + trimmed
	}
	return recoverExe, wrappedArgs
}

// WatchdogCommand resolves the executable and arguments for the Scheduled Task.
// It adopts sibling a4sx-watchdog[.exe] ONLY when it is explicitly listed in
// manifestFiles, exists on disk as a regular non-reparse file passing
// validateTaskExeSecurity, AND matches the build-time embedded SHA-256 digest.
// When RollbackJournalEnabled() is true and a verified regular a4sx-recover[.exe]
// exists in the same install directory, it wraps the single command through
// a4sx-recover --install-dir <dir> --watchdog <cmd> -- <args>.
// Otherwise it falls back cleanly to exePath with taskDefaultArgs ("orchestrate --no-tray").
func WatchdogCommand(exePath, explicitArgs string, manifestFiles []string) (string, string) {
	cmd, args := watchdogCommand(exePath, explicitArgs, manifestFiles, "")
	return wrapWatchdogTaskWithRecover(cmd, args, taskDirOf(cmd))
}

func watchdogCommand(exePath, explicitArgs string, manifestFiles []string, watchdogSHA256 string) (string, string) {
	if isWatchdogExeName(exePath) {
		return exePath, explicitArgs
	}
	dir := taskDirOf(exePath)
	if dir != "" && len(manifestFiles) > 0 {
		sibling := filepath.Join(dir, WatchdogExeName())
		recorded := false
		for _, f := range manifestFiles {
			if sameCleanPath(f, sibling) {
				recorded = true
				break
			}
		}
		if recorded {
			if fi, err := os.Lstat(sibling); err == nil &&
				fi.Mode()&os.ModeSymlink == 0 &&
				!isReparseOrSymlink(sibling) &&
				fi.Mode().IsRegular() &&
				validateTaskExeSecurity(sibling) == nil &&
				verifyWatchdogTaskBinary(sibling, watchdogSHA256) == nil {
				return sibling, explicitArgs
			}
		}
	}
	args := explicitArgs
	if args == "" {
		args = taskDefaultArgs
	}
	return exePath, args
}

// BuildWatchdogTaskXMLUTF8 builds a deterministic per-user non-admin Task Scheduler 1.2 XML
// document using LogonTrigger + 2-minute repetition + RestartOnFailure + InteractiveToken.
func BuildWatchdogTaskXMLUTF8(spec TaskSpec) (string, error) {
	userID := strings.TrimSpace(spec.UserID)
	if err := ValidateTaskPrincipal(userID); err != nil {
		return "", err
	}
	name := spec.Name
	if name == "" {
		var err error
		name, err = WatchdogTaskNameForUser(userID)
		if err != nil {
			return "", err
		}
	}
	if err := ValidateTaskName(name); err != nil {
		return "", err
	}
	if spec.ExePath == "" || hasControlChars(spec.ExePath) || !isAbsWindowsOrHostPath(spec.ExePath) || isForbiddenWrapperExt(spec.ExePath) {
		return "", fmt.Errorf("%w: exe_path", ErrUnsafeTask)
	}
	cmdPath, args := watchdogCommand(spec.ExePath, spec.Args, spec.ManifestFiles, spec.WatchdogSHA256)
	if spec.RequireWatchdog && !isWatchdogExeName(cmdPath) {
		return "", fmt.Errorf("%w: watchdog_unverified", ErrUnsafeTask)
	}
	if err := validateTaskExeSecurity(cmdPath); err != nil {
		return "", err
	}
	if isWatchdogExeName(cmdPath) {
		if err := verifyWatchdogTaskBinary(cmdPath, spec.WatchdogSHA256); err != nil {
			return "", err
		}
	}
	if hasControlChars(args) {
		return "", fmt.Errorf("%w: args", ErrUnsafeTask)
	}
	cmdPath, args = wrapWatchdogTaskWithRecover(cmdPath, args, taskDirOf(cmdPath))
	if hasControlChars(args) {
		return "", fmt.Errorf("%w: args", ErrUnsafeTask)
	}
	workDir := spec.WorkDir
	if workDir == "" {
		workDir = taskDirOf(cmdPath)
	}
	if workDir != "" && (hasControlChars(workDir) || !isAbsWindowsOrHostPath(workDir)) {
		return "", fmt.Errorf("%w: work_dir", ErrUnsafeTask)
	}

	doc := taskXMLDocument{
		Version: taskSchemaVersion,
		Xmlns:   taskSchemaNamespace,
		RegistrationInfo: taskRegistrationInfo{
			Description: taskDescription,
			URI:         name,
		},
		Triggers: taskTriggers{
			LogonTrigger: taskLogonTrigger{
				Repetition: taskRepetition{
					Interval:          taskWatchdogInterval,
					StopAtDurationEnd: false,
				},
				Enabled: true,
				UserId:  userID,
			},
		},
		Principals: taskPrincipals{
			Principal: taskPrincipal{
				ID:        "Author",
				UserId:    userID,
				LogonType: taskLogonInteractive,
				RunLevel:  taskRunLevelLeast,
			},
		},
		Settings: taskSettings{
			MultipleInstancesPolicy:    taskMultipleIgnoreNew,
			DisallowStartIfOnBatteries: false,
			StopIfGoingOnBatteries:     false,
			AllowHardTerminate:         true,
			StartWhenAvailable:         true,
			RunOnlyIfNetworkAvailable:  false,
			AllowStartOnDemand:         true,
			Enabled:                    true,
			Hidden:                     false,
			RunOnlyIfIdle:              false,
			WakeToRun:                  false,
			ExecutionTimeLimit:         taskExecutionUnlimited,
			Priority:                   taskDefaultPriority,
			RestartOnFailure: taskRestartOnFailure{
				Interval: taskRestartInterval,
				Count:    taskRestartCount,
			},
		},
		Actions: taskActions{
			Context: "Author",
			Exec: taskExec{
				Command:          cmdPath,
				Arguments:        args,
				WorkingDirectory: workDir,
			},
		},
	}

	body, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	header := fmt.Sprintf("<?xml version=\"1.0\" encoding=\"%s\"?>\r\n", "UTF-16")
	out := header + strings.ReplaceAll(string(body), "\n", "\r\n") + "\r\n"
	return out, nil
}

// EncodeUTF16LE encodes text as UTF-16LE prefixed with a BOM (0xFF 0xFE) as expected by schtasks /XML.
func EncodeUTF16LE(text string) []byte {
	units := utf16.Encode([]rune(text))
	buf := make([]byte, 2+len(units)*2)
	buf[0] = 0xFF
	buf[1] = 0xFE
	for i, u := range units {
		buf[2+i*2] = byte(u)
		buf[2+i*2+1] = byte(u >> 8)
	}
	return buf
}

// BuildWatchdogTaskXML generates the deterministic UTF-16LE (with BOM) Scheduled Task XML bytes.
func BuildWatchdogTaskXML(spec TaskSpec) ([]byte, error) {
	utf8XML, err := BuildWatchdogTaskXMLUTF8(spec)
	if err != nil {
		return nil, err
	}
	return EncodeUTF16LE(utf8XML), nil
}

// InstallWatchdogTask validates spec, builds the UTF-16LE Scheduled Task XML, and registers it via runner.
func InstallWatchdogTask(spec TaskSpec, runner TaskRunner) error {
	if spec.UserID == "" {
		uid, err := defaultTaskUserID()
		if err != nil {
			return err
		}
		spec.UserID = uid
	}
	if spec.Name == "" {
		name, err := WatchdogTaskNameForUser(spec.UserID)
		if err != nil {
			return err
		}
		spec.Name = name
	}
	if err := ValidateTaskName(spec.Name); err != nil {
		return err
	}
	xmlBytes, err := BuildWatchdogTaskXML(spec)
	if err != nil {
		return err
	}
	if runner == nil {
		runner = defaultTaskRunner()
	}
	return runner.CreateFromXML(spec.Name, xmlBytes)
}

// UninstallWatchdogTask validates taskName against the closed allowlist and deletes it via runner.
func UninstallWatchdogTask(taskName string, runner TaskRunner) error {
	if err := ValidateTaskName(taskName); err != nil {
		return err
	}
	if runner == nil {
		runner = defaultTaskRunner()
	}
	return runner.Delete(taskName)
}
