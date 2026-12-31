package install

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/hostpath"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	// WatchdogLaunchAgentLabel is the production per-user macOS LaunchAgent label.
	WatchdogLaunchAgentLabel = "com.crossvault.a4sx.watchdog"

	// TestLaunchAgentLabelPrefix is the closed prefix permitted for scoped verification agents.
	TestLaunchAgentLabelPrefix = "com.crossvault.a4sx.test."

	// LaunchAgentSessionAqua restricts the LaunchAgent to the interactive GUI desktop session.
	LaunchAgentSessionAqua = "Aqua"

	// DefaultLaunchAgentProcessType prevents App Nap from throttling mesh supervision.
	DefaultLaunchAgentProcessType = "Interactive"

	// DefaultLaunchAgentThrottleSeconds is the default launchd ThrottleInterval in seconds.
	DefaultLaunchAgentThrottleSeconds = 10

	minLaunchAgentThrottleSeconds = 1
	maxLaunchAgentThrottleSeconds = 3600
	// MsgLaunchAgentRefusedAsRoot, MsgLaunchAgentConsentRequired, and PromptLaunchAgentConsent
	// are generated into texts_gen.go from gen/gen_texts.py GO_TEXTS["install"].
)

type rootRefusalError struct{}

func (rootRefusalError) Error() string { return MsgLaunchAgentRefusedAsRoot }
func (rootRefusalError) Unwrap() error { return ErrUnsafeLaunchAgent }

var (
	// ErrLaunchAgentLabelDenied indicates a LaunchAgent label outside the closed a4sx namespace.
	ErrLaunchAgentLabelDenied = errors.New("launchagent_label_denied")

	// ErrUnsafeLaunchAgent indicates an unsafe path, session type, throttle, or environment variable.
	ErrUnsafeLaunchAgent = errors.New("unsafe_launchagent")

	// ErrLaunchAgentRefusedAsRoot indicates an attempt to manage a per-user LaunchAgent as root (euid == 0).
	// It wraps ErrUnsafeLaunchAgent while preserving the exact verbatim texts-3439-1 error string.
	ErrLaunchAgentRefusedAsRoot error = rootRefusalError{}

	// ErrLaunchAgentConsentRequired indicates an attempt to bootstrap a LaunchAgent without user consent.
	ErrLaunchAgentConsentRequired = errors.New(MsgLaunchAgentConsentRequired)

	// ErrLinkedLaunchAgentsDirWithPlist indicates that LaunchAgentsDir is a symlink/reparse point
	// and our LaunchAgent plist exists inside it, so uninstall refuses to follow the link.
	ErrLinkedLaunchAgentsDirWithPlist = errors.New("linked_launchagents_dir_with_plist")

	// euidFunc returns the effective UID; injectable for unit tests.
	euidFunc = os.Geteuid

	// fileOwnerUIDFunc extracts the numeric owner UID from os.FileInfo on Unix; injectable for unit tests.
	fileOwnerUIDFunc = defaultFileOwnerUID

	// currentUserHomeDirFunc returns the current user's home directory from the OS user database
	// (ignoring HOME env overrides); injectable for unit tests.
	currentUserHomeDirFunc = defaultCurrentUserHomeDir

	// allowedBundleParentsFunc returns the allowlisted parent directories for installed .app bundles;
	// injectable for unit tests.
	allowedBundleParentsFunc = defaultAllowedBundleParents

	// defaultLaunchAgentsDirFunc returns the expected per-user LaunchAgents directory;
	// injectable for unit tests.
	defaultLaunchAgentsDirFunc = DefaultLaunchAgentsDir
)

// KeepAliveMode controls the launchd KeepAlive policy in the generated plist.
type KeepAliveMode int

const (
	// KeepAliveCrashRestart restarts the process after crashes or non-zero exits (SuccessfulExit=false),
	// while respecting clean exit code 0 during intentional stops or upgrades. This is the default.
	KeepAliveCrashRestart KeepAliveMode = iota

	// KeepAliveAlways keeps the job running unconditionally (KeepAlive=true).
	KeepAliveAlways

	// KeepAliveNever disables automatic restarts (KeepAlive=false).
	KeepAliveNever
)

// LaunchAgentRunner abstracts macOS launchctl domain operations so unit tests never touch host launchd.
type LaunchAgentRunner interface {
	Bootstrap(plistPath, label string) error
	Bootout(label, plistPath string) error
	Print(label string) (string, error)
}

// LaunchAgentSpec describes a per-user macOS LaunchAgent plist.
type LaunchAgentSpec struct {
	Label                  string            // defaults to WatchdogLaunchAgentLabel; validated against closed namespace
	ProgramArguments       []string          // required; pinned per Label (argv[0] must be an allowlisted .app/Contents/MacOS binary + exact pinned args)
	WorkingDirectory       string            // optional absolute POSIX directory path
	RunAtLoad              *bool             // defaults to true
	KeepAlive              KeepAliveMode     // defaults to KeepAliveCrashRestart (SuccessfulExit=false)
	ThrottleInterval       int               // seconds; 0 defaults to DefaultLaunchAgentThrottleSeconds (10)
	LimitLoadToSessionType string            // defaults to "Aqua"; ONLY "Aqua" is permitted
	ProcessType            string            // defaults to "Interactive"; "Interactive" or "Standard"
	StandardOutPath        string            // optional user-scoped absolute POSIX path (pre-created 0600)
	StandardErrorPath      string            // optional user-scoped absolute POSIX path (pre-created 0600)
	EnvironmentVariables   map[string]string // optional clean env vars (no DYLD_* / LD_PRELOAD)
	BootstrapWithConsent   bool              // must be explicitly true to call launchctl bootstrap; default writes plist only
}

func defaultCurrentUserHomeDir() (string, error) {
	home, err := hostpath.UserHome()
	if err != nil {
		return "", err
	}
	if home == "" {
		return "", errors.New("current_user_home_empty")
	}
	return home, nil
}

// DefaultLaunchAgentsDir returns ~/Library/LaunchAgents resolved from the OS user database.
func DefaultLaunchAgentsDir() (string, error) {
	home, err := currentUserHomeDirFunc()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents"), nil
}

// DefaultMacLogsDir returns ~/Library/Logs/a4sx resolved from the OS user database.
func DefaultMacLogsDir() (string, error) {
	home, err := currentUserHomeDirFunc()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "Logs", "a4sx"), nil
}

// ValidateLaunchAgentLabel enforces the closed a4sx LaunchAgent label allowlist:
//   - com.crossvault.a4sx.watchdog
//   - com.crossvault.a4sx.test.<suffix> (lowercase alphanumeric, '.', '-', '_', max 64 chars)
func ValidateLaunchAgentLabel(label string) error {
	if label == WatchdogLaunchAgentLabel {
		return nil
	}
	if !strings.HasPrefix(label, TestLaunchAgentLabelPrefix) {
		return fmt.Errorf("%w: %q", ErrLaunchAgentLabelDenied, label)
	}
	suffix := strings.TrimPrefix(label, TestLaunchAgentLabelPrefix)
	if suffix == "" || len(suffix) > 64 || strings.HasPrefix(suffix, ".") || strings.HasSuffix(suffix, ".") || strings.Contains(suffix, "..") {
		return fmt.Errorf("%w: %q", ErrLaunchAgentLabelDenied, label)
	}
	for _, r := range suffix {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_') {
			return fmt.Errorf("%w: %q", ErrLaunchAgentLabelDenied, label)
		}
	}
	return nil
}

func isSafePOSIXAbsPath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") || hasControlChars(p) || strings.ContainsRune(p, 0) {
		return false
	}
	if strings.ContainsRune(p, '\\') {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// isAllowedLaunchAgentProgram enforces a strict allowlist on ProgramArguments[0]:
// only clean absolute POSIX paths matching .../<name>.app/Contents/MacOS/{a4sx,a4sx-mesh,a4sx-ipc-proxy}
// are permitted. Shells, interpreters, and arbitrary binaries (/bin/sh, /bin/zsh, /usr/bin/osascript,
// /usr/bin/env, etc.) are rejected.
func isAllowedLaunchAgentProgram(p string) bool {
	if !isSafePOSIXAbsPath(p) {
		return false
	}
	if path.Clean(p) != p {
		return false
	}
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(segs) < 4 {
		return false
	}
	n := len(segs)
	bin := segs[n-1]
	switch bin {
	case "a4sx", "a4sx-mesh", "a4sx-ipc-proxy", "a4sx-watchdog", "a4sx-recover":
	default:
		return false
	}
	if segs[n-2] != "MacOS" || segs[n-3] != "Contents" {
		return false
	}
	appDir := segs[n-4]
	if !strings.HasSuffix(appDir, ".app") || len(appDir) <= len(".app") {
		return false
	}
	return true
}

// launchAgentProgramPin defines an allowed (executable basename, exact argument list) pair
// for a LaunchAgent label class.
type launchAgentProgramPin struct {
	binary string
	args   []string
}

var (
	// watchdogLaunchAgentProgramPins enumerates the exact ProgramArguments shapes
	// permitted for the production WatchdogLaunchAgentLabel ("com.crossvault.a4sx.watchdog").
	watchdogLaunchAgentProgramPins = []launchAgentProgramPin{
		{binary: "a4sx", args: []string{"orchestrate"}},
		{binary: "a4sx", args: []string{"orchestrate", "--no-tray"}},
		{binary: "a4sx-watchdog", args: nil},
	}

	// testLaunchAgentProgramPins enumerates the exact ProgramArguments shapes
	// permitted for scoped verification labels under TestLaunchAgentLabelPrefix.
	testLaunchAgentProgramPins = []launchAgentProgramPin{
		{binary: "a4sx", args: nil},
		{binary: "a4sx", args: []string{"orchestrate"}},
		{binary: "a4sx", args: []string{"orchestrate", "--no-tray"}},
		{binary: "a4sx-mesh", args: nil},
		{binary: "a4sx-mesh", args: []string{"--hidden"}},
		{binary: "a4sx-ipc-proxy", args: nil},
		{binary: "a4sx-watchdog", args: nil},
	}
)

func matchLaunchAgentProgramPins(bin string, args []string, pins []launchAgentProgramPin) bool {
	for _, pin := range pins {
		if pin.binary != bin || len(pin.args) != len(args) {
			continue
		}
		matched := true
		for i := range pin.args {
			if pin.args[i] != args[i] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// ValidateLaunchAgentProgramArguments enforces fail-closed pinning of ProgramArguments
// per allowed LaunchAgent label. Unknown/unsupported labels are rejected with
// ErrLaunchAgentLabelDenied; empty, non-allowlisted, or mismatched executable/argument
// shapes are rejected with ErrUnsafeLaunchAgent.
func ValidateLaunchAgentProgramArguments(label string, programArgs []string) error {
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return err
	}
	if len(programArgs) == 0 {
		return fmt.Errorf("%w: program_arguments_empty", ErrUnsafeLaunchAgent)
	}
	prog := programArgs[0]
	if !isAllowedLaunchAgentProgram(prog) {
		return fmt.Errorf("%w: program_path", ErrUnsafeLaunchAgent)
	}
	for _, arg := range programArgs[1:] {
		if hasControlChars(arg) || strings.ContainsRune(arg, 0) {
			return fmt.Errorf("%w: program_arg", ErrUnsafeLaunchAgent)
		}
	}

	bin := path.Base(prog)
	args := programArgs[1:]
	var pins []launchAgentProgramPin
	switch {
	case label == WatchdogLaunchAgentLabel:
		pins = watchdogLaunchAgentProgramPins
	case strings.HasPrefix(label, TestLaunchAgentLabelPrefix):
		pins = testLaunchAgentProgramPins
	default:
		return fmt.Errorf("%w: %q", ErrLaunchAgentLabelDenied, label)
	}
	if bin == "a4sx-recover" {
		return validateRecoverLaunchAgentArgs(prog, args, pins)
	}
	if !matchLaunchAgentProgramPins(bin, args, pins) {
		return fmt.Errorf("%w: program_arguments_label_mismatch", ErrUnsafeLaunchAgent)
	}
	return nil
}

func validateRecoverLaunchAgentArgs(recoverProg string, args []string, pins []launchAgentProgramPin) error {
	// Exact pinned shape: --install-dir <MacOSDir> --watchdog <MacOSDir>/<wdBin> -- <pinned args...>
	if len(args) < 5 || args[0] != "--install-dir" || args[2] != "--watchdog" || args[4] != "--" {
		return fmt.Errorf("%w: program_arguments_label_mismatch", ErrUnsafeLaunchAgent)
	}
	recoverDir := path.Dir(recoverProg)
	if args[1] != recoverDir {
		return fmt.Errorf("%w: program_arguments_label_mismatch", ErrUnsafeLaunchAgent)
	}
	wdProg := args[3]
	if !isAllowedLaunchAgentProgram(wdProg) || path.Dir(wdProg) != recoverDir {
		return fmt.Errorf("%w: program_arguments_label_mismatch", ErrUnsafeLaunchAgent)
	}
	wdBin := path.Base(wdProg)
	if wdBin == "a4sx-recover" {
		return fmt.Errorf("%w: program_arguments_label_mismatch", ErrUnsafeLaunchAgent)
	}
	innerArgs := args[5:]
	if !matchLaunchAgentProgramPins(wdBin, innerArgs, pins) {
		return fmt.Errorf("%w: program_arguments_label_mismatch", ErrUnsafeLaunchAgent)
	}
	return nil
}

// WatchdogLaunchAgentProgramArguments builds ProgramArguments for the single
// macOS host-watchdog LaunchAgent. When RollbackJournalEnabled() is false it
// returns [watchdogProg, watchdogArgs...] unchanged. When RollbackJournalEnabled()
// is true and a regular non-symlink a4sx-recover binary exists beside watchdogProg,
// it returns:
//
//	[<dir>/a4sx-recover, --install-dir, <dir>, --watchdog, <watchdogProg>, --, <watchdogArgs...>]
func WatchdogLaunchAgentProgramArguments(watchdogProg string, watchdogArgs []string) []string {
	return watchdogLaunchAgentProgramArguments(watchdogProg, watchdogProg, watchdogArgs)
}

func watchdogLaunchAgentProgramArguments(watchdogProg, watchdogDiskPath string, watchdogArgs []string) []string {
	if RollbackJournalEnabled() && path.Base(watchdogProg) != "a4sx-recover" {
		checkPath := watchdogDiskPath
		if checkPath == "" {
			checkPath = watchdogProg
		}
		recoverDisk := filepath.Join(filepath.Dir(checkPath), "a4sx-recover")
		if fi, err := os.Lstat(recoverDisk); err == nil &&
			fi.Mode()&os.ModeSymlink == 0 &&
			!isReparseOrSymlink(recoverDisk) &&
			fi.Mode().IsRegular() &&
			validateTaskExeSecurity(recoverDisk) == nil {
			progDir := path.Dir(watchdogProg)
			recoverProg := path.Join(progDir, "a4sx-recover")
			out := make([]string, 0, 6+len(watchdogArgs))
			out = append(out, recoverProg, "--install-dir", progDir, "--watchdog", watchdogProg, "--")
			out = append(out, watchdogArgs...)
			return out
		}
	}
	out := make([]string, 0, 1+len(watchdogArgs))
	out = append(out, watchdogProg)
	out = append(out, watchdogArgs...)
	return out
}

func defaultAllowedBundleParents() []string {
	parents := []string{"/Applications"}
	if home, err := currentUserHomeDirFunc(); err == nil && home != "" && strings.HasPrefix(home, "/") {
		parents = append(parents, path.Clean(home)+"/Applications")
	}
	return parents
}

func isPathUnderAllowedBundleParent(resolvedProg string) bool {
	if !isAllowedLaunchAgentProgram(resolvedProg) {
		return false
	}
	// Strip /Contents/MacOS/<bin> to get .../<name>.app, then take its parent directory.
	appDir := path.Dir(path.Dir(path.Dir(resolvedProg)))
	bundleParent := path.Dir(appDir)
	for _, allowed := range allowedBundleParentsFunc() {
		cleanAllowed := path.Clean(allowed)
		if cleanAllowed == "" || !strings.HasPrefix(cleanAllowed, "/") {
			continue
		}
		if resolvedAllowed, err := filepath.EvalSymlinks(cleanAllowed); err == nil {
			cleanAllowed = path.Clean(filepath.ToSlash(resolvedAllowed))
		}
		if bundleParent == cleanAllowed {
			return true
		}
	}
	return false
}

func isTrustedLaunchAgentOwner(fi os.FileInfo) bool {
	uid, ok := fileOwnerUIDFunc(fi)
	if !ok {
		return false
	}
	return uid == euidFunc() || uid == 0
}

// validateLaunchAgentBinaryOnDisk verifies on Unix hosts that prog:
//  1. has no symlink in any path component (Lstat walk + EvalSymlinks match),
//  2. resolves to an allowlisted installed .app bundle parent directory,
//  3. has parent directories from the bundle parent down to Contents/MacOS owned by
//     euidFunc() or root (0) and not group- or other-writable (with /Applications itself
//     allowed when group-writable, as stock macOS uses 0775 root:admin),
//  4. is a regular file owned by euidFunc() or root (0), and
//  5. is not group- or other-writable (mode & 0o022 == 0).
func validateLaunchAgentBinaryOnDisk(prog string) error {
	if !isAllowedLaunchAgentProgram(prog) {
		return fmt.Errorf("%w: program_path", ErrUnsafeLaunchAgent)
	}
	if runtime.GOOS == "windows" {
		if !isPathUnderAllowedBundleParent(prog) {
			return fmt.Errorf("%w: program_bundle_root", ErrUnsafeLaunchAgent)
		}
		return nil
	}

	// Walk every path component from "/" down to prog via Lstat to reject any symlink,
	// and validate directory ownership/permissions from the bundle parent down to Contents/MacOS.
	segs := strings.Split(strings.TrimPrefix(prog, "/"), "/")
	bundleParentIdx := len(segs) - 5
	if bundleParentIdx < 0 {
		bundleParentIdx = 0
	}
	cur := ""
	var leafInfo os.FileInfo
	for i, seg := range segs {
		cur += "/" + seg
		fi, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("%w: program_lstat", ErrUnsafeLaunchAgent)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: program_symlink", ErrUnsafeLaunchAgent)
		}
		if i == len(segs)-1 {
			leafInfo = fi
			continue
		}
		if i >= bundleParentIdx {
			if !fi.IsDir() {
				return fmt.Errorf("%w: program_dir_not_dir", ErrUnsafeLaunchAgent)
			}
			if !isTrustedLaunchAgentOwner(fi) {
				return fmt.Errorf("%w: program_dir_owner", ErrUnsafeLaunchAgent)
			}
			// Stock macOS /Applications is 0775 root:admin; allow group-writable on /Applications
			// itself (still rejecting world-writable), and require mode & 0o022 == 0 everywhere else.
			if cur == "/Applications" {
				if fi.Mode().Perm()&0o002 != 0 {
					return fmt.Errorf("%w: program_dir_writable", ErrUnsafeLaunchAgent)
				}
			} else if fi.Mode().Perm()&0o022 != 0 {
				return fmt.Errorf("%w: program_dir_writable", ErrUnsafeLaunchAgent)
			}
		}
	}

	resolved, err := filepath.EvalSymlinks(prog)
	if err != nil {
		return fmt.Errorf("%w: program_realpath", ErrUnsafeLaunchAgent)
	}
	resolvedSlash := path.Clean(filepath.ToSlash(resolved))
	if resolvedSlash != prog || !isPathUnderAllowedBundleParent(resolvedSlash) {
		return fmt.Errorf("%w: program_bundle_root", ErrUnsafeLaunchAgent)
	}

	if leafInfo == nil || !leafInfo.Mode().IsRegular() {
		return fmt.Errorf("%w: program_not_regular", ErrUnsafeLaunchAgent)
	}
	if leafInfo.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: program_writable", ErrUnsafeLaunchAgent)
	}
	if !isTrustedLaunchAgentOwner(leafInfo) {
		return fmt.Errorf("%w: program_owner", ErrUnsafeLaunchAgent)
	}
	return nil
}

func isSystemRestrictedLogPath(p string) bool {
	if p == "/" {
		return true
	}
	prefixes := []string{
		"/System",
		"/Library",
		"/etc",
		"/private/etc",
		"/usr",
		"/bin",
		"/sbin",
		"/dev",
		"/proc",
		"/var/log",
		"/private/var/log",
		"/var/root",
		"/private/var/root",
		"/var/db",
		"/private/var/db",
	}
	for _, pref := range prefixes {
		if p == pref || strings.HasPrefix(p, pref+"/") {
			return true
		}
	}
	return false
}

func validateLaunchAgentEnvKey(k string) bool {
	if k == "" || len(k) > 128 {
		return false
	}
	for i, r := range k {
		ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_' || (i > 0 && r >= '0' && r <= '9')
		if !ok {
			return false
		}
	}
	upper := strings.ToUpper(k)
	if strings.HasPrefix(upper, "DYLD_") || upper == "LD_PRELOAD" || upper == "LD_LIBRARY_PATH" {
		return false
	}
	return true
}

func normalizeLaunchAgentSpec(spec LaunchAgentSpec) (LaunchAgentSpec, error) {
	if spec.Label == "" {
		spec.Label = WatchdogLaunchAgentLabel
	}
	if err := ValidateLaunchAgentLabel(spec.Label); err != nil {
		return LaunchAgentSpec{}, err
	}
	if err := ValidateLaunchAgentProgramArguments(spec.Label, spec.ProgramArguments); err != nil {
		return LaunchAgentSpec{}, err
	}
	if spec.WorkingDirectory != "" && !isSafePOSIXAbsPath(spec.WorkingDirectory) {
		return LaunchAgentSpec{}, fmt.Errorf("%w: working_directory", ErrUnsafeLaunchAgent)
	}
	if spec.LimitLoadToSessionType == "" {
		spec.LimitLoadToSessionType = LaunchAgentSessionAqua
	}
	if spec.LimitLoadToSessionType != LaunchAgentSessionAqua {
		return LaunchAgentSpec{}, fmt.Errorf("%w: session_type_%q", ErrUnsafeLaunchAgent, spec.LimitLoadToSessionType)
	}
	if spec.ProcessType == "" {
		spec.ProcessType = DefaultLaunchAgentProcessType
	}
	if spec.ProcessType != "Interactive" && spec.ProcessType != "Standard" {
		return LaunchAgentSpec{}, fmt.Errorf("%w: process_type_%q", ErrUnsafeLaunchAgent, spec.ProcessType)
	}
	if spec.KeepAlive != KeepAliveCrashRestart && spec.KeepAlive != KeepAliveAlways && spec.KeepAlive != KeepAliveNever {
		return LaunchAgentSpec{}, fmt.Errorf("%w: keep_alive_mode", ErrUnsafeLaunchAgent)
	}
	if spec.ThrottleInterval == 0 {
		spec.ThrottleInterval = DefaultLaunchAgentThrottleSeconds
	}
	if spec.ThrottleInterval < minLaunchAgentThrottleSeconds || spec.ThrottleInterval > maxLaunchAgentThrottleSeconds {
		return LaunchAgentSpec{}, fmt.Errorf("%w: throttle_interval_%d", ErrUnsafeLaunchAgent, spec.ThrottleInterval)
	}
	if spec.StandardOutPath != "" {
		if !isSafePOSIXAbsPath(spec.StandardOutPath) || isSystemRestrictedLogPath(spec.StandardOutPath) {
			return LaunchAgentSpec{}, fmt.Errorf("%w: stdout_path", ErrUnsafeLaunchAgent)
		}
	}
	if spec.StandardErrorPath != "" {
		if !isSafePOSIXAbsPath(spec.StandardErrorPath) || isSystemRestrictedLogPath(spec.StandardErrorPath) {
			return LaunchAgentSpec{}, fmt.Errorf("%w: stderr_path", ErrUnsafeLaunchAgent)
		}
	}
	for k, v := range spec.EnvironmentVariables {
		if !validateLaunchAgentEnvKey(k) || hasControlChars(v) || strings.ContainsRune(v, 0) {
			return LaunchAgentSpec{}, fmt.Errorf("%w: env_%q", ErrUnsafeLaunchAgent, k)
		}
	}
	return spec, nil
}

// BuildLaunchAgentPlistXML generates a deterministic Apple Property List 1.0 XML document
// for a per-user GUI (Aqua) LaunchAgent.
func BuildLaunchAgentPlistXML(spec LaunchAgentSpec) ([]byte, error) {
	s, err := normalizeLaunchAgentSpec(spec)
	if err != nil {
		return nil, err
	}

	runAtLoad := true
	if s.RunAtLoad != nil {
		runAtLoad = *s.RunAtLoad
	}

	var buf bytes.Buffer
	writePlistHeader(&buf)
	buf.WriteString("<dict>\n")

	// Keys emitted in strict lexicographical order for byte-for-byte determinism.
	if len(s.EnvironmentVariables) > 0 {
		envKeys := make([]string, 0, len(s.EnvironmentVariables))
		for k := range s.EnvironmentVariables {
			envKeys = append(envKeys, k)
		}
		sort.Strings(envKeys)
		buf.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n")
		for _, k := range envKeys {
			if err := writePlistKeyString(&buf, "\t\t", k, s.EnvironmentVariables[k]); err != nil {
				return nil, err
			}
		}
		buf.WriteString("\t</dict>\n")
	}

	switch s.KeepAlive {
	case KeepAliveCrashRestart:
		buf.WriteString("\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n")
	case KeepAliveAlways:
		if err := writePlistKeyBool(&buf, "\t", "KeepAlive", true); err != nil {
			return nil, err
		}
	case KeepAliveNever:
		if err := writePlistKeyBool(&buf, "\t", "KeepAlive", false); err != nil {
			return nil, err
		}
	}

	if err := writePlistKeyString(&buf, "\t", "Label", s.Label); err != nil {
		return nil, err
	}
	if err := writePlistKeyString(&buf, "\t", "LimitLoadToSessionType", s.LimitLoadToSessionType); err != nil {
		return nil, err
	}
	if err := writePlistKeyString(&buf, "\t", "ProcessType", s.ProcessType); err != nil {
		return nil, err
	}

	buf.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, arg := range s.ProgramArguments {
		ea, err := xmlEscapeString(arg)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&buf, "\t\t<string>%s</string>\n", ea)
	}
	buf.WriteString("\t</array>\n")

	if err := writePlistKeyBool(&buf, "\t", "RunAtLoad", runAtLoad); err != nil {
		return nil, err
	}
	if s.StandardErrorPath != "" {
		if err := writePlistKeyString(&buf, "\t", "StandardErrorPath", s.StandardErrorPath); err != nil {
			return nil, err
		}
	}
	if s.StandardOutPath != "" {
		if err := writePlistKeyString(&buf, "\t", "StandardOutPath", s.StandardOutPath); err != nil {
			return nil, err
		}
	}
	fmt.Fprintf(&buf, "\t<key>ThrottleInterval</key>\n\t<integer>%d</integer>\n", s.ThrottleInterval)
	if s.WorkingDirectory != "" {
		if err := writePlistKeyString(&buf, "\t", "WorkingDirectory", s.WorkingDirectory); err != nil {
			return nil, err
		}
	}

	buf.WriteString("</dict>\n</plist>\n")
	return buf.Bytes(), nil
}

// EnsurePrivateLogFile creates the parent directory with 0700 permissions and pre-creates
// the target log file with 0600 permissions without following symlinks.
func EnsurePrivateLogFile(logPath string) error {
	if logPath == "" || hasControlChars(logPath) || strings.ContainsRune(logPath, 0) {
		return fmt.Errorf("%w: log_path", ErrUnsafeLaunchAgent)
	}
	absPath, err := filepath.Abs(logPath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	parent := filepath.Dir(absPath)
	if home, herr := currentUserHomeDirFunc(); herr == nil && home != "" {
		cleanHome := filepath.Clean(home)
		if filepath.Clean(parent) == cleanHome {
			return fmt.Errorf("%w: log_parent_is_home", ErrUnsafePath)
		}
	}
	if isReparseOrSymlink(parent) || isReparseOrSymlink(absPath) {
		return fmt.Errorf("%w: %s", ErrUnsafePath, absPath)
	}
	checkPathNotRealForTest("log", absPath)
	if fi, statErr := os.Lstat(parent); statErr != nil {
		if !os.IsNotExist(statErr) {
			return fmt.Errorf("%w: %v", ErrUnsafePath, statErr)
		}
		// Create any missing ancestor directories (e.g. ~/Library/Logs) with standard 0755,
		// and restrict only our dedicated leaf log directory to 0700.
		if err := os.MkdirAll(filepath.Dir(parent), 0o755); err != nil {
			return fmt.Errorf("%w: %v", ErrUnsafePath, err)
		}
		if err := os.Mkdir(parent, 0o700); err != nil && !os.IsExist(err) {
			return fmt.Errorf("%w: %v", ErrUnsafePath, err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(parent, 0o700); err != nil {
				return fmt.Errorf("%w: %v", ErrUnsafePath, err)
			}
		}
	} else {
		if !fi.IsDir() {
			return fmt.Errorf("%w: log_parent_not_dir", ErrUnsafePath)
		}
		// Never chmod an arbitrary existing user directory; only tighten permissions on
		// a dedicated a4sx-owned log subdirectory.
		if runtime.GOOS != "windows" && strings.Contains(strings.ToLower(filepath.Base(parent)), "a4sx") {
			if err := os.Chmod(parent, 0o700); err != nil {
				return fmt.Errorf("%w: %v", ErrUnsafePath, err)
			}
		}
	}
	f, err := pf.OpenNoFollow(absPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return err
		}
	}
	return f.Close()
}

// LaunchAgentPlistPath returns the canonical <plistDir>/<label>.plist path after label validation.
func LaunchAgentPlistPath(plistDir, label string) (string, error) {
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return "", err
	}
	if plistDir == "" {
		var err error
		plistDir, err = DefaultLaunchAgentsDir()
		if err != nil {
			return "", err
		}
	}
	absDir, err := filepath.Abs(plistDir)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	return filepath.Join(absDir, label+".plist"), nil
}

// InstallLaunchAgent validates spec, refuses execution as root (euid == 0), pre-creates
// private 0600 log files (on Unix hosts), and atomically writes <plistDir>/<label>.plist
// with 0600 permissions. It only registers the agent via runner.Bootstrap when
// spec.BootstrapWithConsent is explicitly true.
func InstallLaunchAgent(spec LaunchAgentSpec, plistDir string, runner LaunchAgentRunner) (string, error) {
	if euidFunc() == 0 {
		return "", ErrLaunchAgentRefusedAsRoot
	}
	s, err := normalizeLaunchAgentSpec(spec)
	if err != nil {
		return "", err
	}
	if err := validateLaunchAgentProgramOnDisk(s.ProgramArguments); err != nil {
		return "", err
	}
	plistBytes, err := BuildLaunchAgentPlistXML(s)
	if err != nil {
		return "", err
	}
	plistPath, err := LaunchAgentPlistPath(plistDir, s.Label)
	if err != nil {
		return "", err
	}
	absDir := filepath.Dir(plistPath)
	if isReparseOrSymlink(absDir) || isReparseOrSymlink(plistPath) {
		return "", fmt.Errorf("%w: %s", ErrUnsafePath, plistPath)
	}
	checkPathNotRealForTest("mac launchagent plist", plistPath)
	if err := os.MkdirAll(absDir, 0o755); err != nil {
		return "", err
	}

	// Pre-create private 0600 log files on Unix hosts before launchd opens them.
	if runtime.GOOS != "windows" {
		if s.StandardOutPath != "" {
			if err := EnsurePrivateLogFile(s.StandardOutPath); err != nil {
				return "", err
			}
		}
		if s.StandardErrorPath != "" {
			if err := EnsurePrivateLogFile(s.StandardErrorPath); err != nil {
				return "", err
			}
		}
	}

	tmp, err := createPrivateTemp(absDir, "a4sx-plist-")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(plistBytes); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return "", err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, plistPath); err != nil {
		return "", err
	}
	cleanup = false

	if s.BootstrapWithConsent {
		if err := BootstrapLaunchAgent(plistPath, s.Label, true, runner); err != nil {
			return plistPath, err
		}
	}
	return plistPath, nil
}

const maxLaunchAgentPlistBytes = 1 << 20 // 1 MiB

func readPlistEmptyTagEnd(dec *xml.Decoder, local string) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
	}
	ee, ok := tok.(xml.EndElement)
	if !ok || ee.Name.Local != local {
		return fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
	}
	return nil
}

func readPlistBool(dec *xml.Decoder, elem xml.StartElement) (bool, error) {
	switch elem.Name.Local {
	case "true":
		return true, readPlistEmptyTagEnd(dec, "true")
	case "false":
		return false, readPlistEmptyTagEnd(dec, "false")
	default:
		return false, fmt.Errorf("%w: plist_bool_type", ErrUnsafeLaunchAgent)
	}
}

func readPlistString(dec *xml.Decoder, elem xml.StartElement) (string, error) {
	if elem.Name.Local != "string" {
		return "", fmt.Errorf("%w: plist_string_type", ErrUnsafeLaunchAgent)
	}
	var s string
	if err := dec.DecodeElement(&s, &elem); err != nil {
		return "", fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
	}
	return s, nil
}

func readPlistNextStartOrEnd(dec *xml.Decoder) (xml.Token, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
		}
		switch t := tok.(type) {
		case xml.StartElement, xml.EndElement:
			return t, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return nil, fmt.Errorf("%w: plist_unexpected_chardata", ErrUnsafeLaunchAgent)
			}
		default:
			return nil, fmt.Errorf("%w: plist_unexpected_token", ErrUnsafeLaunchAgent)
		}
	}
}

func readPlistKeepAlive(dec *xml.Decoder, elem xml.StartElement) (KeepAliveMode, error) {
	switch elem.Name.Local {
	case "true":
		return KeepAliveAlways, readPlistEmptyTagEnd(dec, "true")
	case "false":
		return KeepAliveNever, readPlistEmptyTagEnd(dec, "false")
	case "dict":
		tok, err := readPlistNextStartOrEnd(dec)
		if err != nil {
			return 0, err
		}
		ke, ok := tok.(xml.StartElement)
		if !ok || ke.Name.Local != "key" {
			return 0, fmt.Errorf("%w: plist_keepalive_key", ErrUnsafeLaunchAgent)
		}
		var k string
		if err := dec.DecodeElement(&k, &ke); err != nil {
			return 0, fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
		}
		if k != "SuccessfulExit" {
			return 0, fmt.Errorf("%w: plist_keepalive_key", ErrUnsafeLaunchAgent)
		}
		vtok, err := readPlistNextStartOrEnd(dec)
		if err != nil {
			return 0, err
		}
		ve, ok := vtok.(xml.StartElement)
		if !ok {
			return 0, fmt.Errorf("%w: plist_keepalive_value", ErrUnsafeLaunchAgent)
		}
		b, err := readPlistBool(dec, ve)
		if err != nil || b {
			return 0, fmt.Errorf("%w: plist_keepalive_value", ErrUnsafeLaunchAgent)
		}
		etok, err := readPlistNextStartOrEnd(dec)
		if err != nil {
			return 0, err
		}
		if ee, ok := etok.(xml.EndElement); !ok || ee.Name.Local != "dict" {
			return 0, fmt.Errorf("%w: plist_keepalive_extra", ErrUnsafeLaunchAgent)
		}
		return KeepAliveCrashRestart, nil
	default:
		return 0, fmt.Errorf("%w: plist_keepalive_type", ErrUnsafeLaunchAgent)
	}
}

func readPlistEnvDict(dec *xml.Decoder, elem xml.StartElement) (map[string]string, error) {
	if elem.Name.Local != "dict" {
		return nil, fmt.Errorf("%w: plist_env_type", ErrUnsafeLaunchAgent)
	}
	env := make(map[string]string)
	for {
		tok, err := readPlistNextStartOrEnd(dec)
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local != "dict" {
				return nil, fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
			}
			return env, nil
		case xml.StartElement:
			if t.Name.Local != "key" {
				return nil, fmt.Errorf("%w: plist_env_key", ErrUnsafeLaunchAgent)
			}
			var k string
			if err := dec.DecodeElement(&k, &t); err != nil {
				return nil, fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
			}
			if _, dup := env[k]; dup {
				return nil, fmt.Errorf("%w: plist_env_duplicate", ErrUnsafeLaunchAgent)
			}
			vtok, err := readPlistNextStartOrEnd(dec)
			if err != nil {
				return nil, err
			}
			ve, ok := vtok.(xml.StartElement)
			if !ok {
				return nil, fmt.Errorf("%w: plist_env_value", ErrUnsafeLaunchAgent)
			}
			v, err := readPlistString(dec, ve)
			if err != nil {
				return nil, err
			}
			env[k] = v
		}
	}
}

func readPlistStringArray(dec *xml.Decoder, elem xml.StartElement) ([]string, error) {
	if elem.Name.Local != "array" {
		return nil, fmt.Errorf("%w: plist_program_arguments_type", ErrUnsafeLaunchAgent)
	}
	var out []string
	for {
		tok, err := readPlistNextStartOrEnd(dec)
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local != "array" {
				return nil, fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
			}
			return out, nil
		case xml.StartElement:
			s, err := readPlistString(dec, t)
			if err != nil {
				return nil, fmt.Errorf("%w: plist_program_arguments_elem", ErrUnsafeLaunchAgent)
			}
			out = append(out, s)
		}
	}
}

// parseAndValidateLaunchAgentPlist strictly parses an Apple Property List 1.0 XML document,
// requiring strictly one top-level <dict> inside <plist> followed by </plist> and EOF,
// rejecting any unknown or duplicate keys, requiring Label == expectedLabel, validating
// all fields via normalizeLaunchAgentSpec, and verifying canonical round-trip equality
// with BuildLaunchAgentPlistXML.
func parseAndValidateLaunchAgentPlist(data []byte, expectedLabel string) (LaunchAgentSpec, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var root xml.StartElement
	for {
		tok, err := dec.Token()
		if err != nil {
			return LaunchAgentSpec{}, fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			root = t
		case xml.ProcInst, xml.Directive:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return LaunchAgentSpec{}, fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
			}
			continue
		default:
			return LaunchAgentSpec{}, fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
		}
		break
	}
	if root.Name.Local != "plist" {
		return LaunchAgentSpec{}, fmt.Errorf("%w: plist_root", ErrUnsafeLaunchAgent)
	}

	dtok, err := readPlistNextStartOrEnd(dec)
	if err != nil {
		return LaunchAgentSpec{}, err
	}
	dictElem, ok := dtok.(xml.StartElement)
	if !ok || dictElem.Name.Local != "dict" {
		return LaunchAgentSpec{}, fmt.Errorf("%w: plist_missing_dict", ErrUnsafeLaunchAgent)
	}

	var spec LaunchAgentSpec
	seenKeys := make(map[string]bool)
dictLoop:
	for {
		tok, err := readPlistNextStartOrEnd(dec)
		if err != nil {
			return LaunchAgentSpec{}, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local != "dict" {
				return LaunchAgentSpec{}, fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
			}
			break dictLoop
		case xml.StartElement:
			if t.Name.Local != "key" {
				return LaunchAgentSpec{}, fmt.Errorf("%w: plist_expected_key", ErrUnsafeLaunchAgent)
			}
			var keyName string
			if err := dec.DecodeElement(&keyName, &t); err != nil {
				return LaunchAgentSpec{}, fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
			}
			if seenKeys[keyName] {
				return LaunchAgentSpec{}, fmt.Errorf("%w: plist_duplicate_key_%q", ErrUnsafeLaunchAgent, keyName)
			}
			seenKeys[keyName] = true

			vtok, err := readPlistNextStartOrEnd(dec)
			if err != nil {
				return LaunchAgentSpec{}, err
			}
			valElem, ok := vtok.(xml.StartElement)
			if !ok {
				return LaunchAgentSpec{}, fmt.Errorf("%w: plist_missing_value", ErrUnsafeLaunchAgent)
			}

			switch keyName {
			case "EnvironmentVariables":
				env, err := readPlistEnvDict(dec, valElem)
				if err != nil {
					return LaunchAgentSpec{}, err
				}
				spec.EnvironmentVariables = env
			case "KeepAlive":
				ka, err := readPlistKeepAlive(dec, valElem)
				if err != nil {
					return LaunchAgentSpec{}, err
				}
				spec.KeepAlive = ka
			case "Label":
				v, err := readPlistString(dec, valElem)
				if err != nil {
					return LaunchAgentSpec{}, err
				}
				spec.Label = v
			case "LimitLoadToSessionType":
				v, err := readPlistString(dec, valElem)
				if err != nil {
					return LaunchAgentSpec{}, err
				}
				spec.LimitLoadToSessionType = v
			case "ProcessType":
				v, err := readPlistString(dec, valElem)
				if err != nil {
					return LaunchAgentSpec{}, err
				}
				spec.ProcessType = v
			case "ProgramArguments":
				args, err := readPlistStringArray(dec, valElem)
				if err != nil {
					return LaunchAgentSpec{}, err
				}
				spec.ProgramArguments = args
			case "RunAtLoad":
				b, err := readPlistBool(dec, valElem)
				if err != nil {
					return LaunchAgentSpec{}, err
				}
				spec.RunAtLoad = &b
			case "StandardErrorPath":
				v, err := readPlistString(dec, valElem)
				if err != nil {
					return LaunchAgentSpec{}, err
				}
				spec.StandardErrorPath = v
			case "StandardOutPath":
				v, err := readPlistString(dec, valElem)
				if err != nil {
					return LaunchAgentSpec{}, err
				}
				spec.StandardOutPath = v
			case "ThrottleInterval":
				if valElem.Name.Local != "integer" {
					return LaunchAgentSpec{}, fmt.Errorf("%w: plist_throttle_type", ErrUnsafeLaunchAgent)
				}
				var rawInt string
				if err := dec.DecodeElement(&rawInt, &valElem); err != nil {
					return LaunchAgentSpec{}, fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
				}
				n, err := strconv.Atoi(rawInt)
				if err != nil {
					return LaunchAgentSpec{}, fmt.Errorf("%w: plist_throttle_value", ErrUnsafeLaunchAgent)
				}
				spec.ThrottleInterval = n
			case "WorkingDirectory":
				v, err := readPlistString(dec, valElem)
				if err != nil {
					return LaunchAgentSpec{}, err
				}
				spec.WorkingDirectory = v
			default:
				return LaunchAgentSpec{}, fmt.Errorf("%w: plist_unknown_key_%q", ErrUnsafeLaunchAgent, keyName)
			}
		}
	}

	// Strictly require </plist> immediately after the single top-level </dict> (no second <dict>).
	ptok, err := readPlistNextStartOrEnd(dec)
	if err != nil {
		return LaunchAgentSpec{}, err
	}
	if pe, ok := ptok.(xml.EndElement); !ok || pe.Name.Local != "plist" {
		return LaunchAgentSpec{}, fmt.Errorf("%w: plist_trailing_element", ErrUnsafeLaunchAgent)
	}

	// Strictly require EOF after </plist> (only trailing whitespace allowed).
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return LaunchAgentSpec{}, fmt.Errorf("%w: plist_xml", ErrUnsafeLaunchAgent)
		}
		if cd, ok := tok.(xml.CharData); !ok || len(bytes.TrimSpace(cd)) != 0 {
			return LaunchAgentSpec{}, fmt.Errorf("%w: plist_trailing_content", ErrUnsafeLaunchAgent)
		}
	}

	if !seenKeys["Label"] || spec.Label != expectedLabel {
		return LaunchAgentSpec{}, fmt.Errorf("%w: plist_label_mismatch", ErrUnsafeLaunchAgent)
	}
	if !seenKeys["ProgramArguments"] || len(spec.ProgramArguments) == 0 {
		return LaunchAgentSpec{}, fmt.Errorf("%w: plist_program_arguments_empty", ErrUnsafeLaunchAgent)
	}
	normalized, err := normalizeLaunchAgentSpec(spec)
	if err != nil {
		return LaunchAgentSpec{}, err
	}
	rebuilt, err := BuildLaunchAgentPlistXML(normalized)
	if err != nil {
		return LaunchAgentSpec{}, err
	}
	if !bytes.Equal(rebuilt, data) {
		return LaunchAgentSpec{}, fmt.Errorf("%w: plist_noncanonical", ErrUnsafeLaunchAgent)
	}
	return normalized, nil
}

func validateLaunchAgentPlistForBootstrap(plistPath, label string) error {
	if plistPath == "" || hasControlChars(plistPath) || strings.ContainsRune(plistPath, 0) || !filepath.IsAbs(plistPath) {
		return fmt.Errorf("%w: plist_path", ErrUnsafeLaunchAgent)
	}
	expectedDir, err := defaultLaunchAgentsDirFunc()
	if err != nil || expectedDir == "" {
		return fmt.Errorf("%w: plist_dir", ErrUnsafeLaunchAgent)
	}
	expectedPath, err := LaunchAgentPlistPath(expectedDir, label)
	if err != nil {
		return err
	}
	if filepath.Clean(plistPath) != filepath.Clean(expectedPath) {
		return fmt.Errorf("%w: plist_path", ErrUnsafeLaunchAgent)
	}
	if isReparseOrSymlink(filepath.Dir(plistPath)) || isReparseOrSymlink(plistPath) {
		return fmt.Errorf("%w: plist_symlink", ErrUnsafeLaunchAgent)
	}
	fi, err := os.Lstat(plistPath)
	if err != nil {
		return fmt.Errorf("%w: plist_stat", ErrUnsafeLaunchAgent)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: plist_not_regular", ErrUnsafeLaunchAgent)
	}
	f, err := pf.OpenNoFollow(plistPath, os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("%w: plist_open", ErrUnsafeLaunchAgent)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxLaunchAgentPlistBytes+1))
	if err != nil {
		return fmt.Errorf("%w: plist_read", ErrUnsafeLaunchAgent)
	}
	if len(data) > maxLaunchAgentPlistBytes {
		return fmt.Errorf("%w: plist_too_large", ErrUnsafeLaunchAgent)
	}
	spec, err := parseAndValidateLaunchAgentPlist(data, label)
	if err != nil {
		return err
	}
	if err := ValidateLaunchAgentProgramArguments(label, spec.ProgramArguments); err != nil {
		return err
	}
	return validateLaunchAgentProgramOnDisk(spec.ProgramArguments)
}

func validateLaunchAgentProgramOnDisk(programArgs []string) error {
	if len(programArgs) == 0 {
		return fmt.Errorf("%w: program_arguments_empty", ErrUnsafeLaunchAgent)
	}
	if err := validateLaunchAgentBinaryOnDisk(programArgs[0]); err != nil {
		return err
	}
	if path.Base(programArgs[0]) == "a4sx-recover" && len(programArgs) >= 5 {
		if err := validateLaunchAgentBinaryOnDisk(programArgs[4]); err != nil {
			return err
		}
	}
	return nil
}

// BootstrapLaunchAgent registers a previously written LaunchAgent plist with launchd.
// It refuses execution as root (euid == 0), refuses unless consent is explicitly true,
// verifies plistPath is the expected per-user LaunchAgent plist path for label, and
// parses + re-validates the pinned ProgramArguments for label and binary on disk before
// invoking launchctl bootstrap.
func BootstrapLaunchAgent(plistPath, label string, consent bool, runner LaunchAgentRunner) error {
	if euidFunc() == 0 {
		return ErrLaunchAgentRefusedAsRoot
	}
	if !consent {
		return ErrLaunchAgentConsentRequired
	}
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return err
	}
	if err := validateLaunchAgentPlistForBootstrap(plistPath, label); err != nil {
		return err
	}
	if runner == nil {
		runner = defaultLaunchAgentRunner()
	}
	return runner.Bootstrap(plistPath, label)
}

// BootoutLaunchAgent validates label against the closed allowlist, refuses execution as root
// (euid == 0), and boots out the LaunchAgent via runner (idempotent if not currently loaded).
func BootoutLaunchAgent(label, plistDir string, runner LaunchAgentRunner) error {
	if euidFunc() == 0 {
		return ErrLaunchAgentRefusedAsRoot
	}
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return err
	}
	plistPath, err := LaunchAgentPlistPath(plistDir, label)
	if err != nil {
		return err
	}
	checkPathNotRealForTest("mac launchagent plist", plistPath)
	if runner == nil {
		runner = defaultLaunchAgentRunner()
	}
	return runner.Bootout(label, plistPath)
}

// LinkedLaunchAgentsDirError is returned when LaunchAgentsDir is a symlink/reparse point
// containing our LaunchAgent plist. It matches both ErrUnsafePath and
// ErrLinkedLaunchAgentsDirWithPlist via errors.Is.
type LinkedLaunchAgentsDirError struct {
	PlistPath string
}

func (e *LinkedLaunchAgentsDirError) Error() string {
	return fmt.Sprintf("%s: %s: %s", ErrUnsafePath, ErrLinkedLaunchAgentsDirWithPlist, e.PlistPath)
}

func (e *LinkedLaunchAgentsDirError) Is(target error) bool {
	return target == ErrUnsafePath || target == ErrLinkedLaunchAgentsDirWithPlist
}

// validateLaunchAgentUninstallTarget inspects plistDir and plistPath before invoking launchd
// or removing any file:
//   - If plistDir is a symlink/reparse point:
//   - If os.Lstat(plistPath) returns os.ErrNotExist (including a dangling plistDir symlink),
//     returns (skipRemove=true, nil): callers still bootout by label without touching plistDir.
//   - If plistPath exists, refuses with *LinkedLaunchAgentsDirError (wrapping ErrUnsafePath).
//   - On any other stat error (e.g. EACCES/ELOOP), refuses with ErrUnsafePath.
//   - If plistDir is not a symlink/reparse point:
//   - Refuses if plistDir exists and is not a directory, or if plistPath exists and is a
//     symlink/reparse point or non-regular file, or on any non-ErrNotExist stat error.
//   - Otherwise returns (skipRemove=false, nil).
func validateLaunchAgentUninstallTarget(plistPath string) (bool, error) {
	plistDir := filepath.Dir(plistPath)
	dfi, derr := os.Lstat(plistDir)
	if derr != nil && !errors.Is(derr, os.ErrNotExist) {
		return false, fmt.Errorf("%w: %s: %v", ErrUnsafePath, plistDir, derr)
	}
	dirIsLink := (derr == nil && dfi.Mode()&os.ModeSymlink != 0) || isReparseOrSymlink(plistDir)
	if dirIsLink {
		_, lerr := os.Lstat(plistPath)
		if errors.Is(lerr, os.ErrNotExist) {
			return true, nil
		}
		if lerr == nil {
			return false, &LinkedLaunchAgentsDirError{PlistPath: plistPath}
		}
		return false, fmt.Errorf("%w: %s: %v", ErrUnsafePath, plistPath, lerr)
	}
	if derr == nil && !dfi.IsDir() {
		return false, fmt.Errorf("%w: %s", ErrUnsafePath, plistDir)
	}

	fi, lerr := os.Lstat(plistPath)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("%w: %s: %v", ErrUnsafePath, plistPath, lerr)
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(plistPath) || !fi.Mode().IsRegular() {
		return false, fmt.Errorf("%w: %s", ErrUnsafePath, plistPath)
	}
	return false, nil
}

// UninstallLaunchAgent validates label against the closed allowlist, refuses execution as root
// (euid == 0), validates plistDir and plistPath before invoking launchd, boots out the
// LaunchAgent via runner by label, and safely removes <plistDir>/<label>.plist when plistDir
// is not a symlink/reparse point.
func UninstallLaunchAgent(label, plistDir string, runner LaunchAgentRunner) error {
	if euidFunc() == 0 {
		return ErrLaunchAgentRefusedAsRoot
	}
	plistPath, err := LaunchAgentPlistPath(plistDir, label)
	if err != nil {
		return err
	}
	skipRemove, err := validateLaunchAgentUninstallTarget(plistPath)
	if err != nil {
		return err
	}
	if err := BootoutLaunchAgent(label, plistDir, runner); err != nil {
		return err
	}
	if skipRemove {
		return nil
	}
	skipRemove, err = validateLaunchAgentUninstallTarget(plistPath)
	if err != nil {
		return err
	}
	if skipRemove {
		return nil
	}
	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
