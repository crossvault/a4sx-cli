package cdplugin

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// PluginVersion is stamped into a4sx-install.json; wired from cli.Version in cmd/a4sx/plugin.go.
var PluginVersion = "0.0.0-dev"

const (
	HarnessName       = "claude-desktop"
	ServerKey         = "a4sx_mesh"
	ConfigFileName    = "claude_desktop_config.json"
	InstallDirName    = "claude-desktop-plugin"
	InstallRecordName = "a4sx-install.json"
	LockFileName      = "lock"
	BackupPrefix      = "claude_desktop_config.json.a4sx."
	BackupSuffix      = ".bak"
	MaxConfigFileSize = 4 * 1024 * 1024
)

var (
	// ErrUnsupportedOS indicates the current OS does not support Claude Desktop (e.g. Linux).
	ErrUnsupportedOS = errors.New("unsupported_platform")
	// ErrSymlinkRefused indicates a symlink, NTFS junction, or reparse point was found on a target path.
	ErrSymlinkRefused = errors.New("symlink_refused")
	// ErrConsentRequired indicates a write was requested in a non-interactive terminal without --yes.
	ErrConsentRequired = errors.New("consent_required")
	// ErrConsentDeclined indicates the owner declined the interactive consent prompt or closed stdin.
	ErrConsentDeclined = errors.New("consent_declined")
	// ErrMalformedConfig indicates an existing claude_desktop_config.json is not valid JSON or not an object.
	ErrMalformedConfig = errors.New("malformed_config")
	// ErrNoBackup indicates restore was requested but no backup file exists.
	ErrNoBackup = errors.New("no_backup")
	// ErrPathRefused indicates an executable or config path is non-absolute or contains shell-unsafe characters.
	ErrPathRefused = errors.New("path_refused")
	// ErrConcurrentEdit indicates the target config file changed while waiting for confirmation.
	ErrConcurrentEdit = errors.New("concurrent_edit")
	// ErrLocked indicates another a4sx claude-desktop operation holds the exclusive lock.
	ErrLocked = errors.New("lock_held")
	// ErrDriftDetected indicates the config file was modified since install and --force was not passed.
	ErrDriftDetected = errors.New("config_drift")
	// ErrBackupIntegrity indicates the backup path escaped the config directory or its SHA-256 did not match.
	ErrBackupIntegrity = errors.New("backup_integrity")
	// ErrForeignEntry indicates an existing mcpServers.a4sx_mesh entry is not proven to belong to a4sx.
	ErrForeignEntry = errors.New("foreign_entry")
	// ErrRootRefused indicates a root process refused to mutate a config file or directory owned by a non-root user.
	ErrRootRefused = errors.New("root_refused")

	cdPluginArgs   = []string{"cd-plugin", "mcp"}
	badPathRunes   = []rune{'"', '`', '$', '%', '!', '\n', '\r', '\x00'}
	utf8BOM        = []byte{0xef, 0xbb, 0xbf}
	sourceArgRegex = regexp.MustCompile(`(?i)(://|^[a-z][a-z0-9+.-]*:|^git@|\.git$|\.zip$)`)
)

type pathError struct {
	err  error
	path string
}

func (e *pathError) Error() string {
	if e.path == "" {
		return e.err.Error()
	}
	return fmt.Sprintf("%s: %s", e.err.Error(), e.path)
}

func (e *pathError) Unwrap() error { return e.err }

func wrapPathErr(err error, path string) error {
	return &pathError{err: err, path: path}
}

func errorPath(err error) string {
	var pe *pathError
	if errors.As(err, &pe) {
		return pe.path
	}
	return ""
}

// ConsentOpts controls the explicit owner consent gate before mutating claude_desktop_config.json.
type ConsentOpts struct {
	Yes   bool
	IsTTY func() bool
	In    io.Reader
	Out   io.Writer
}

// InstallOpts configures Install.
type InstallOpts struct {
	GOOS       string
	AppDataDir string
	HomeDir    string
	ConfigPath string
	StateDir   string
	ExePath    string
	Force      bool
	Consent    ConsentOpts
	Now        func() time.Time
}

// InstallResult describes the outcome of Install.
type InstallResult struct {
	ConfigPath       string
	BackupPath       string
	InstallRecord    string
	ExePath          string
	CommandSHA256    string
	ConfigSHA256     string
	EntrySHA256      string
	AlreadyInstalled bool
	CreatedNew       bool
	KeptEnv          []string // sorted names (never values) of user-added env vars (and "envFile" if present) preserved on our entry
	RiskyEnv         []string // subset of KeptEnv that control code loading, PATH, or unchecked envFile
}

// UninstallOpts configures Uninstall.
type UninstallOpts struct {
	GOOS       string
	AppDataDir string
	HomeDir    string
	ConfigPath string
	StateDir   string
	ExePath    string
	Restore    bool
	Force      bool
	BackupPath string
	Consent    ConsentOpts
	Now        func() time.Time
}

// UninstallResult describes the outcome of Uninstall.
type UninstallResult struct {
	ConfigPath            string
	BackupPath            string
	SafetyBackupPath      string
	OriginalBackupMissing bool
	Removed               bool
	Restored              bool
}

// RestoreOpts configures Restore.
type RestoreOpts struct {
	GOOS       string
	AppDataDir string
	HomeDir    string
	ConfigPath string
	StateDir   string
	ExePath    string
	BackupPath string
	Force      bool
	Consent    ConsentOpts
	Now        func() time.Time
}

// RestoreResult describes the outcome of Restore.
type RestoreResult struct {
	ConfigPath            string
	BackupPath            string
	SafetyBackupPath      string
	OriginalBackupMissing bool
}

// StatusOpts configures CheckStatus.
type StatusOpts struct {
	GOOS       string
	AppDataDir string
	HomeDir    string
	ConfigPath string
	StateDir   string
	ExePath    string
}

// Status reports the health and integrity of the Claude Desktop a4sx_mesh registration.
type Status struct {
	ConfigPath              string   `json:"config_path"`
	ConfigExists            bool     `json:"config_exists"`
	ConfigValidJSON         bool     `json:"config_valid_json"`
	SymlinkDetected         bool     `json:"symlink_detected"`
	EntryPresent            bool     `json:"entry_present"`
	CommandPath             string   `json:"command_path,omitempty"`
	CommandMatchesCurrentEx bool     `json:"command_matches_current_exe"`
	CommandSHA256Matches    bool     `json:"command_sha256_matches"`
	ArgsValid               bool     `json:"args_valid"`
	ZeroSecretsOK           bool     `json:"zero_secrets_ok"`
	InstallRecordPresent    bool     `json:"install_record_present"`
	RecordedExe             string   `json:"recorded_exe,omitempty"`
	ConfigDigestMatches     bool     `json:"config_digest_matches"`
	BackupPath              string   `json:"backup_path,omitempty"`
	EnvNames                []string `json:"env_names,omitempty"` // sorted names (and extra keys), never values
	RiskyEnv                []string `json:"risky_env,omitempty"` // subset of EnvNames that are security-sensitive
	Issues                  []string `json:"issues,omitempty"`
}

// ResolveConfigPath resolves the OS-specific path to claude_desktop_config.json.
// Windows: %APPDATA%\Claude\claude_desktop_config.json (via os.UserConfigDir / APPDATA)
// macOS:   ~/Library/Application Support/Claude/claude_desktop_config.json
// Linux and other OSes: fails closed with ErrUnsupportedOS.
func ResolveConfigPath(goos, appDataDir, homeDir, override string) (configPath, parentDir string, err error) {
	if strings.TrimSpace(override) != "" {
		abs, err := filepath.Abs(override)
		if err != nil {
			return "", "", err
		}
		return abs, filepath.Dir(abs), nil
	}
	if goos == "" {
		goos = runtime.GOOS
	}
	switch goos {
	case "windows":
		base := strings.TrimSpace(appDataDir)
		if base == "" {
			if dir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(dir) != "" {
				base = dir
			} else {
				base = strings.TrimSpace(os.Getenv("APPDATA"))
			}
		}
		if base == "" {
			return "", "", wrapPathErr(ErrPathRefused, "APPDATA")
		}
		parent := filepath.Join(base, "Claude")
		return filepath.Join(parent, ConfigFileName), parent, nil
	case "darwin":
		home := strings.TrimSpace(homeDir)
		if home == "" {
			h, err := os.UserHomeDir()
			if err != nil || strings.TrimSpace(h) == "" {
				return "", "", wrapPathErr(ErrPathRefused, "HOME")
			}
			home = h
		}
		parent := filepath.Join(home, "Library", "Application Support", "Claude")
		return filepath.Join(parent, ConfigFileName), parent, nil
	default:
		return "", "", fmt.Errorf("%w: %s", ErrUnsupportedOS, TextCDUnsupportedPlatform)
	}
}

// ResolveInstallRecordPath returns <stateDir>/a4sx/claude-desktop-plugin/a4sx-install.json.
func ResolveInstallRecordPath(stateDir string) (recordPath, recordDir string, err error) {
	base := strings.TrimSpace(stateDir)
	if base == "" {
		base = cli.StateHome()
	}
	if base == "" {
		return "", "", wrapPathErr(ErrPathRefused, "state_dir")
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", "", err
	}
	dir := filepath.Join(absBase, "a4sx", InstallDirName)
	return filepath.Join(dir, InstallRecordName), dir, nil
}

func checkSafePaths(paths ...string) error {
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			return wrapPathErr(ErrPathRefused, p)
		}
		for _, bad := range badPathRunes {
			if strings.ContainsRune(p, bad) {
				return wrapPathErr(ErrPathRefused, p)
			}
		}
	}
	return nil
}

func resolveExePath(override string) (string, error) {
	exe := strings.TrimSpace(override)
	if exe == "" {
		if p, err := os.Executable(); err == nil && strings.TrimSpace(p) != "" {
			exe = p
		} else if len(os.Args) > 0 && strings.TrimSpace(os.Args[0]) != "" {
			exe = os.Args[0]
		}
	}
	if exe == "" {
		return "", wrapPathErr(ErrPathRefused, "a4sx")
	}
	if override != "" && !filepath.IsAbs(exe) {
		return "", wrapPathErr(ErrPathRefused, exe)
	}
	abs, err := filepath.Abs(exe)
	if err != nil {
		return "", err
	}
	if err := checkSafePaths(abs); err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

func defaultIsTTY() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func confirmConsent(opts ConsentOpts, prompt string) error {
	if opts.Yes {
		return nil
	}
	isTTY := opts.IsTTY
	if isTTY == nil {
		isTTY = defaultIsTTY
	}
	if !isTTY() {
		return fmt.Errorf("%w: %s", ErrConsentRequired, TextCDConsentNonTTY)
	}
	out := opts.Out
	if out == nil {
		out = os.Stderr
	}
	in := opts.In
	if in == nil {
		in = os.Stdin
	}
	if _, err := io.WriteString(out, prompt); err != nil {
		return fmt.Errorf("%w: %v", ErrConsentDeclined, err)
	}
	r := bufio.NewReader(in)
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: %s", ErrConsentDeclined, TextCDConsentDeclined)
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	if ans != "y" && ans != "yes" {
		return fmt.Errorf("%w: %s", ErrConsentDeclined, TextCDConsentDeclined)
	}
	return nil
}

// checkParentAndTargetNoSymlink refuses symlinks/junctions on every ancestor component
// from the filesystem root down through parentDir and targetPath.
func checkParentAndTargetNoSymlink(parentDir, targetPath string) error {
	if err := checkPathNoSymlinks(parentDir, true); err != nil {
		return err
	}
	if targetPath != "" {
		if err := checkPathNoSymlinks(targetPath, false); err != nil {
			return err
		}
	}
	return nil
}

// preValidateInstallRecordPaths checks the install record directory chain, record file,
// and lock file for unsafe symlinks/reparse points BEFORE writing claude_desktop_config.json (N2).
func preValidateInstallRecordPaths(stateDir string) error {
	recPath, recDir, err := ResolveInstallRecordPath(stateDir)
	if err != nil {
		return err
	}
	a4sxDir := filepath.Dir(recDir)
	if err := checkPathNoSymlinks(a4sxDir, true); err != nil {
		return err
	}
	if err := checkPathNoSymlinks(recDir, true); err != nil {
		return err
	}
	if err := checkPathNoSymlinks(recPath, false); err != nil {
		return err
	}
	if err := checkPathNoSymlinks(filepath.Join(recDir, LockFileName), false); err != nil {
		return err
	}
	return nil
}

// acquireOpLock takes an exclusive non-blocking lock in <stateDir>/a4sx/claude-desktop-plugin/lock
// so concurrent Install/Uninstall/Restore runs cannot clobber each other.
func acquireOpLock(stateDir string) (func(), error) {
	if err := preValidateInstallRecordPaths(stateDir); err != nil {
		return nil, err
	}
	_, recDir, err := ResolveInstallRecordPath(stateDir)
	if err != nil {
		return nil, err
	}
	base := strings.TrimSpace(stateDir)
	if base == "" {
		base = cli.StateHome()
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, err
	}
	if err := pf.SecureDir(recDir, base); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(recDir, LockFileName)
	if err := checkNotSymlinkOrJunction(lockPath); err != nil {
		return nil, err
	}
	f, err := pf.OpenNoFollow(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := pf.LockNB(f.Fd()); err != nil {
		_ = f.Close()
		if errors.Is(err, pf.ErrLocked) {
			return nil, wrapPathErr(ErrLocked, lockPath)
		}
		return nil, err
	}
	return func() {
		_ = f.Close()
	}, nil
}

// readRegularFileNoFollow reads path without following symlinks, using O_NONBLOCK on Unix (N1)
// so a FIFO at path cannot hang, and enforces MaxConfigFileSize.
func readRegularFileNoFollow(path string) ([]byte, bool, error) {
	if err := checkNotSymlinkOrJunction(path); err != nil {
		return nil, false, err
	}
	f, err := openReadOnlyNoFollowNonBlock(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, wrapPathErr(ErrPathRefused, path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxConfigFileSize+1))
	if err != nil {
		return nil, false, err
	}
	if len(raw) > MaxConfigFileSize {
		return nil, false, wrapPathErr(ErrPathRefused, path)
	}
	return raw, true, nil
}

// fileSHA256IfRegular computes the SHA-256 of the executable file at path (used for command_sha256, N8).
// Symlinked executable paths (such as Homebrew /opt/homebrew/bin/a4sx -> Cellar) are resolved via
// filepath.EvalSymlinks before opening without following symlinks and verifying the target is a regular file.
func fileSHA256IfRegular(path string) string {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return ""
	}
	f, err := openReadOnlyNoFollowNonBlock(resolved)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// sameExecutablePath reports whether two executable paths refer to the same binary,
// resolving symlinks via EvalSymlinks (e.g. Homebrew /opt/homebrew/bin/a4sx -> Cellar).
func sameExecutablePath(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return false
	}
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if equalPathStrings(ca, cb) {
		return true
	}
	ra, errA := filepath.EvalSymlinks(ca)
	rb, errB := filepath.EvalSymlinks(cb)
	if errA != nil {
		ra = ca
	}
	if errB != nil {
		rb = cb
	}
	return equalPathStrings(filepath.Clean(ra), filepath.Clean(rb))
}

func equalPathStrings(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// parsedConfig holds both the validated raw top-level map (preserving unrelated entries and
// JSON numbers verbatim via json.RawMessage) and the validated raw mcpServers map.
type parsedConfig struct {
	rawDoc     map[string]json.RawMessage
	rawServers map[string]json.RawMessage
	hasServers bool
}

func parseConfigJSON(raw []byte, path string) (*parsedConfig, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, utf8BOM))
	// Strict validation with UseNumber() so malformed syntax, non-object roots, and trailing tokens fail closed.
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var check map[string]any
	if err := dec.Decode(&check); err != nil || check == nil {
		return nil, wrapPathErr(ErrMalformedConfig, path)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, wrapPathErr(ErrMalformedConfig, path)
	}

	var rawDoc map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawDoc); err != nil || rawDoc == nil {
		return nil, wrapPathErr(ErrMalformedConfig, path)
	}

	pc := &parsedConfig{
		rawDoc:     rawDoc,
		rawServers: map[string]json.RawMessage{},
	}
	if rawSrv, exists := rawDoc["mcpServers"]; exists {
		trimmedSrv := bytes.TrimSpace(rawSrv)
		if !bytes.Equal(trimmedSrv, []byte("null")) {
			var servers map[string]json.RawMessage
			if err := json.Unmarshal(trimmedSrv, &servers); err != nil || servers == nil {
				return nil, wrapPathErr(ErrMalformedConfig, path)
			}
			pc.rawServers = servers
			pc.hasServers = true
		}
	}
	return pc, nil
}

func decodeEntryObject(raw json.RawMessage) (map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

func marshalJSONIndent(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

const maxCreateRetries = 32

// beforeConfigReplace and configReplaceFunc are package-internal test seams for
// concurrent-edit and failed mid-write cleanup tests.
var (
	beforeConfigReplace func()
	configReplaceFunc   = pf.Replace
)

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func safeRemoveNoSymlink(path string) {
	if path == "" {
		return
	}
	if err := checkPathNoSymlinks(path, false); err == nil {
		_ = os.Remove(path)
	}
}

// writePrivateExclusive creates a brand-new private file (O_EXCL / CREATE_NEW, never
// following links and never overwriting an existing file), writes all bytes, fsyncs,
// and closes. Removes the partial file on any failure.
func writePrivateExclusive(path string, data []byte) error {
	if err := checkPathNoSymlinks(path, false); err != nil {
		return err
	}
	f, err := pf.OpenNoFollow(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	if n, err := f.Write(data); err != nil {
		_ = f.Close()
		safeRemoveNoSymlink(path)
		return err
	} else if n != len(data) {
		_ = f.Close()
		safeRemoveNoSymlink(path)
		return io.ErrShortWrite
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		safeRemoveNoSymlink(path)
		return err
	}
	if err := f.Close(); err != nil {
		safeRemoveNoSymlink(path)
		return err
	}
	return nil
}

func writePrivateAtomic(path string, data []byte) error {
	if err := checkPathNoSymlinks(path, false); err != nil {
		return err
	}
	var tmp string
	for attempt := 0; attempt < maxCreateRetries; attempt++ {
		suffix, err := randomHex(8)
		if err != nil {
			return err
		}
		cand := path + "." + suffix + ".tmp"
		err = writePrivateExclusive(cand, data)
		if err == nil {
			tmp = cand
			break
		}
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return err
	}
	if tmp == "" {
		return wrapPathErr(os.ErrExist, path)
	}
	if err := checkPathNoSymlinks(path, false); err != nil {
		safeRemoveNoSymlink(tmp)
		return err
	}
	if err := pf.Replace(tmp, path); err != nil {
		safeRemoveNoSymlink(tmp)
		return err
	}
	return nil
}

// writeConfigAtomicChecked atomically replaces path only if path still matches
// (expectedExisted, expectedBytes) immediately before the replace and no symlink
// or reparse point (or non-root owner when euid == 0) was introduced on any ancestor
// of parentDir or path.
func writeConfigAtomicChecked(parentDir, path string, data []byte, expectedExisted bool, expectedBytes []byte) error {
	if err := checkNotRootMutatingUserOwned(parentDir, path); err != nil {
		return err
	}
	if err := checkParentAndTargetNoSymlink(parentDir, path); err != nil {
		return err
	}
	var tmp string
	for attempt := 0; attempt < maxCreateRetries; attempt++ {
		suffix, err := randomHex(8)
		if err != nil {
			return err
		}
		cand := path + "." + suffix + ".tmp"
		err = writePrivateExclusive(cand, data)
		if err == nil {
			tmp = cand
			break
		}
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return err
	}
	if tmp == "" {
		return wrapPathErr(os.ErrExist, path)
	}
	if beforeConfigReplace != nil {
		beforeConfigReplace()
	}
	if err := checkNotRootMutatingUserOwned(parentDir, path); err != nil {
		safeRemoveNoSymlink(tmp)
		return err
	}
	if err := checkParentAndTargetNoSymlink(parentDir, path); err != nil {
		safeRemoveNoSymlink(tmp)
		return err
	}
	curRaw, curExisted, err := readRegularFileNoFollow(path)
	if err != nil {
		safeRemoveNoSymlink(tmp)
		return err
	}
	if curExisted != expectedExisted || (expectedExisted && !bytes.Equal(curRaw, expectedBytes)) {
		safeRemoveNoSymlink(tmp)
		return wrapPathErr(ErrConcurrentEdit, path)
	}
	if err := configReplaceFunc(tmp, path); err != nil {
		safeRemoveNoSymlink(tmp)
		return err
	}
	return nil
}

func cleanupAbortedBackup(configPath, backupPath string) {
	if backupPath == "" {
		return
	}
	// Never unlink through a symlinked ancestor.
	if err := checkPathNoSymlinks(backupPath, false); err != nil {
		return
	}
	if cur, ok, err := readRegularFileNoFollow(configPath); err == nil && ok && len(bytes.TrimSpace(cur)) > 0 {
		_ = os.Remove(backupPath)
		return
	}
	// If configPath was swapped to a symlink/reparse point before replace, we never modified it;
	// remove the aborted backup so no stray files are left behind.
	if err := checkPathNoSymlinks(configPath, false); errors.Is(err, ErrSymlinkRefused) {
		_ = os.Remove(backupPath)
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func buildServerEntry(exe string) map[string]any {
	return map[string]any{
		"command": exe,
		"args":    append([]string(nil), cdPluginArgs...),
	}
}

// ownership proves an existing mcpServers.a4sx_mesh entry belongs to a4sx:
//   - recordedCmd (from a valid install record for this exact config file and server_key)
//     proves ownership when command matches recordedCmd;
//   - currentExe (without a matching install record) proves ownership ONLY when BOTH
//     command matches currentExe AND args match our expected cdPluginArgs.
//
// Remote (url/serverUrl/httpUrl) and non-object entries are never treated as ours.
type ownership struct {
	currentExe  string
	recordedCmd string
}

const maxUntrustedStringRunes = 256

func isForbiddenUntrustedRune(r rune) bool {
	if unicode.IsControl(r) {
		return true
	}
	switch {
	case r == '\u061c', // Arabic Letter Mark (ALM)
		r >= '\u200b' && r <= '\u200f', // ZWSP, ZWNJ, ZWJ, LRM, RLM
		r == '\u2028' || r == '\u2029', // Line/Paragraph Separator
		r >= '\u202a' && r <= '\u202e', // Bidi embedding/override controls
		r >= '\u2066' && r <= '\u2069', // Bidi isolate controls
		r == '\ufeff':                  // BOM / ZWNBSP
		return true
	}
	return false
}

// sanitizeUntrustedString strips ASCII/Unicode control characters (C0, DEL, C1, invisible
// format/bidi marks, line/para separators) and bounds length to maxUntrustedStringRunes so
// untrusted strings read from claude_desktop_config.json cannot spoof terminal/UI output.
func sanitizeUntrustedString(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if isForbiddenUntrustedRune(r) {
			continue
		}
		if count >= maxUntrustedStringRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

func isValidRecordedExe(p string) bool {
	return strings.TrimSpace(p) != "" && filepath.IsAbs(p) && checkSafePaths(p) == nil
}

func hasRemoteServerKey(entry map[string]any) bool {
	for k := range entry {
		if strings.EqualFold(k, "url") || strings.EqualFold(k, "serverUrl") || strings.EqualFold(k, "httpUrl") {
			return true
		}
	}
	return false
}

func entryArgsMatch(entry map[string]any) bool {
	if entry == nil {
		return false
	}
	if rawArgs, ok := entry["args"].([]any); ok && len(rawArgs) == len(cdPluginArgs) {
		for i, want := range cdPluginArgs {
			if s, ok := rawArgs[i].(string); !ok || s != want {
				return false
			}
		}
		return true
	}
	if strArgs, ok := entry["args"].([]string); ok && len(strArgs) == len(cdPluginArgs) {
		for i, want := range cdPluginArgs {
			if strArgs[i] != want {
				return false
			}
		}
		return true
	}
	return false
}

func inspectJSONEntry(raw json.RawMessage) (entry map[string]any, isObj bool, cmd string, hasCmd bool, remote bool) {
	entry, isObj = decodeEntryObject(raw)
	if !isObj {
		return nil, false, "", false, false
	}
	remote = hasRemoteServerKey(entry)
	if c, ok := entry["command"].(string); ok && strings.TrimSpace(c) != "" {
		cmd, hasCmd = c, true
	}
	return entry, true, cmd, hasCmd, remote
}

func (o ownership) coversJSON(raw json.RawMessage, present bool) bool {
	if !present {
		return true
	}
	entry, isObj, cmd, hasCmd, remote := inspectJSONEntry(raw)
	if !isObj || remote || !hasCmd {
		return false
	}
	if o.recordedCmd != "" && sameExecutablePath(cmd, o.recordedCmd) {
		return true
	}
	if o.currentExe != "" && sameExecutablePath(cmd, o.currentExe) && entryArgsMatch(entry) {
		return true
	}
	return false
}

// riskyEnv reports an env var or entry key that controls code loading, search/working path,
// proxy/TLS trust, a4sx config/binary routing, or an unchecked envFile reference.
func riskyEnv(name string) bool {
	up := strings.ToUpper(name)
	if strings.HasPrefix(up, "LD_") || strings.HasPrefix(up, "DYLD_") {
		return true
	}
	switch up {
	case "PATH",
		"A4SX_BASE",
		"A4SX_CONFIG",
		"A4SX_IPC_PROXY_BIN",
		"A4SX_CLAUDE",
		"AGENT_MDX_BASE",
		"XDG_CONFIG_HOME",
		"XDG_STATE_HOME",
		"USERPROFILE",
		"HTTPS_PROXY",
		"HTTP_PROXY",
		"ALL_PROXY",
		"SSL_CERT_FILE",
		"SSL_CERT_DIR",
		"HOME",
		"APPDATA",
		"LOCALAPPDATA",
		"PATHEXT",
		"COMSPEC",
		"SYSTEMROOT",
		"NODE_OPTIONS",
		"ENVFILE",
		"CWD":
		return true
	}
	return false
}

// extractJSONEnvNames returns sorted, unique, sanitized names (never values or file paths) of all
// extra keys on a JSON server entry — including env var names, "envFile", "cwd", "type", "headers",
// and any other non-command/args keys — along with the subset that are risky.
func extractJSONEnvNames(entry map[string]any) (names, risky []string) {
	if entry == nil {
		return nil, nil
	}
	riskySet := map[string]bool{}
	addKey := func(rawKey, displayKey string) {
		if displayKey == "" {
			displayKey = "(control)"
		}
		names = append(names, displayKey)
		if riskyEnv(rawKey) || riskyEnv(displayKey) {
			riskySet[displayKey] = true
		}
	}
	for k, v := range entry {
		if k == "command" || k == "args" {
			continue
		}
		if strings.EqualFold(k, "env") {
			if m, ok := v.(map[string]any); ok {
				for envKey := range m {
					addKey(envKey, sanitizeUntrustedString(envKey))
				}
			} else if v != nil {
				addKey(k, sanitizeUntrustedString(k))
			}
			continue
		}
		if strings.EqualFold(k, "envFile") {
			if v != nil {
				if s, ok := v.(string); !ok || strings.TrimSpace(s) != "" {
					addKey("envFile", "envFile")
				}
			}
			continue
		}
		if strings.EqualFold(k, "cwd") {
			if v != nil {
				if s, ok := v.(string); !ok || strings.TrimSpace(s) != "" {
					addKey("cwd", "cwd")
				}
			}
			continue
		}
		if v != nil {
			addKey(k, sanitizeUntrustedString(k))
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	slices.Sort(names)
	names = slices.Compact(names)
	for _, n := range names {
		if riskySet[n] {
			risky = append(risky, n)
		}
	}
	return names, risky
}

func entryNeedsBackupOnUninstall(raw json.RawMessage) bool {
	m, ok := decodeEntryObject(raw)
	if !ok {
		return true
	}
	for k, v := range m {
		if k == "command" || k == "args" {
			continue
		}
		if k == "env" {
			if em, ok := v.(map[string]any); ok && len(em) == 0 {
				continue
			}
		}
		return true
	}
	return false
}

func mergePreservedOwnEntry(curRaw json.RawMessage, exe string) ([]byte, []string, []string, error) {
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(curRaw), &rawObj); err != nil || rawObj == nil {
		clean := buildServerEntry(exe)
		b, err := marshalJSONIndent(clean)
		return b, nil, nil, err
	}
	cmdJSON, err := json.Marshal(exe)
	if err != nil {
		return nil, nil, nil, err
	}
	argsJSON, err := json.Marshal(append([]string(nil), cdPluginArgs...))
	if err != nil {
		return nil, nil, nil, err
	}
	merged := make(map[string]json.RawMessage, len(rawObj)+2)
	for k, v := range rawObj {
		merged[k] = v
	}
	merged["command"] = json.RawMessage(cmdJSON)
	merged["args"] = json.RawMessage(argsJSON)
	b, err := marshalJSONIndent(merged)
	if err != nil {
		return nil, nil, nil, err
	}
	decoded, _ := decodeEntryObject(b)
	kept, risky := extractJSONEnvNames(decoded)
	return b, kept, risky, nil
}

func removeServerFromParsed(pc *parsedConfig, serverKey string) ([]byte, error) {
	return replaceServerInParsed(pc, serverKey, nil, false)
}

func replaceServerInParsed(pc *parsedConfig, serverKey string, entryRaw json.RawMessage, hasEntry bool) ([]byte, error) {
	mergedDoc := make(map[string]json.RawMessage, len(pc.rawDoc)+1)
	for k, v := range pc.rawDoc {
		mergedDoc[k] = v
	}
	mergedServers := make(map[string]json.RawMessage, len(pc.rawServers)+1)
	for k, v := range pc.rawServers {
		if k == serverKey {
			continue
		}
		mergedServers[k] = v
	}
	if hasEntry {
		mergedServers[serverKey] = json.RawMessage(bytes.TrimSpace(entryRaw))
	}
	serversBytes, err := marshalJSONIndent(mergedServers)
	if err != nil {
		return nil, err
	}
	mergedDoc["mcpServers"] = json.RawMessage(bytes.TrimSpace(serversBytes))
	return marshalJSONIndent(mergedDoc)
}

func entryMatches(entry map[string]any, exe string) (cmdOK, argsOK, zeroSecretsOK bool) {
	if entry == nil {
		return false, false, false
	}
	cmd, _ := entry["command"].(string)
	cmdOK = sameExecutablePath(cmd, exe)
	argsOK = false
	if rawArgs, ok := entry["args"].([]any); ok && len(rawArgs) == len(cdPluginArgs) {
		match := true
		for i, want := range cdPluginArgs {
			if s, ok := rawArgs[i].(string); !ok || s != want {
				match = false
				break
			}
		}
		argsOK = match
	} else if strArgs, ok := entry["args"].([]string); ok && len(strArgs) == len(cdPluginArgs) {
		match := true
		for i, want := range cdPluginArgs {
			if strArgs[i] != want {
				match = false
				break
			}
		}
		argsOK = match
	}
	zeroSecretsOK = true
	for k, v := range entry {
		if k == "command" || k == "args" {
			continue
		}
		if k == "env" {
			if m, ok := v.(map[string]any); ok && len(m) == 0 {
				continue
			}
		}
		zeroSecretsOK = false
		break
	}
	return cmdOK, argsOK, zeroSecretsOK
}

func writeBackupExclusive(parentDir string, now time.Time, data []byte) (string, error) {
	ts := now.UTC().Format("20060102T150405Z")
	base := filepath.Join(parentDir, BackupPrefix+ts+BackupSuffix)
	if err := checkNotSymlinkOrJunction(base); err != nil {
		return "", err
	}
	if err := writePrivateExclusive(base, data); err == nil {
		return base, nil
	} else if !errors.Is(err, os.ErrExist) {
		return "", err
	}
	for attempt := 0; attempt < maxCreateRetries; attempt++ {
		suffix, err := randomHex(4)
		if err != nil {
			return "", err
		}
		alt := filepath.Join(parentDir, BackupPrefix+ts+"-"+suffix+BackupSuffix)
		if err := checkNotSymlinkOrJunction(alt); err != nil {
			return "", err
		}
		if err := writePrivateExclusive(alt, data); err == nil {
			return alt, nil
		} else if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	return "", wrapPathErr(os.ErrExist, base)
}

type installRecordParams struct {
	stateDir             string
	configPath           string
	exe                  string
	cmdSum               string
	configSum            string
	entrySum             string
	backupPath           string
	backupSum            string
	backupCommand        string
	originalBackupPath   string
	originalBackupSHA256 string
}

func writeInstallRecord(p installRecordParams) (string, error) {
	recPath, recDir, err := ResolveInstallRecordPath(p.stateDir)
	if err != nil {
		return "", err
	}
	if err := preValidateInstallRecordPaths(p.stateDir); err != nil {
		return "", err
	}
	base := strings.TrimSpace(p.stateDir)
	if base == "" {
		base = cli.StateHome()
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	if err := pf.SecureDir(recDir, base); err != nil {
		return "", err
	}
	ver := PluginVersion
	if ver == "" {
		ver = "0.0.0-dev"
	}
	rec := map[string]any{
		"v":             1,
		"harness":       HarnessName,
		"version":       ver,
		"exe":           p.exe,
		"config_path":   p.configPath,
		"server_key":    ServerKey,
		"config_sha256": p.configSum,
		"entry_sha256":  p.entrySum,
	}
	if p.cmdSum != "" {
		rec["command_sha256"] = p.cmdSum
	}
	if p.backupPath != "" {
		rec["backup_path"] = p.backupPath
		rec["backup_sha256"] = p.backupSum
	}
	if p.backupCommand != "" {
		rec["backup_command"] = p.backupCommand
	}
	if p.originalBackupPath != "" {
		rec["original_backup_path"] = p.originalBackupPath
		rec["original_backup_sha256"] = p.originalBackupSHA256
	}
	raw, err := marshalJSONIndent(rec)
	if err != nil {
		return "", err
	}
	if err := writePrivateAtomic(recPath, raw); err != nil {
		return "", err
	}
	return recPath, nil
}

func readInstallRecord(stateDir string) (map[string]any, string, bool, error) {
	recPath, _, err := ResolveInstallRecordPath(stateDir)
	if err != nil {
		return nil, "", false, err
	}
	raw, exists, err := readRegularFileNoFollow(recPath)
	if err != nil || !exists {
		return nil, recPath, exists, err
	}
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(raw, utf8BOM)))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, recPath, true, wrapPathErr(ErrMalformedConfig, recPath)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, recPath, true, wrapPathErr(ErrMalformedConfig, recPath)
	}
	return doc, recPath, true, nil
}

// verifyUnchangedSinceConsent re-reads configPath after acquiring the lock and verifies
// neither existence nor content SHA-256 changed while waiting for confirmation.
func verifyUnchangedSinceConsent(configPath string, prevExisted bool, prevSum string) error {
	curRaw, curExisted, err := readRegularFileNoFollow(configPath)
	if err != nil {
		return err
	}
	if curExisted != prevExisted {
		return wrapPathErr(ErrConcurrentEdit, configPath)
	}
	if prevExisted && sha256Hex(curRaw) != prevSum {
		return wrapPathErr(ErrConcurrentEdit, configPath)
	}
	return nil
}

// Install registers mcpServers["a4sx_mesh"] in claude_desktop_config.json while preserving
// all unrelated keys and MCP servers byte-for-byte, enforcing all six §41.K.1.3 security invariants.
func Install(opts InstallOpts) (InstallResult, error) {
	configPath, parentDir, err := ResolveConfigPath(opts.GOOS, opts.AppDataDir, opts.HomeDir, opts.ConfigPath)
	if err != nil {
		return InstallResult{}, err
	}
	exe, err := resolveExePath(opts.ExePath)
	if err != nil {
		return InstallResult{}, err
	}
	if err := checkSafePaths(configPath, parentDir); err != nil {
		return InstallResult{}, err
	}
	if err := checkNotRootMutatingUserOwned(parentDir, configPath); err != nil {
		return InstallResult{}, err
	}
	if err := checkParentAndTargetNoSymlink(parentDir, configPath); err != nil {
		return InstallResult{}, err
	}
	// N2: pre-validate install record paths before any config read/write.
	if err := preValidateInstallRecordPaths(opts.StateDir); err != nil {
		return InstallResult{}, err
	}

	rawExisting, existed, err := readRegularFileNoFollow(configPath)
	if err != nil {
		return InstallResult{}, err
	}
	var preConsentSum string
	var pc *parsedConfig
	if existed {
		preConsentSum = sha256Hex(rawExisting)
		pc, err = parseConfigJSON(rawExisting, configPath)
		if err != nil {
			return InstallResult{}, err
		}
	} else {
		pc = &parsedConfig{
			rawDoc:     map[string]json.RawMessage{},
			rawServers: map[string]json.RawMessage{},
		}
	}

	// A manifest that cannot be read or belongs to another config file/server key does not prove ownership.
	recDoc, recPath, hasRec, recErr := readInstallRecord(opts.StateDir)
	if errors.Is(recErr, ErrSymlinkRefused) {
		return InstallResult{}, recErr
	}
	hasPrev := recErr == nil && hasRec &&
		sameExecutablePath(strField(recDoc, "config_path"), configPath) &&
		strField(recDoc, "server_key") == ServerKey

	own := ownership{currentExe: exe}
	if hasPrev {
		if recExe := strField(recDoc, "exe"); isValidRecordedExe(recExe) {
			own.recordedCmd = recExe
		}
	}

	curRaw, hasExistingEntry := pc.rawServers[ServerKey]
	isOurs := own.coversJSON(curRaw, hasExistingEntry)
	if hasExistingEntry && !isOurs && !opts.Force {
		return InstallResult{}, wrapPathErr(ErrForeignEntry, configPath)
	}

	canonicalEntry := buildServerEntry(exe)
	canonicalBytes, err := marshalJSONIndent(canonicalEntry)
	if err != nil {
		return InstallResult{}, err
	}
	entrySum := sha256Hex(canonicalBytes)
	cmdSum := fileSHA256IfRegular(exe)

	// Check idempotent reinstall (or manifest-only command_sha256 repair) before prompting or mutating config.
	if existed && !opts.Force && hasExistingEntry && isOurs {
		if cur, ok := decodeEntryObject(curRaw); ok {
			cmdOK, argsOK, _ := entryMatches(cur, exe)
			if cmdOK && argsOK {
				keptEnv, riskyEnv := extractJSONEnvNames(cur)
				if hasPrev &&
					sameExecutablePath(strField(recDoc, "exe"), exe) &&
					strField(recDoc, "entry_sha256") == entrySum &&
					strField(recDoc, "command_sha256") == cmdSum {
					return InstallResult{
						ConfigPath:       configPath,
						BackupPath:       strField(recDoc, "backup_path"),
						InstallRecord:    recPath,
						ExePath:          exe,
						CommandSHA256:    strField(recDoc, "command_sha256"),
						ConfigSHA256:     strField(recDoc, "config_sha256"),
						EntrySHA256:      entrySum,
						AlreadyInstalled: true,
						KeptEnv:          keptEnv,
						RiskyEnv:         riskyEnv,
					}, nil
				}
				// Config entry is already up to date (only install record needs creation or command_sha256 repair).
				// Preserve existing backup/config_sha256 pairing so Restore still detects post-install drift.
				unlock, err := acquireOpLock(opts.StateDir)
				if err != nil {
					return InstallResult{}, err
				}
				defer unlock()
				if err := checkNotRootMutatingUserOwned(parentDir, configPath); err != nil {
					return InstallResult{}, err
				}
				if err := checkParentAndTargetNoSymlink(parentDir, configPath); err != nil {
					return InstallResult{}, err
				}
				if err := verifyUnchangedSinceConsent(configPath, existed, preConsentSum); err != nil {
					return InstallResult{}, err
				}
				nextRec := installRecordParams{
					stateDir:   opts.StateDir,
					configPath: configPath,
					exe:        exe,
					cmdSum:     cmdSum,
					configSum:  preConsentSum,
					entrySum:   entrySum,
				}
				if hasPrev {
					if prevCfgSum := strField(recDoc, "config_sha256"); prevCfgSum != "" {
						nextRec.configSum = prevCfgSum
					}
					nextRec.backupPath = strField(recDoc, "backup_path")
					nextRec.backupSum = strField(recDoc, "backup_sha256")
					nextRec.backupCommand = strField(recDoc, "backup_command")
					nextRec.originalBackupPath = strField(recDoc, "original_backup_path")
					nextRec.originalBackupSHA256 = strField(recDoc, "original_backup_sha256")
				}
				writtenRecPath, err := writeInstallRecord(nextRec)
				if err != nil {
					return InstallResult{}, err
				}
				return InstallResult{
					ConfigPath:    configPath,
					BackupPath:    nextRec.backupPath,
					InstallRecord: writtenRecPath,
					ExePath:       exe,
					CommandSHA256: cmdSum,
					ConfigSHA256:  nextRec.configSum,
					EntrySHA256:   entrySum,
					KeptEnv:       keptEnv,
					RiskyEnv:      riskyEnv,
				}, nil
			}
		}
	}

	var (
		entryBytes        = canonicalBytes
		keptEnv, riskyEnv []string
	)
	if !opts.Force && hasExistingEntry && isOurs {
		entryBytes, keptEnv, riskyEnv, err = mergePreservedOwnEntry(curRaw, exe)
		if err != nil {
			return InstallResult{}, err
		}
	}

	var backupCommand string
	if existed && hasExistingEntry && isOurs {
		if _, _, existingCmd, hasCmd, _ := inspectJSONEntry(curRaw); hasCmd {
			backupCommand = existingCmd
		}
	}
	var origBackupPath, origBackupSum string
	if hasPrev {
		origBackupPath = strField(recDoc, "original_backup_path")
		origBackupSum = strField(recDoc, "original_backup_sha256")
	}

	// Merge preserving all unrelated top-level keys and other mcpServers entries via json.RawMessage.
	mergedDoc := make(map[string]json.RawMessage, len(pc.rawDoc)+1)
	for k, v := range pc.rawDoc {
		mergedDoc[k] = v
	}
	mergedServers := make(map[string]json.RawMessage, len(pc.rawServers)+1)
	for k, v := range pc.rawServers {
		mergedServers[k] = v
	}
	mergedServers[ServerKey] = json.RawMessage(bytes.TrimSpace(entryBytes))
	serversBytes, err := marshalJSONIndent(mergedServers)
	if err != nil {
		return InstallResult{}, err
	}
	mergedDoc["mcpServers"] = json.RawMessage(bytes.TrimSpace(serversBytes))

	outBytes, err := marshalJSONIndent(mergedDoc)
	if err != nil {
		return InstallResult{}, err
	}
	if len(outBytes) > MaxConfigFileSize {
		return InstallResult{}, wrapPathErr(ErrPathRefused, configPath)
	}
	if _, err := parseConfigJSON(outBytes, configPath); err != nil {
		return InstallResult{}, err
	}

	// Explicit owner consent BEFORE any disk mutation (lock, dir creation, backup, or config write).
	prompt := strings.ReplaceAll(TextCDConsentInstallPrompt, "{path}", configPath)
	if err := confirmConsent(opts.Consent, prompt); err != nil {
		return InstallResult{}, err
	}

	// Acquire exclusive lock and verify config did not change while waiting for consent.
	unlock, err := acquireOpLock(opts.StateDir)
	if err != nil {
		return InstallResult{}, err
	}
	defer unlock()

	if err := checkNotRootMutatingUserOwned(parentDir, configPath); err != nil {
		return InstallResult{}, err
	}
	if err := checkParentAndTargetNoSymlink(parentDir, configPath); err != nil {
		return InstallResult{}, err
	}
	if err := verifyUnchangedSinceConsent(configPath, existed, preConsentSum); err != nil {
		return InstallResult{}, err
	}

	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return InstallResult{}, err
	}
	if err := checkNotRootMutatingUserOwned(parentDir, configPath); err != nil {
		return InstallResult{}, err
	}
	if err := checkParentAndTargetNoSymlink(parentDir, configPath); err != nil {
		return InstallResult{}, err
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var backupPath, backupSum string
	if existed {
		backupPath, err = writeBackupExclusive(parentDir, nowFn(), rawExisting)
		if err != nil {
			return InstallResult{}, err
		}
		backupSum = sha256Hex(rawExisting)
	}
	// On Force takeover of a foreign entry, preserve this backup across subsequent normal updates
	// so Restore can still bring back the user's original foreign entry cleanly.
	if existed && hasExistingEntry && !isOurs {
		origBackupPath = backupPath
		origBackupSum = backupSum
	}

	if err := writeConfigAtomicChecked(parentDir, configPath, outBytes, existed, rawExisting); err != nil {
		cleanupAbortedBackup(configPath, backupPath)
		return InstallResult{}, err
	}
	configSum := sha256Hex(outBytes)

	writtenRecPath, err := writeInstallRecord(installRecordParams{
		stateDir:             opts.StateDir,
		configPath:           configPath,
		exe:                  exe,
		cmdSum:               cmdSum,
		configSum:            configSum,
		entrySum:             entrySum,
		backupPath:           backupPath,
		backupSum:            backupSum,
		backupCommand:        backupCommand,
		originalBackupPath:   origBackupPath,
		originalBackupSHA256: origBackupSum,
	})
	if err != nil {
		return InstallResult{}, err
	}

	return InstallResult{
		ConfigPath:    configPath,
		BackupPath:    backupPath,
		InstallRecord: writtenRecPath,
		ExePath:       exe,
		CommandSHA256: cmdSum,
		ConfigSHA256:  configSum,
		EntrySHA256:   entrySum,
		CreatedNew:    !existed,
		KeptEnv:       keptEnv,
		RiskyEnv:      riskyEnv,
	}, nil
}

// Uninstall removes only mcpServers["a4sx_mesh"] from claude_desktop_config.json (preserving
// an empty mcpServers: {} object and all unrelated entries/numbers verbatim), or restores
// the pre-edit backup when opts.Restore is true.
func Uninstall(opts UninstallOpts) (UninstallResult, error) {
	if opts.Restore {
		rr, err := Restore(RestoreOpts{
			GOOS:       opts.GOOS,
			AppDataDir: opts.AppDataDir,
			HomeDir:    opts.HomeDir,
			ConfigPath: opts.ConfigPath,
			StateDir:   opts.StateDir,
			ExePath:    opts.ExePath,
			BackupPath: opts.BackupPath,
			Force:      opts.Force,
			Consent:    opts.Consent,
			Now:        opts.Now,
		})
		if err != nil {
			return UninstallResult{}, err
		}
		stopAndPurgeClaudeDesktopCells(opts.StateDir)
		return UninstallResult{
			ConfigPath:            rr.ConfigPath,
			BackupPath:            rr.BackupPath,
			SafetyBackupPath:      rr.SafetyBackupPath,
			OriginalBackupMissing: rr.OriginalBackupMissing,
			Removed:               true,
			Restored:              true,
		}, nil
	}

	configPath, parentDir, err := ResolveConfigPath(opts.GOOS, opts.AppDataDir, opts.HomeDir, opts.ConfigPath)
	if err != nil {
		return UninstallResult{}, err
	}
	if err := checkNotRootMutatingUserOwned(parentDir, configPath); err != nil {
		return UninstallResult{}, err
	}
	if err := checkParentAndTargetNoSymlink(parentDir, configPath); err != nil {
		return UninstallResult{}, err
	}

	rawExisting, existed, err := readRegularFileNoFollow(configPath)
	if err != nil {
		return UninstallResult{}, err
	}
	// N3/N4: if config or a4sx_mesh is already absent, do NOT mutate Claude Desktop's config or
	// delete install record without consent, but still stop Claude Desktop proxies and purge their inboxes.
	if !existed {
		stopAndPurgeClaudeDesktopCells(opts.StateDir)
		return UninstallResult{ConfigPath: configPath, Removed: false}, nil
	}
	preConsentSum := sha256Hex(rawExisting)

	pc, err := parseConfigJSON(rawExisting, configPath)
	if err != nil {
		return UninstallResult{}, err
	}
	rawEntry, hasEntry := pc.rawServers[ServerKey]
	if !pc.hasServers || !hasEntry {
		stopAndPurgeClaudeDesktopCells(opts.StateDir)
		return UninstallResult{ConfigPath: configPath, Removed: false}, nil
	}

	recDoc, _, hasRec, recErr := readInstallRecord(opts.StateDir)
	if errors.Is(recErr, ErrSymlinkRefused) {
		return UninstallResult{}, recErr
	}
	recordHere := recErr == nil && hasRec &&
		sameExecutablePath(strField(recDoc, "config_path"), configPath) &&
		strField(recDoc, "server_key") == ServerKey

	var own ownership
	if exe, exeErr := resolveExePath(opts.ExePath); exeErr == nil {
		own.currentExe = exe
	}
	if recordHere {
		if recExe := strField(recDoc, "exe"); isValidRecordedExe(recExe) {
			own.recordedCmd = recExe
		}
	}

	isOurs := own.coversJSON(rawEntry, true)
	if !isOurs && !opts.Force {
		return UninstallResult{}, wrapPathErr(ErrForeignEntry, configPath)
	}

	// Preserve unrelated top-level keys, unrelated mcpServers entries, and keep "mcpServers": {} when empty.
	outBytes, err := removeServerFromParsed(pc, ServerKey)
	if err != nil {
		return UninstallResult{}, err
	}
	if len(outBytes) > MaxConfigFileSize {
		return UninstallResult{}, wrapPathErr(ErrPathRefused, configPath)
	}
	if _, err := parseConfigJSON(outBytes, configPath); err != nil {
		return UninstallResult{}, err
	}

	prompt := strings.ReplaceAll(TextCDConsentUninstallPrompt, "{path}", configPath)
	if err := confirmConsent(opts.Consent, prompt); err != nil {
		return UninstallResult{}, err
	}

	unlock, err := acquireOpLock(opts.StateDir)
	if err != nil {
		return UninstallResult{}, err
	}
	defer unlock()

	if err := checkNotRootMutatingUserOwned(parentDir, configPath); err != nil {
		return UninstallResult{}, err
	}
	if err := checkParentAndTargetNoSymlink(parentDir, configPath); err != nil {
		return UninstallResult{}, err
	}
	if err := verifyUnchangedSinceConsent(configPath, true, preConsentSum); err != nil {
		return UninstallResult{}, err
	}

	var backupPath string
	if opts.Force || !isOurs || entryNeedsBackupOnUninstall(rawEntry) {
		nowFn := opts.Now
		if nowFn == nil {
			nowFn = time.Now
		}
		backupPath, err = writeBackupExclusive(parentDir, nowFn(), rawExisting)
		if err != nil {
			return UninstallResult{}, err
		}
	}

	if err := writeConfigAtomicChecked(parentDir, configPath, outBytes, true, rawExisting); err != nil {
		cleanupAbortedBackup(configPath, backupPath)
		return UninstallResult{}, err
	}
	if recordHere || (opts.Force && hasRec && recErr != nil) {
		removeInstallRecord(opts.StateDir)
	}
	stopAndPurgeClaudeDesktopCells(opts.StateDir)

	return UninstallResult{
		ConfigPath: configPath,
		BackupPath: backupPath,
		Removed:    true,
	}, nil
}

// isStrictlyInsideDir returns true iff candidate resolves to a direct child inside parentDir
// (same cleaned directory, no ".." traversal, no external path).
func isStrictlyInsideDir(candidate, parentDir string) bool {
	absCand, err1 := filepath.Abs(candidate)
	absParent, err2 := filepath.Abs(parentDir)
	if err1 != nil || err2 != nil {
		return false
	}
	cleanCand := filepath.Clean(absCand)
	cleanParent := filepath.Clean(absParent)
	candDir := filepath.Dir(cleanCand)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(candDir, cleanParent) && !strings.EqualFold(cleanCand, cleanParent)
	}
	return candDir == cleanParent && cleanCand != cleanParent
}

// Restore atomically restores claude_desktop_config.json from a pre-edit backup after
// verifying: backup path stays strictly inside the Claude config directory, backup SHA-256
// matches the install record, no post-install config drift (unless Force, in which case a
// safety backup of the drifted config is written first), owner consent, exclusive lock,
// and symlink/JSON validity.
func Restore(opts RestoreOpts) (RestoreResult, error) {
	configPath, parentDir, err := ResolveConfigPath(opts.GOOS, opts.AppDataDir, opts.HomeDir, opts.ConfigPath)
	if err != nil {
		return RestoreResult{}, err
	}
	if err := checkNotRootMutatingUserOwned(parentDir, configPath); err != nil {
		return RestoreResult{}, err
	}
	if err := checkParentAndTargetNoSymlink(parentDir, configPath); err != nil {
		return RestoreResult{}, err
	}
	if bp := strings.TrimSpace(opts.BackupPath); bp != "" {
		if err := checkNotSymlinkOrJunction(bp); err != nil {
			return RestoreResult{}, err
		}
	}

	recDoc, _, hasRec, recErr := readInstallRecord(opts.StateDir)
	if recErr != nil {
		return RestoreResult{}, recErr
	}
	if !hasRec || !sameExecutablePath(strField(recDoc, "config_path"), configPath) {
		return RestoreResult{}, wrapPathErr(ErrNoBackup, configPath)
	}

	origBackupPath := strField(recDoc, "original_backup_path")
	origBackupSum := strField(recDoc, "original_backup_sha256")
	latestBackupPath := strField(recDoc, "backup_path")
	latestBackupSum := strField(recDoc, "backup_sha256")

	var (
		backupPath            string
		wantBackupSum         string
		usingOriginalForeign  bool
		originalBackupMissing bool
	)
	explicit := strings.TrimSpace(opts.BackupPath)
	if explicit != "" {
		backupPath = explicit
		if !isStrictlyInsideDir(backupPath, parentDir) {
			return RestoreResult{}, wrapPathErr(ErrBackupIntegrity, configPath)
		}
		absBackup, err := filepath.Abs(backupPath)
		if err != nil {
			return RestoreResult{}, err
		}
		backupPath = filepath.Clean(absBackup)
		if origBackupPath != "" && equalPathStrings(backupPath, filepath.Clean(origBackupPath)) {
			wantBackupSum = origBackupSum
			usingOriginalForeign = true
		} else {
			wantBackupSum = latestBackupSum
		}
	} else if origBackupPath != "" {
		backupPath = origBackupPath
		wantBackupSum = origBackupSum
		usingOriginalForeign = true
	} else {
		backupPath = latestBackupPath
		wantBackupSum = latestBackupSum
	}

	if backupPath == "" {
		return RestoreResult{}, wrapPathErr(ErrNoBackup, configPath)
	}
	// Must-fix 3a: backup path MUST resolve strictly inside parentDir (no traversal / external path).
	if !isStrictlyInsideDir(backupPath, parentDir) {
		return RestoreResult{}, wrapPathErr(ErrBackupIntegrity, configPath)
	}
	absBackup, err := filepath.Abs(backupPath)
	if err != nil {
		return RestoreResult{}, err
	}
	backupPath = filepath.Clean(absBackup)

	if err := checkNotSymlinkOrJunction(backupPath); err != nil {
		return RestoreResult{}, err
	}
	rawBackup, exists, err := readRegularFileNoFollow(backupPath)
	if err != nil {
		return RestoreResult{}, err
	}
	if !exists {
		// If original_backup_path is missing after a takeover + update and Force is set,
		// fall back cleanly to the later backup_path (stripping our old entry) instead of failing.
		if opts.Force && explicit == "" && usingOriginalForeign && latestBackupPath != "" &&
			!equalPathStrings(backupPath, filepath.Clean(latestBackupPath)) {
			originalBackupMissing = true
			usingOriginalForeign = false
			backupPath = latestBackupPath
			wantBackupSum = latestBackupSum
			if !isStrictlyInsideDir(backupPath, parentDir) {
				return RestoreResult{}, wrapPathErr(ErrBackupIntegrity, configPath)
			}
			absLatest, err := filepath.Abs(backupPath)
			if err != nil {
				return RestoreResult{}, err
			}
			backupPath = filepath.Clean(absLatest)
			if err := checkNotRootMutatingUserOwned(filepath.Dir(backupPath), backupPath); err != nil {
				return RestoreResult{}, err
			}
			if err := checkNotSymlinkOrJunction(backupPath); err != nil {
				return RestoreResult{}, err
			}
			rawBackup, exists, err = readRegularFileNoFollow(backupPath)
			if err != nil {
				return RestoreResult{}, err
			}
		}
		if !exists {
			return RestoreResult{}, wrapPathErr(ErrNoBackup, configPath)
		}
	}

	// Must-fix 3b: verify backup SHA-256 matches the install record (fail closed if missing or mismatched).
	if wantBackupSum == "" || sha256Hex(rawBackup) != wantBackupSum {
		return RestoreResult{}, wrapPathErr(ErrBackupIntegrity, configPath)
	}
	pcBak, err := parseConfigJSON(rawBackup, backupPath)
	if err != nil {
		return RestoreResult{}, err
	}

	// Must-fix 3c: verify current config matches config_sha256 from install record (detect post-install drift unless --force).
	curRaw, curExisted, err := readRegularFileNoFollow(configPath)
	if err != nil {
		return RestoreResult{}, err
	}
	var preConsentSum string
	if curExisted {
		preConsentSum = sha256Hex(curRaw)
	}
	wantConfigSum := strField(recDoc, "config_sha256")
	if !opts.Force && wantConfigSum != "" {
		if !curExisted || preConsentSum != wantConfigSum {
			return RestoreResult{}, wrapPathErr(ErrDriftDetected, configPath)
		}
	}

	restored := rawBackup
	surgicalForeignRestore := usingOriginalForeign &&
		(latestBackupPath == "" || !equalPathStrings(backupPath, filepath.Clean(latestBackupPath)))
	if surgicalForeignRestore {
		// Foreign takeover followed by one or more normal updates: keep the current config
		// (preserving user servers and top-level settings added since takeover) and surgically
		// swap ONLY ServerKey back to the original foreign entry from the verified takeover backup.
		if curExisted {
			if pcCur, parseErr := parseConfigJSON(curRaw, configPath); parseErr == nil {
				origEntry, hasOrigEntry := pcBak.rawServers[ServerKey]
				replaced, repErr := replaceServerInParsed(pcCur, ServerKey, origEntry, pcBak.hasServers && hasOrigEntry)
				if repErr != nil {
					return RestoreResult{}, repErr
				}
				if len(replaced) > MaxConfigFileSize {
					return RestoreResult{}, wrapPathErr(ErrPathRefused, configPath)
				}
				if _, err := parseConfigJSON(replaced, configPath); err != nil {
					return RestoreResult{}, err
				}
				restored = replaced
			}
		}
	} else if !usingOriginalForeign && pcBak.hasServers {
		// Restoring a backup taken during a normal update/reinstall (not an original foreign-entry backup):
		// strip our own previous a4sx_mesh entry instead of resurrecting it while preserving other user servers.
		if bakEntry, hasBakEntry := pcBak.rawServers[ServerKey]; hasBakEntry {
			var bakOwn ownership
			if recBakCmd := strField(recDoc, "backup_command"); isValidRecordedExe(recBakCmd) {
				bakOwn = ownership{recordedCmd: recBakCmd}
			} else {
				if recExe := strField(recDoc, "exe"); isValidRecordedExe(recExe) {
					bakOwn.recordedCmd = recExe
				}
				if exe, exeErr := resolveExePath(opts.ExePath); exeErr == nil {
					bakOwn.currentExe = exe
				}
			}
			if bakOwn.coversJSON(bakEntry, true) {
				stripped, stripErr := removeServerFromParsed(pcBak, ServerKey)
				if stripErr != nil {
					return RestoreResult{}, stripErr
				}
				if len(stripped) > MaxConfigFileSize {
					return RestoreResult{}, wrapPathErr(ErrPathRefused, configPath)
				}
				if _, err := parseConfigJSON(stripped, configPath); err != nil {
					return RestoreResult{}, err
				}
				restored = stripped
			}
		}
	}

	prompt := strings.NewReplacer("{path}", configPath, "{backup}", backupPath).Replace(TextCDConsentRestorePrompt)
	if err := confirmConsent(opts.Consent, prompt); err != nil {
		return RestoreResult{}, err
	}

	unlock, err := acquireOpLock(opts.StateDir)
	if err != nil {
		return RestoreResult{}, err
	}
	defer unlock()

	if err := checkNotRootMutatingUserOwned(parentDir, configPath); err != nil {
		return RestoreResult{}, err
	}
	if err := checkParentAndTargetNoSymlink(parentDir, configPath); err != nil {
		return RestoreResult{}, err
	}
	if err := checkNotRootMutatingUserOwned(filepath.Dir(backupPath), backupPath); err != nil {
		return RestoreResult{}, err
	}
	if err := checkNotSymlinkOrJunction(backupPath); err != nil {
		return RestoreResult{}, err
	}
	if err := verifyUnchangedSinceConsent(configPath, curExisted, preConsentSum); err != nil {
		return RestoreResult{}, err
	}
	// Re-verify backup integrity under lock before replacing.
	rawBackup2, exists2, err := readRegularFileNoFollow(backupPath)
	if err != nil {
		return RestoreResult{}, err
	}
	if !exists2 || sha256Hex(rawBackup2) != wantBackupSum || !bytes.Equal(rawBackup2, rawBackup) {
		return RestoreResult{}, wrapPathErr(ErrBackupIntegrity, configPath)
	}

	var safetyBackupPath string
	if opts.Force && curExisted && preConsentSum != wantConfigSum {
		nowFn := opts.Now
		if nowFn == nil {
			nowFn = time.Now
		}
		safetyBackupPath, err = writeBackupExclusive(parentDir, nowFn(), curRaw)
		if err != nil {
			return RestoreResult{}, err
		}
	}

	if err := writeConfigAtomicChecked(parentDir, configPath, restored, curExisted, curRaw); err != nil {
		cleanupAbortedBackup(configPath, safetyBackupPath)
		return RestoreResult{}, err
	}
	removeInstallRecord(opts.StateDir)

	return RestoreResult{
		ConfigPath:            configPath,
		BackupPath:            backupPath,
		SafetyBackupPath:      safetyBackupPath,
		OriginalBackupMissing: originalBackupMissing,
	}, nil
}

func removeInstallRecord(stateDir string) {
	recPath, _, err := ResolveInstallRecordPath(stateDir)
	if err != nil {
		return
	}
	if err := checkNotSymlinkOrJunction(recPath); err != nil {
		return
	}
	_ = os.Remove(recPath)
}

var (
	stopClaudeDesktopProxyFunc = defaultStopClaudeDesktopProxy
	cdUninstallStopWait        = 5 * time.Second
)

// collectClaudeDesktopCellIDs returns sorted instance IDs of cells bound to or run for Claude Desktop
// under <stateDir>/a4sx/attach. Other harnesses' cells (including non-Claude-Desktop mcp-attach cells)
// are intentionally excluded.
func collectClaudeDesktopCellIDs(attachDir string) []string {
	seen := map[string]bool{}
	if b := mcpReadAttachJSON(filepath.Join(attachDir, "bindings.json")); b != nil {
		if sess, ok := b["sessions"].(map[string]any); ok {
			for _, v := range sess {
				bd, ok := v.(map[string]any)
				if !ok {
					continue
				}
				if mcpStrField(bd, "harness") != HarnessName {
					continue
				}
				if iid := mcpStrField(bd, "instance_id"); mcpIIDRe.MatchString(iid) {
					seen[iid] = true
				}
			}
		}
	}
	if entries, err := os.ReadDir(filepath.Join(attachDir, "cells")); err == nil {
		for _, ent := range entries {
			name := ent.Name()
			if ent.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".messages.json") {
				continue
			}
			iid := strings.TrimSuffix(name, ".json")
			if !mcpIIDRe.MatchString(iid) {
				continue
			}
			m := mcpReadAttachJSON(filepath.Join(attachDir, "cells", name))
			if m != nil && m["instance_id"] == iid && mcpStrField(m, "harness") == HarnessName {
				seen[iid] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for iid := range seen {
		out = append(out, iid)
	}
	sort.Strings(out)
	return out
}

func defaultStopClaudeDesktopProxy(attachDir, iid string) {
	ccattach.StopMarkInDir(attachDir, iid, true)
	type procTarget struct {
		pid   int
		start string
	}
	var targets []procTarget
	seen := map[procTarget]bool{}
	addTarget := func(pid int, start string) {
		if pid <= 0 || start == "" {
			return
		}
		t := procTarget{pid: pid, start: start}
		if !seen[t] {
			seen[t] = true
			targets = append(targets, t)
		}
	}
	if m := mcpReadAttachJSON(filepath.Join(attachDir, "cells", iid+".json")); m != nil && m["instance_id"] == iid {
		if pid, ok := pyjson.Int(m["pid"]); ok {
			if start := mcpStrField(m, "proc_start"); start != "" {
				addTarget(int(pid), start)
			}
		}
	}
	for _, r := range cli.RunningCells() {
		if r.InstanceID == iid && r.HarnessKind == cli.MCPAttachHarness && r.Why == "" {
			addTarget(r.ProxyPid, r.ProxyStart)
		}
	}
	for _, t := range targets {
		p := cli.Proc(t.pid)
		if p == nil || !p.Mine || p.Start != t.start {
			continue
		}
		if cli.SignalVerified(t.pid, t.start) != "" {
			continue
		}
		deadline := time.Now().Add(cdUninstallStopWait)
		for time.Now().Before(deadline) {
			cur := cli.Proc(t.pid)
			if cur == nil || cur.Start != t.start {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

func stopAndPurgeClaudeDesktopCells(stateDir string) {
	base := strings.TrimSpace(stateDir)
	if base == "" {
		base = cli.StateHome()
	}
	if base == "" {
		return
	}
	attachDir := filepath.Join(base, "a4sx", "attach")
	iids := collectClaudeDesktopCellIDs(attachDir)
	for _, iid := range iids {
		if stopClaudeDesktopProxyFunc != nil {
			stopClaudeDesktopProxyFunc(attachDir, iid)
		}
		_ = proxy.PurgeMCPInbox(base, iid)
	}
}

// CheckStatus inspects claude_desktop_config.json and a4sx-install.json without modifying disk.
// Used by `a4sx cell diagnose` to detect missing config, symlinks, malformed JSON, stale exe paths,
// unexpected secret fields, or manual edits since install.
func CheckStatus(opts StatusOpts) (Status, error) {
	configPath, parentDir, err := ResolveConfigPath(opts.GOOS, opts.AppDataDir, opts.HomeDir, opts.ConfigPath)
	if err != nil {
		return Status{}, err
	}
	st := Status{ConfigPath: configPath}

	exe, exeErr := resolveExePath(opts.ExePath)

	recDoc, _, hasRec, recErr := readInstallRecord(opts.StateDir)
	if recErr == nil && hasRec {
		st.InstallRecordPresent = true
		st.RecordedExe = sanitizeUntrustedString(strField(recDoc, "exe"))
		st.BackupPath = sanitizeUntrustedString(strField(recDoc, "backup_path"))
	}

	if err := checkParentAndTargetNoSymlink(parentDir, configPath); err != nil {
		if errors.Is(err, ErrSymlinkRefused) {
			st.SymlinkDetected = true
			st.Issues = append(st.Issues, "symlink_refused")
			return st, nil
		}
		return st, err
	}

	raw, existed, err := readRegularFileNoFollow(configPath)
	if err != nil {
		if errors.Is(err, ErrSymlinkRefused) {
			st.SymlinkDetected = true
			st.Issues = append(st.Issues, "symlink_refused")
			return st, nil
		}
		return st, err
	}
	if !existed {
		st.Issues = append(st.Issues, "config_missing")
		return st, nil
	}
	st.ConfigExists = true

	pc, err := parseConfigJSON(raw, configPath)
	if err != nil {
		st.Issues = append(st.Issues, "malformed_json")
		return st, nil
	}
	st.ConfigValidJSON = true

	if recErr == nil && hasRec {
		if recSum := strField(recDoc, "config_sha256"); recSum != "" {
			st.ConfigDigestMatches = sha256Hex(raw) == recSum
			if !st.ConfigDigestMatches {
				st.Issues = append(st.Issues, "config_modified_since_install")
			}
		}
	}

	rawEntry, ok := pc.rawServers[ServerKey]
	if !ok {
		st.Issues = append(st.Issues, "entry_missing")
		return st, nil
	}
	entry, ok := decodeEntryObject(rawEntry)
	if !ok {
		st.Issues = append(st.Issues, "foreign_entry")
		return st, nil
	}
	st.EntryPresent = true
	rawCmd, _ := entry["command"].(string)
	st.CommandPath = sanitizeUntrustedString(rawCmd)

	wantExe := exe
	if exeErr != nil {
		wantExe = ""
	}
	cmdOK, argsOK, zeroOK := entryMatches(entry, wantExe)
	st.CommandMatchesCurrentEx = wantExe != "" && cmdOK
	st.ArgsValid = argsOK
	st.ZeroSecretsOK = zeroOK

	if wantExe != "" && !st.CommandMatchesCurrentEx {
		st.Issues = append(st.Issues, "stale_exe_path")
	}
	if recErr == nil && hasRec {
		if recCmdSum := strField(recDoc, "command_sha256"); recCmdSum != "" {
			curCmdSum := fileSHA256IfRegular(rawCmd)
			st.CommandSHA256Matches = curCmdSum != "" && curCmdSum == recCmdSum
			if !st.CommandSHA256Matches {
				st.Issues = append(st.Issues, "command_sha256_mismatch")
			}
		}
	}
	if !st.ArgsValid {
		st.Issues = append(st.Issues, "invalid_args")
	}
	if !st.ZeroSecretsOK {
		st.Issues = append(st.Issues, "unexpected_env_in_entry")
	}
	if st.EnvNames, st.RiskyEnv = extractJSONEnvNames(entry); len(st.RiskyEnv) > 0 {
		st.Issues = append(st.Issues, "risky_env_in_entry")
	}
	own := ownership{currentExe: wantExe}
	if recErr == nil && hasRec &&
		sameExecutablePath(strField(recDoc, "config_path"), configPath) &&
		strField(recDoc, "server_key") == ServerKey {
		if recExe := strField(recDoc, "exe"); isValidRecordedExe(recExe) {
			own.recordedCmd = recExe
		}
	}
	if !own.coversJSON(rawEntry, true) {
		st.Issues = append(st.Issues, "foreign_entry")
	}
	return st, nil
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func parseCLIArgs(args []string, allowRestore bool) (harness, configPath string, yes, force, restore, asJSON, sourceRefused, badFlag bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--yes" || a == "-y":
			yes = true
		case a == "--force":
			force = true
		case allowRestore && a == "--restore":
			restore = true
		case a == "--json":
			asJSON = true
		case a == "--config":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" {
				badFlag = true
				continue
			}
			i++
			configPath = args[i]
		case strings.HasPrefix(a, "--config="):
			v := strings.TrimPrefix(a, "--config=")
			if strings.TrimSpace(v) == "" {
				badFlag = true
				continue
			}
			configPath = v
		case a == "--source" || a == "--url" || strings.HasPrefix(a, "--source=") || strings.HasPrefix(a, "--url="):
			sourceRefused = true
			if (a == "--source" || a == "--url") && i+1 < len(args) {
				i++
			}
		case strings.HasPrefix(a, "-"):
			badFlag = true
		case harness == "":
			if sourceArgRegex.MatchString(a) {
				sourceRefused = true
			} else {
				harness = a
			}
		default:
			if sourceArgRegex.MatchString(a) {
				sourceRefused = true
			} else {
				badFlag = true
			}
		}
	}
	return harness, configPath, yes, force, restore, asJSON, sourceRefused, badFlag
}

// PluginInstallFunc and PluginUninstallFunc are hooks used by RunPluginInstall / RunPluginUninstall
// (defaulting to Install / Uninstall); tests may wrap them to inject isolated paths.
var (
	PluginInstallFunc   = Install
	PluginUninstallFunc = Uninstall
)

// RunPluginInstall handles `a4sx plugin install claude-desktop [--config PATH] [--yes] [--force] [--json]`.
func RunPluginInstall(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	harness, configPath, yes, force, _, asJSON, sourceRefused, badFlag := parseCLIArgs(args, false)
	if sourceRefused {
		_, _ = fmt.Fprintf(stderr, "a4sx: %s\n", TextCDSourceRefused)
		return 2
	}
	if badFlag || harness != HarnessName {
		_, _ = fmt.Fprintf(stderr, "a4sx: %s\n", TextCDInvalidArgs)
		return 2
	}
	res, err := PluginInstallFunc(InstallOpts{
		ConfigPath: configPath,
		Force:      force,
		Consent: ConsentOpts{
			Yes: yes,
			In:  stdin,
			Out: stderr,
		},
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "a4sx: %s\n", formatCLIError(err))
		if errors.Is(err, ErrConsentRequired) || errors.Is(err, ErrConsentDeclined) || errors.Is(err, ErrPathRefused) {
			return 2
		}
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{
			"harness":           HarnessName,
			"config_path":       res.ConfigPath,
			"installed":         true,
			"already_installed": res.AlreadyInstalled,
			"backup_path":       res.BackupPath,
			"exe_path":          res.ExePath,
		})
		return 0
	}
	switch {
	case res.AlreadyInstalled:
		_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", strings.ReplaceAll(TextCDAlreadyInstalled, "{path}", res.ConfigPath))
	case force:
		_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", strings.ReplaceAll(TextCDInstalled, "{path}", res.ConfigPath))
		if res.BackupPath != "" {
			_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", strings.ReplaceAll(TextCDBackupSaved, "{path}", res.BackupPath))
		}
	case res.BackupPath != "":
		msg := strings.NewReplacer("{path}", res.ConfigPath, "{backup}", res.BackupPath).Replace(TextCDInstalledWithBackup)
		_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", msg)
	default:
		_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", strings.ReplaceAll(TextCDInstalled, "{path}", res.ConfigPath))
	}
	if len(res.KeptEnv) > 0 {
		_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", strings.ReplaceAll(TextCDKeptSettings, "{names}", strings.Join(res.KeptEnv, ", ")))
	}
	if len(res.RiskyEnv) > 0 {
		msg := strings.NewReplacer("{names}", strings.Join(res.RiskyEnv, ", "), "{path}", res.ConfigPath).Replace(TextCDRiskySettings)
		_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", msg)
	}
	return 0
}

// RunPluginUninstall handles `a4sx plugin uninstall claude-desktop [--config PATH] [--yes] [--restore] [--force] [--json]`.
func RunPluginUninstall(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	harness, configPath, yes, force, restore, asJSON, sourceRefused, badFlag := parseCLIArgs(args, true)
	if sourceRefused || badFlag || harness != HarnessName {
		_, _ = fmt.Fprintf(stderr, "a4sx: %s\n", TextCDInvalidArgs)
		return 2
	}
	res, err := PluginUninstallFunc(UninstallOpts{
		ConfigPath: configPath,
		Restore:    restore,
		Force:      force,
		Consent: ConsentOpts{
			Yes: yes,
			In:  stdin,
			Out: stderr,
		},
	})
	if err != nil {
		if errors.Is(err, ErrForeignEntry) {
			_, _ = fmt.Fprintf(stderr, "a4sx: %s\n", TextCDForeignEntryUninstall)
		} else {
			_, _ = fmt.Fprintf(stderr, "a4sx: %s\n", formatCLIError(err))
		}
		if errors.Is(err, ErrConsentRequired) || errors.Is(err, ErrConsentDeclined) || errors.Is(err, ErrPathRefused) {
			return 2
		}
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{
			"harness":     HarnessName,
			"config_path": res.ConfigPath,
			"removed":     res.Removed,
			"restored":    res.Restored,
			"backup_path": res.BackupPath,
		})
		return 0
	}
	if res.Restored {
		msg := strings.NewReplacer("{path}", res.ConfigPath, "{backup}", res.BackupPath).Replace(TextCDRestored)
		_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", msg)
		if res.OriginalBackupMissing {
			_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", strings.ReplaceAll(TextCDOriginalBackupMissing, "{path}", res.BackupPath))
		}
		if res.SafetyBackupPath != "" {
			_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", strings.ReplaceAll(TextCDBackupSaved, "{path}", res.SafetyBackupPath))
		}
		return 0
	}
	if !res.Removed {
		_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", strings.ReplaceAll(TextCDAlreadyAbsent, "{path}", res.ConfigPath))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", strings.ReplaceAll(TextCDUninstalled, "{path}", res.ConfigPath))
	if res.BackupPath != "" {
		_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", strings.ReplaceAll(TextCDBackupSaved, "{path}", res.BackupPath))
	}
	return 0
}

func formatCLIError(err error) string {
	p := errorPath(err)
	if p == "" {
		p = ConfigFileName
	}
	switch {
	case errors.Is(err, ErrUnsupportedOS):
		return TextCDUnsupportedPlatform
	case errors.Is(err, ErrConsentRequired):
		return TextCDConsentNonTTY
	case errors.Is(err, ErrConsentDeclined):
		return TextCDConsentDeclined
	case errors.Is(err, ErrSymlinkRefused):
		return strings.ReplaceAll(TextCDSymlinkRefused, "{path}", p)
	case errors.Is(err, ErrMalformedConfig):
		return strings.ReplaceAll(TextCDMalformedConfig, "{path}", p)
	case errors.Is(err, ErrNoBackup):
		return strings.ReplaceAll(TextCDNoBackup, "{path}", p)
	case errors.Is(err, ErrPathRefused):
		return strings.ReplaceAll(TextCDPathRefused, "{path}", p)
	case errors.Is(err, ErrConcurrentEdit):
		return strings.ReplaceAll(TextCDConcurrentEdit, "{path}", p)
	case errors.Is(err, ErrLocked):
		return TextCDLockHeld
	case errors.Is(err, ErrDriftDetected):
		return strings.ReplaceAll(TextCDRestoreDrift, "{path}", p)
	case errors.Is(err, ErrBackupIntegrity):
		return strings.ReplaceAll(TextCDBackupIntegrity, "{path}", p)
	case errors.Is(err, ErrForeignEntry):
		return TextCDForeignEntry
	case errors.Is(err, ErrRootRefused):
		return TextCDRootRefused
	default:
		return err.Error()
	}
}
