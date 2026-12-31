// Package mcpplugin provides a shared, security-hardened atomic JSON MCP server config
// manager and install-manifest helper reusable across JSON-configured MCP harnesses
// (e.g. Cursor ~/.cursor/mcp.json and future JSON harnesses).
package mcpplugin

import (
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
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// PluginVersion is stamped into a4sx-install.json when Target.Version is empty.
var PluginVersion = "0.0.0-dev"

const (
	DefaultServerName = "a4sx_mesh"
	InstallRecordName = "a4sx-install.json"
	LockFileName      = "lock"
	MaxConfigFileSize = 4 * 1024 * 1024
	MaxExeFileSize    = 256 * 1024 * 1024
	maxJSONDepth      = 64
	maxCreateRetries  = 16
)

var (
	// ErrSymlinkRefused indicates a symlink, NTFS junction, or reparse point was found on a target or parent path.
	ErrSymlinkRefused = errors.New("symlink_refused")
	// ErrMalformedConfig indicates a config or manifest file is not valid JSON or has an unexpected shape.
	ErrMalformedConfig = errors.New("malformed_config")
	// ErrDuplicateKey indicates a JSON object contained duplicate (including case-folded) keys.
	ErrDuplicateKey = errors.New("duplicate_json_key")
	// ErrFileTooLarge indicates a target file exceeds its bounded read limit.
	ErrFileTooLarge = errors.New("file_too_large")
	// ErrPathRefused indicates an executable, config, or directory path is invalid or unsafe.
	ErrPathRefused = errors.New("path_refused")
	// ErrNoBackup indicates restore was requested but no backup record or file exists.
	ErrNoBackup = errors.New("no_backup")
	// ErrDriftDetected indicates the config file changed since install (or config_sha256 is missing) and Force was not set.
	ErrDriftDetected = errors.New("config_drift")
	// ErrBackupIntegrity indicates the backup path escaped the config directory or its SHA-256 did not match.
	ErrBackupIntegrity = errors.New("backup_integrity")
	// ErrLocked indicates another operation for the same harness holds the exclusive lock.
	ErrLocked = errors.New("lock_held")
	// ErrInvalidHarness indicates an empty or unsafe harness identifier.
	ErrInvalidHarness = errors.New("invalid_harness")
	// ErrForeignEntry indicates that the entry with our server name isn't ours: neither our record of this config nor
	// our program's path proves it. Only a forced install or uninstall touches that.
	ErrForeignEntry = errors.New("foreign_entry")
	// ErrConcurrentEdit indicates the target JSON config changed concurrently before atomic replace.
	ErrConcurrentEdit = errors.New("concurrent_edit")

	badPathRunes  = []rune{'"', '`', '$', '%', '!', '\n', '\r', '\x00'}
	utf8BOM       = []byte{0xef, 0xbb, 0xbf}
	harnessNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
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

// Target identifies the harness, JSON config file, server entry, and private state directory.
type Target struct {
	Harness    string
	ServerName string
	ConfigPath string
	RootDir    string
	StateDir   string
	ExePath    string
	Args       []string
	Version    string
	Now        func() time.Time
}

// InstallOpts configures Install.
type InstallOpts struct {
	Target
	Force bool
}

// InstallResult describes the outcome of Install.
type InstallResult struct {
	ConfigPath       string
	BackupPath       string
	ManifestPath     string
	ExePath          string
	CommandSHA256    string
	ConfigSHA256     string
	EntrySHA256      string
	InstalledAt      string
	AlreadyInstalled bool
	CreatedNew       bool
	SharedWithCodex  bool
	KeptEnv          []string // sorted names (never values) of user-added env vars preserved on our entry
	RiskyEnv         []string // subset of KeptEnv that control code loading or PATH (see riskyEnv)
	RemovedSubTables []string // sorted names (never values) of removed TOML sub-tables on --force
}

// UninstallOpts configures Uninstall.
type UninstallOpts struct {
	Target
	Restore    bool
	Force      bool
	BackupPath string
}

// UninstallResult describes the outcome of Uninstall.
type UninstallResult struct {
	ConfigPath      string
	BackupPath      string
	Removed         bool
	Restored        bool
	SharedWithCodex bool
}

// RestoreOpts configures Restore.
type RestoreOpts struct {
	Target
	BackupPath string
	Force      bool
}

// RestoreResult describes the outcome of Restore.
type RestoreResult struct {
	ConfigPath string
	BackupPath string
}

// StatusOpts configures CheckStatus.
type StatusOpts struct {
	Target
}

// Status reports the health and integrity of the managed mcpServers entry.
type Status struct {
	Harness                 string   `json:"harness"`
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
	ManifestPresent         bool     `json:"manifest_present"`
	RecordedExe             string   `json:"recorded_exe,omitempty"`
	RecordedCommandSHA256   string   `json:"recorded_command_sha256,omitempty"`
	ConfigDigestMatches     bool     `json:"config_digest_matches"`
	BackupPath              string   `json:"backup_path,omitempty"`
	InstalledAt             string   `json:"installed_at,omitempty"`
	SharedWithCodex         bool     `json:"shared_with_codex,omitempty"`
	EnvNames                []string `json:"env_names,omitempty"` // sorted names, never values
	Issues                  []string `json:"issues,omitempty"`
}

// InstallManifest is persisted at <state>/a4sx/<harness>-plugin/a4sx-install.json.
type InstallManifest struct {
	V             int    `json:"v"`
	Harness       string `json:"harness"`
	Version       string `json:"version"`
	ServerName    string `json:"server_name"`
	Command       string `json:"command"`
	CommandSHA256 string `json:"command_sha256"`
	ConfigPath    string `json:"config_path"`
	ConfigSHA256  string `json:"config_sha256"`
	EntrySHA256   string `json:"entry_sha256"`
	BackupPath    string `json:"backup_path,omitempty"`
	BackupSHA256  string `json:"backup_sha256,omitempty"`
	BackupCommand string `json:"backup_command,omitempty"` // command of our own entry inside the backup, if any
	InstalledAt   string `json:"installed_at"`
}

// DefaultArgs returns the standard MCP plugin stdio invocation arguments for harness.
func DefaultArgs(harness string) []string {
	return []string{"mcp-plugin", "mcp", "--harness", harness}
}

// IsWindowsDevicePath reports whether p uses a Windows device/extended-length namespace
// prefix (\\.\ or \\?\ or forward-slash equivalents).
func IsWindowsDevicePath(p string) bool {
	s := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	return strings.HasPrefix(s, "//./") || strings.HasPrefix(s, "//?/") || s == "//." || s == "//?"
}

// IsValidSHA256Hex reports whether s is a strict 64-character lowercase hexadecimal SHA-256 digest.
func IsValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validateHarness(harness string) error {
	if !harnessNameRe.MatchString(harness) {
		return wrapPathErr(ErrInvalidHarness, harness)
	}
	return nil
}

func resolveServerName(name string) (string, error) {
	s := strings.TrimSpace(name)
	if s == "" {
		return DefaultServerName, nil
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", wrapPathErr(ErrPathRefused, s)
		}
	}
	return s, nil
}

func resolveArgs(harness string, args []string) ([]string, error) {
	if len(args) == 0 {
		return DefaultArgs(harness), nil
	}
	out := make([]string, len(args))
	for i, a := range args {
		if a == "" {
			return nil, wrapPathErr(ErrPathRefused, "args")
		}
		for _, r := range a {
			if r == '\x00' || r == '\n' || r == '\r' {
				return nil, wrapPathErr(ErrPathRefused, a)
			}
		}
		out[i] = a
	}
	return out, nil
}

func checkSafePaths(paths ...string) error {
	for _, p := range paths {
		if strings.TrimSpace(p) == "" || IsWindowsDevicePath(p) {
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

func resolveConfigPath(rawPath string) (configPath, parentDir string, err error) {
	p := strings.TrimSpace(rawPath)
	if p == "" || !filepath.IsAbs(p) || IsWindowsDevicePath(p) {
		return "", "", wrapPathErr(ErrPathRefused, rawPath)
	}
	if err := checkSafePaths(p); err != nil {
		return "", "", err
	}
	clean := filepath.Clean(p)
	return clean, filepath.Dir(clean), nil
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
	if exe == "" || IsWindowsDevicePath(exe) {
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

// ResolveManifestPath returns <stateDir>/a4sx/<harness>-plugin/a4sx-install.json.
func ResolveManifestPath(stateDir, harness string) (manifestPath, manifestDir string, err error) {
	if err := validateHarness(harness); err != nil {
		return "", "", err
	}
	base := strings.TrimSpace(stateDir)
	if base == "" {
		base = cli.StateHome()
	}
	if base == "" || IsWindowsDevicePath(base) {
		return "", "", wrapPathErr(ErrPathRefused, "state_dir")
	}
	if err := checkSafePaths(base); err != nil {
		return "", "", err
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", "", err
	}
	dir := filepath.Join(absBase, "a4sx", harness+"-plugin")
	return filepath.Join(dir, InstallRecordName), dir, nil
}

func isDarwinSystemSymlink(p string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	return p == "/var" || p == "/tmp" || p == "/etc"
}

// CheckParentChainNoSymlink verifies that neither targetPath nor any existing directory
// in its parent chain is a symlink, NTFS junction, or reparse point, and that every
// existing ancestor strictly above targetPath is a real directory.
// If stopAt is non-empty, validation starts at stopAt and walks down to targetPath.
// If stopAt is empty, all existing ancestors up to the filesystem root are validated.
func CheckParentChainNoSymlink(targetPath, stopAt string) error {
	if IsWindowsDevicePath(targetPath) {
		return wrapPathErr(ErrPathRefused, targetPath)
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return err
	}
	absTarget = filepath.Clean(absTarget)

	if strings.TrimSpace(stopAt) != "" {
		if IsWindowsDevicePath(stopAt) {
			return wrapPathErr(ErrPathRefused, stopAt)
		}
		absStop, err := filepath.Abs(stopAt)
		if err != nil {
			return err
		}
		absStop = filepath.Clean(absStop)
		if absStop != filepath.Dir(absStop) {
			if err := CheckNotSymlinkOrJunction(absStop); err != nil {
				return err
			}
			if fi, err := os.Lstat(absStop); err == nil && !fi.IsDir() {
				return wrapPathErr(ErrPathRefused, absStop)
			}
		}
		rel, ok := relWithin(absStop, absTarget)
		if !ok {
			return wrapPathErr(ErrPathRefused, absTarget)
		}
		if rel == "." {
			return CheckNotSymlinkOrJunction(absTarget)
		}
		parts := strings.Split(rel, string(filepath.Separator))
		cur := absStop
		for i, part := range parts {
			if part == "" || part == "." {
				continue
			}
			cur = filepath.Join(cur, part)
			if err := CheckNotSymlinkOrJunction(cur); err != nil {
				return err
			}
			isLast := i == len(parts)-1
			if !isLast {
				fi, err := os.Lstat(cur)
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						return nil
					}
					return err
				}
				if !fi.IsDir() {
					return wrapPathErr(ErrPathRefused, cur)
				}
			}
		}
		return nil
	}

	// No stopAt: collect ancestors from parent(absTarget) up to (excluding) filesystem root.
	var ancestors []string
	cur := filepath.Dir(absTarget)
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		ancestors = append(ancestors, cur)
		cur = parent
	}
	for i := len(ancestors) - 1; i >= 0; i-- {
		p := ancestors[i]
		if isDarwinSystemSymlink(p) {
			continue
		}
		if err := CheckNotSymlinkOrJunction(p); err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if !fi.IsDir() {
			return wrapPathErr(ErrPathRefused, p)
		}
	}
	return CheckNotSymlinkOrJunction(absTarget)
}

func preValidateManifestPaths(stateDir, harness string) error {
	recPath, recDir, err := ResolveManifestPath(stateDir, harness)
	if err != nil {
		return err
	}
	base := strings.TrimSpace(stateDir)
	if base == "" {
		base = cli.StateHome()
	}
	if err := CheckParentChainNoSymlink(recPath, base); err != nil {
		return err
	}
	return CheckNotSymlinkOrJunction(filepath.Join(recDir, LockFileName))
}

func acquireOpLock(stateDir, harness string) (func(), error) {
	if err := preValidateManifestPaths(stateDir, harness); err != nil {
		return nil, err
	}
	_, recDir, err := ResolveManifestPath(stateDir, harness)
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
	if err := CheckNotSymlinkOrJunction(lockPath); err != nil {
		return nil, err
	}
	f, err := openLockFileNoFollow(lockPath)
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

// ReadRegularFileNoFollow reads path without following symlinks/reparse points, using
// O_NONBLOCK on Unix so FIFOs cannot block, verifies it is a regular file, and bounds
// reads to maxBytes (defaulting to MaxConfigFileSize).
func ReadRegularFileNoFollow(path string, maxBytes int64) ([]byte, bool, error) {
	if maxBytes <= 0 {
		maxBytes = MaxConfigFileSize
	}
	if IsWindowsDevicePath(path) {
		return nil, false, wrapPathErr(ErrPathRefused, path)
	}
	if err := CheckNotSymlinkOrJunction(path); err != nil {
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
	if fi.Size() > maxBytes {
		return nil, false, wrapPathErr(ErrFileTooLarge, path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, false, wrapPathErr(ErrFileTooLarge, path)
	}
	return raw, true, nil
}

// hashExecutableRegularNoFollow computes the SHA-256 of the executable file at path
// without following symlinks/reparse points, verifying it is a regular file and bounded
// to MaxExeFileSize.
func hashExecutableRegularNoFollow(path string) (string, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || IsWindowsDevicePath(path) {
		return "", wrapPathErr(ErrPathRefused, path)
	}
	if err := CheckParentChainNoSymlink(path, ""); err != nil {
		return "", err
	}
	f, err := openReadOnlyNoFollowNonBlock(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", wrapPathErr(ErrPathRefused, path)
	}
	if fi.Size() > MaxExeFileSize {
		return "", wrapPathErr(ErrFileTooLarge, path)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxExeFileSize+1))
	if err != nil {
		return "", err
	}
	if n > MaxExeFileSize {
		return "", wrapPathErr(ErrFileTooLarge, path)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// FileSHA256IfRegular computes the bounded SHA-256 of a regular non-symlink executable at path.
// Returns "" on any error (missing, unreadable, symlink/reparse, non-regular, or oversized).
func FileSHA256IfRegular(path string) string {
	sum, err := hashExecutableRegularNoFollow(path)
	if err != nil {
		return ""
	}
	return sum
}

func sameExecutablePath(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return false
	}
	return equalPathStrings(filepath.Clean(a), filepath.Clean(b))
}

func equalPathStrings(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

type jsonFrame struct {
	isObject  bool
	expectKey bool
	seen      map[string]struct{}
}

// ValidateStrictJSONObject validates that raw is a single JSON object with no syntax
// errors, no trailing tokens, bounded nesting depth, and no duplicate keys (exact or
// ASCII/Unicode case-folded) at any level.
func ValidateStrictJSONObject(raw []byte, path string) error {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, utf8BOM))
	if len(trimmed) == 0 {
		return wrapPathErr(ErrMalformedConfig, path)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return wrapPathErr(ErrMalformedConfig, path)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return wrapPathErr(ErrMalformedConfig, path)
	}

	stack := []jsonFrame{{
		isObject:  true,
		expectKey: true,
		seen:      map[string]struct{}{},
	}}

	for len(stack) > 0 {
		tok, err := dec.Token()
		if err != nil {
			return wrapPathErr(ErrMalformedConfig, path)
		}
		top := &stack[len(stack)-1]
		if top.isObject {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].isObject {
					stack[len(stack)-1].expectKey = true
				}
				continue
			}
			if top.expectKey {
				key, ok := tok.(string)
				if !ok {
					return wrapPathErr(ErrMalformedConfig, path)
				}
				folded := strings.ToLower(key)
				if _, dup := top.seen[folded]; dup {
					return wrapPathErr(fmt.Errorf("%w: %w", ErrMalformedConfig, ErrDuplicateKey), path)
				}
				top.seen[folded] = struct{}{}
				top.expectKey = false
				continue
			}
			if d, ok := tok.(json.Delim); ok {
				switch d {
				case '{':
					if len(stack) >= maxJSONDepth {
						return wrapPathErr(ErrMalformedConfig, path)
					}
					stack = append(stack, jsonFrame{
						isObject:  true,
						expectKey: true,
						seen:      map[string]struct{}{},
					})
				case '[':
					if len(stack) >= maxJSONDepth {
						return wrapPathErr(ErrMalformedConfig, path)
					}
					stack = append(stack, jsonFrame{isObject: false})
				default:
					return wrapPathErr(ErrMalformedConfig, path)
				}
				continue
			}
			top.expectKey = true
		} else {
			if d, ok := tok.(json.Delim); ok {
				switch d {
				case ']':
					stack = stack[:len(stack)-1]
					if len(stack) > 0 && stack[len(stack)-1].isObject {
						stack[len(stack)-1].expectKey = true
					}
				case '{':
					if len(stack) >= maxJSONDepth {
						return wrapPathErr(ErrMalformedConfig, path)
					}
					stack = append(stack, jsonFrame{
						isObject:  true,
						expectKey: true,
						seen:      map[string]struct{}{},
					})
				case '[':
					if len(stack) >= maxJSONDepth {
						return wrapPathErr(ErrMalformedConfig, path)
					}
					stack = append(stack, jsonFrame{isObject: false})
				default:
					return wrapPathErr(ErrMalformedConfig, path)
				}
			}
		}
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return wrapPathErr(ErrMalformedConfig, path)
	}
	return nil
}

type parsedConfig struct {
	rawDoc     map[string]json.RawMessage
	rawServers map[string]json.RawMessage
	hasServers bool
}

func parseConfigJSON(raw []byte, path string) (*parsedConfig, error) {
	if err := ValidateStrictJSONObject(raw, path); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, utf8BOM))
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

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// writePrivateExclusive creates a brand-new private file (O_EXCL / CREATE_NEW, never
// following links and never overwriting an existing file), writes all bytes, fsyncs,
// and closes. Removes the file on any failure.
func writePrivateExclusive(path string, data []byte) error {
	if IsWindowsDevicePath(path) {
		return wrapPathErr(ErrPathRefused, path)
	}
	if err := CheckNotSymlinkOrJunction(path); err != nil {
		return err
	}
	f, err := pf.OpenNoFollow(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	if n, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	} else if n != len(data) {
		_ = f.Close()
		_ = os.Remove(path)
		return io.ErrShortWrite
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// beforeConfigReplace is a test seam invoked right before the pre-replace concurrency check.
var beforeConfigReplace func()

// writeConfigAtomicChecked atomically replaces path only if path still matches
// (expectedExisted, expectedBytes) immediately before the replace and no symlink
// or reparse point was introduced in the parent chain or target.
func writeConfigAtomicChecked(path string, data []byte, expectedExisted bool, expectedBytes []byte, stopAt string) error {
	if IsWindowsDevicePath(path) {
		return wrapPathErr(ErrPathRefused, path)
	}
	if err := CheckParentChainNoSymlink(path, stopAt); err != nil {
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
	if err := CheckParentChainNoSymlink(path, stopAt); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	curRaw, curExisted, err := ReadRegularFileNoFollow(path, MaxConfigFileSize)
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if curExisted != expectedExisted || (expectedExisted && !bytes.Equal(curRaw, expectedBytes)) {
		_ = os.Remove(tmp)
		return wrapPathErr(ErrConcurrentEdit, path)
	}
	if err := pf.Replace(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// WritePrivateAtomic atomically replaces path via a crash-safe, exclusively created
// same-directory temp file (O_EXCL + private permissions + fsync) followed by atomic replace.
func WritePrivateAtomic(path string, data []byte) error {
	if IsWindowsDevicePath(path) {
		return wrapPathErr(ErrPathRefused, path)
	}
	if err := CheckNotSymlinkOrJunction(path); err != nil {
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
	if err := CheckNotSymlinkOrJunction(path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := pf.Replace(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// writeBackupExclusive creates a timestamped .bak.<ts> file exclusively (O_EXCL + fsync),
// failing closed on non-ErrNotExist Lstat errors and never overwriting an existing backup.
func writeBackupExclusive(configPath string, now time.Time, data []byte) (string, error) {
	parentDir := filepath.Dir(configPath)
	fileName := filepath.Base(configPath)
	ts := now.UTC().Format("20060102T150405Z")

	base := filepath.Join(parentDir, fileName+".bak."+ts)
	if err := CheckNotSymlinkOrJunction(base); err != nil {
		return "", err
	}
	_, lerr := os.Lstat(base)
	if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
		return "", lerr
	}
	if errors.Is(lerr, os.ErrNotExist) {
		err := writePrivateExclusive(base, data)
		if err == nil {
			return base, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}

	for attempt := 0; attempt < maxCreateRetries; attempt++ {
		suffix, err := randomHex(4)
		if err != nil {
			return "", err
		}
		cand := filepath.Join(parentDir, fileName+".bak."+ts+"-"+suffix)
		if err := CheckNotSymlinkOrJunction(cand); err != nil {
			return "", err
		}
		_, cerr := os.Lstat(cand)
		if cerr != nil && !errors.Is(cerr, os.ErrNotExist) {
			return "", cerr
		}
		if cerr == nil {
			continue
		}
		err = writePrivateExclusive(cand, data)
		if err == nil {
			return cand, nil
		}
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return "", err
	}
	return "", wrapPathErr(os.ErrExist, base)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func buildServerEntry(exe string, args []string) map[string]any {
	return map[string]any{
		"command": exe,
		"args":    append([]string(nil), args...),
	}
}

// ownership proves an existing mcpServers.<serverName> entry belongs to a4sx:
// its command matches one of programs (our current ExePath or the Command recorded
// in a valid manifest for this exact config file and server name) and it is not a
// remote (url-based) server entry.
type ownership struct {
	programs []string
	recorded bool
}

func hasRemoteServerKey(entry map[string]any) bool {
	for k := range entry {
		if strings.EqualFold(k, "url") || strings.EqualFold(k, "serverUrl") || strings.EqualFold(k, "httpUrl") {
			return true
		}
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
	_, isObj, cmd, hasCmd, remote := inspectJSONEntry(raw)
	if !isObj || remote || !hasCmd {
		return false
	}
	return slices.ContainsFunc(o.programs, func(p string) bool {
		return sameExecutablePath(cmd, p)
	})
}

// riskyEnv reports a variable that decides which code runs inside a program: the loader's
// (LD_*, DYLD_*) and the search path (PATH). Case-insensitive for Windows parity.
func riskyEnv(name string) bool {
	up := strings.ToUpper(name)
	return up == "PATH" || strings.HasPrefix(up, "LD_") || strings.HasPrefix(up, "DYLD_")
}

// extractJSONEnvNames returns sorted unique environment variable names (never values) from a
// JSON server entry object, and the subset of those names that are risky.
func extractJSONEnvNames(entry map[string]any) (names, risky []string) {
	if entry == nil {
		return nil, nil
	}
	for k, v := range entry {
		if !strings.EqualFold(k, "env") {
			continue
		}
		if m, ok := v.(map[string]any); ok {
			for envKey := range m {
				names = append(names, envKey)
			}
		} else if v != nil {
			names = append(names, k)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	slices.Sort(names)
	names = slices.Compact(names)
	for _, n := range names {
		if riskyEnv(n) {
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

func mergePreservedOwnEntry(curRaw json.RawMessage, exe string, args []string) ([]byte, []string, []string, error) {
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(curRaw), &rawObj); err != nil || rawObj == nil {
		clean := buildServerEntry(exe, args)
		b, err := marshalJSONIndent(clean)
		return b, nil, nil, err
	}
	cmdJSON, err := json.Marshal(exe)
	if err != nil {
		return nil, nil, nil, err
	}
	argsJSON, err := json.Marshal(append([]string(nil), args...))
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

func removeServerFromParsed(pc *parsedConfig, serverName string) ([]byte, error) {
	mergedDoc := make(map[string]json.RawMessage, len(pc.rawDoc))
	for k, v := range pc.rawDoc {
		mergedDoc[k] = v
	}
	mergedServers := make(map[string]json.RawMessage, len(pc.rawServers))
	for k, v := range pc.rawServers {
		if k == serverName {
			continue
		}
		mergedServers[k] = v
	}
	serversBytes, err := marshalJSONIndent(mergedServers)
	if err != nil {
		return nil, err
	}
	mergedDoc["mcpServers"] = json.RawMessage(bytes.TrimSpace(serversBytes))
	return marshalJSONIndent(mergedDoc)
}

func cleanupAbortedBackup(configPath, backupPath string) {
	if backupPath == "" {
		return
	}
	if cur, ok, err := ReadRegularFileNoFollow(configPath, MaxConfigFileSize); err == nil && ok && len(bytes.TrimSpace(cur)) > 0 {
		_ = os.Remove(backupPath)
	}
}

func entryMatches(entry map[string]any, exe string, wantArgs []string) (cmdOK, argsOK, zeroSecretsOK bool) {
	if entry == nil {
		return false, false, false
	}
	cmd, _ := entry["command"].(string)
	cmdOK = sameExecutablePath(cmd, exe)

	if rawArgs, ok := entry["args"].([]any); ok && len(rawArgs) == len(wantArgs) {
		match := true
		for i, want := range wantArgs {
			if s, ok := rawArgs[i].(string); !ok || s != want {
				match = false
				break
			}
		}
		argsOK = match
	} else if strArgs, ok := entry["args"].([]string); ok && len(strArgs) == len(wantArgs) {
		match := true
		for i, want := range wantArgs {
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

func validateManifest(m *InstallManifest, expectedHarness, path string) error {
	if m == nil || m.V != 1 {
		return wrapPathErr(ErrMalformedConfig, path)
	}
	if err := validateHarness(m.Harness); err != nil {
		return wrapPathErr(ErrMalformedConfig, path)
	}
	if expectedHarness != "" && m.Harness != expectedHarness {
		return wrapPathErr(ErrMalformedConfig, path)
	}
	if _, _, err := resolveConfigPath(m.ConfigPath); err != nil {
		return wrapPathErr(ErrMalformedConfig, path)
	}
	if strings.TrimSpace(m.Command) == "" || !filepath.IsAbs(m.Command) || checkSafePaths(m.Command) != nil {
		return wrapPathErr(ErrMalformedConfig, path)
	}
	if !IsValidSHA256Hex(m.CommandSHA256) {
		return wrapPathErr(ErrMalformedConfig, path)
	}
	if m.ConfigSHA256 != "" && !IsValidSHA256Hex(m.ConfigSHA256) {
		return wrapPathErr(ErrMalformedConfig, path)
	}
	if m.EntrySHA256 != "" && !IsValidSHA256Hex(m.EntrySHA256) {
		return wrapPathErr(ErrMalformedConfig, path)
	}
	if m.BackupSHA256 != "" && !IsValidSHA256Hex(m.BackupSHA256) {
		return wrapPathErr(ErrMalformedConfig, path)
	}
	if m.BackupPath != "" {
		if !filepath.IsAbs(m.BackupPath) || checkSafePaths(m.BackupPath) != nil {
			return wrapPathErr(ErrMalformedConfig, path)
		}
	}
	if m.BackupCommand != "" {
		if !filepath.IsAbs(m.BackupCommand) || checkSafePaths(m.BackupCommand) != nil {
			return wrapPathErr(ErrMalformedConfig, path)
		}
	}
	return nil
}

// WriteManifest writes m atomically to <state>/a4sx/<harness>-plugin/a4sx-install.json
// inside a private owner-only directory after validating all manifest fields.
func WriteManifest(stateDir, harness string, m InstallManifest) (string, error) {
	recPath, recDir, err := ResolveManifestPath(stateDir, harness)
	if err != nil {
		return "", err
	}
	if err := preValidateManifestPaths(stateDir, harness); err != nil {
		return "", err
	}
	if m.V == 0 {
		m.V = 1
	}
	if m.Harness == "" {
		m.Harness = harness
	}
	if m.Version == "" {
		if PluginVersion != "" {
			m.Version = PluginVersion
		} else {
			m.Version = "0.0.0-dev"
		}
	}
	if err := validateManifest(&m, harness, recPath); err != nil {
		return "", err
	}
	base := strings.TrimSpace(stateDir)
	if base == "" {
		base = cli.StateHome()
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	if err := pf.SecureDir(recDir, base); err != nil {
		return "", err
	}
	raw, err := marshalJSONIndent(m)
	if err != nil {
		return "", err
	}
	if err := WritePrivateAtomic(recPath, raw); err != nil {
		return "", err
	}
	return recPath, nil
}

// ReadManifest reads and strictly validates <state>/a4sx/<harness>-plugin/a4sx-install.json
// (case-folded duplicate key refusal, closed schema via DisallowUnknownFields, and field validation).
func ReadManifest(stateDir, harness string) (*InstallManifest, string, bool, error) {
	recPath, _, err := ResolveManifestPath(stateDir, harness)
	if err != nil {
		return nil, "", false, err
	}
	if err := preValidateManifestPaths(stateDir, harness); err != nil {
		return nil, recPath, false, err
	}
	raw, exists, err := ReadRegularFileNoFollow(recPath, MaxConfigFileSize)
	if err != nil || !exists {
		return nil, recPath, exists, err
	}
	if err := ValidateStrictJSONObject(raw, recPath); err != nil {
		return nil, recPath, true, err
	}
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(raw, utf8BOM)))
	dec.DisallowUnknownFields()
	var m InstallManifest
	if err := dec.Decode(&m); err != nil {
		return nil, recPath, true, wrapPathErr(ErrMalformedConfig, recPath)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, recPath, true, wrapPathErr(ErrMalformedConfig, recPath)
	}
	if err := validateManifest(&m, harness, recPath); err != nil {
		return nil, recPath, true, err
	}
	return &m, recPath, true, nil
}

// RemoveManifest removes <state>/a4sx/<harness>-plugin/a4sx-install.json if present and not a symlink.
func RemoveManifest(stateDir, harness string) error {
	recPath, _, err := ResolveManifestPath(stateDir, harness)
	if err != nil {
		return err
	}
	if err := preValidateManifestPaths(stateDir, harness); err != nil {
		return err
	}
	if err := os.Remove(recPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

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

// Install merges mcpServers.<serverName> into the target JSON config atomically while
// preserving all unrelated top-level keys and unrelated mcpServers entries verbatim.
func Install(opts InstallOpts) (InstallResult, error) {
	if err := validateHarness(opts.Harness); err != nil {
		return InstallResult{}, err
	}
	serverName, err := resolveServerName(opts.ServerName)
	if err != nil {
		return InstallResult{}, err
	}
	args, err := resolveArgs(opts.Harness, opts.Args)
	if err != nil {
		return InstallResult{}, err
	}
	configPath, parentDir, err := resolveConfigPath(opts.ConfigPath)
	if err != nil {
		return InstallResult{}, err
	}
	exe, err := resolveExePath(opts.ExePath)
	if err != nil {
		return InstallResult{}, err
	}
	// Fail closed if ExePath is missing, unreadable, symlink/reparse, non-regular, or oversized.
	cmdSum, err := hashExecutableRegularNoFollow(exe)
	if err != nil {
		return InstallResult{}, err
	}
	if err := CheckParentChainNoSymlink(configPath, opts.RootDir); err != nil {
		return InstallResult{}, err
	}
	if err := preValidateManifestPaths(opts.StateDir, opts.Harness); err != nil {
		return InstallResult{}, err
	}

	unlock, err := acquireOpLock(opts.StateDir, opts.Harness)
	if err != nil {
		return InstallResult{}, err
	}
	defer unlock()

	if err := CheckParentChainNoSymlink(configPath, opts.RootDir); err != nil {
		return InstallResult{}, err
	}

	rawExisting, existed, err := ReadRegularFileNoFollow(configPath, MaxConfigFileSize)
	if err != nil {
		return InstallResult{}, err
	}
	var preSum string
	var pc *parsedConfig
	if existed {
		preSum = sha256Hex(rawExisting)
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

	// A manifest that cannot be read or belongs to another config file does not prove ownership.
	prev, recPath, hasPrev, prevErr := ReadManifest(opts.StateDir, opts.Harness)
	if prevErr != nil || !hasPrev || !sameExecutablePath(prev.ConfigPath, configPath) {
		prev, hasPrev = &InstallManifest{}, false
	}
	own := ownership{programs: []string{exe}}
	if hasPrev && prev.ServerName == serverName {
		own.programs = append(own.programs, prev.Command)
		own.recorded = true
	}

	curRaw, hasExistingEntry := pc.rawServers[serverName]
	isOurs := own.coversJSON(curRaw, hasExistingEntry)
	if hasExistingEntry && !isOurs && !opts.Force {
		return InstallResult{}, wrapPathErr(ErrForeignEntry, configPath)
	}

	canonicalEntry := buildServerEntry(exe, args)
	canonicalBytes, err := marshalJSONIndent(canonicalEntry)
	if err != nil {
		return InstallResult{}, err
	}
	entrySum := sha256Hex(canonicalBytes)

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	ver := opts.Version
	if ver == "" {
		ver = PluginVersion
	}

	if existed && !opts.Force && hasExistingEntry && isOurs {
		if cur, ok := decodeEntryObject(curRaw); ok {
			cmdOK, argsOK, _ := entryMatches(cur, exe, args)
			if cmdOK && argsOK {
				keptEnv, riskyEnv := extractJSONEnvNames(cur)
				if hasPrev &&
					prev.ServerName == serverName &&
					sameExecutablePath(prev.Command, exe) &&
					prev.CommandSHA256 == cmdSum &&
					prev.EntrySHA256 == entrySum {
					return InstallResult{
						ConfigPath:       configPath,
						BackupPath:       prev.BackupPath,
						ManifestPath:     recPath,
						ExePath:          exe,
						CommandSHA256:    prev.CommandSHA256,
						ConfigSHA256:     prev.ConfigSHA256,
						EntrySHA256:      entrySum,
						InstalledAt:      prev.InstalledAt,
						AlreadyInstalled: true,
						KeptEnv:          keptEnv,
						RiskyEnv:         riskyEnv,
					}, nil
				}
				// Config entry is already up to date (only manifest needs creation or command_sha256 repair).
				// Preserve any existing backup/config_sha256 pairing so Restore still detects post-install drift.
				now := nowFn().UTC()
				installedAt := now.Format(time.RFC3339)
				nextManifest := InstallManifest{
					V:             1,
					Harness:       opts.Harness,
					Version:       ver,
					ServerName:    serverName,
					Command:       exe,
					CommandSHA256: cmdSum,
					ConfigPath:    configPath,
					ConfigSHA256:  preSum,
					EntrySHA256:   entrySum,
					InstalledAt:   installedAt,
				}
				if hasPrev {
					nextManifest.ConfigSHA256 = prev.ConfigSHA256
					nextManifest.BackupPath = prev.BackupPath
					nextManifest.BackupSHA256 = prev.BackupSHA256
					nextManifest.BackupCommand = prev.BackupCommand
				}
				manifestPath, err := WriteManifest(opts.StateDir, opts.Harness, nextManifest)
				if err != nil {
					return InstallResult{}, err
				}
				return InstallResult{
					ConfigPath:    configPath,
					BackupPath:    nextManifest.BackupPath,
					ManifestPath:  manifestPath,
					ExePath:       exe,
					CommandSHA256: cmdSum,
					ConfigSHA256:  nextManifest.ConfigSHA256,
					EntrySHA256:   entrySum,
					InstalledAt:   installedAt,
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
		entryBytes, keptEnv, riskyEnv, err = mergePreservedOwnEntry(curRaw, exe, args)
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

	mergedDoc := make(map[string]json.RawMessage, len(pc.rawDoc)+1)
	for k, v := range pc.rawDoc {
		mergedDoc[k] = v
	}
	mergedServers := make(map[string]json.RawMessage, len(pc.rawServers)+1)
	for k, v := range pc.rawServers {
		mergedServers[k] = v
	}
	mergedServers[serverName] = json.RawMessage(bytes.TrimSpace(entryBytes))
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
		return InstallResult{}, wrapPathErr(ErrFileTooLarge, configPath)
	}
	if _, err := parseConfigJSON(outBytes, configPath); err != nil {
		return InstallResult{}, err
	}

	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return InstallResult{}, err
	}
	if err := CheckParentChainNoSymlink(configPath, opts.RootDir); err != nil {
		return InstallResult{}, err
	}

	now := nowFn().UTC()

	var backupPath, backupSum string
	if existed {
		backupPath, err = writeBackupExclusive(configPath, now, rawExisting)
		if err != nil {
			return InstallResult{}, err
		}
		backupSum = sha256Hex(rawExisting)
	}

	if err := writeConfigAtomicChecked(configPath, outBytes, existed, rawExisting, opts.RootDir); err != nil {
		cleanupAbortedBackup(configPath, backupPath)
		return InstallResult{}, err
	}
	configSum := sha256Hex(outBytes)
	installedAt := now.Format(time.RFC3339)

	manifestPath, err := WriteManifest(opts.StateDir, opts.Harness, InstallManifest{
		V:             1,
		Harness:       opts.Harness,
		Version:       ver,
		ServerName:    serverName,
		Command:       exe,
		CommandSHA256: cmdSum,
		ConfigPath:    configPath,
		ConfigSHA256:  configSum,
		EntrySHA256:   entrySum,
		BackupPath:    backupPath,
		BackupSHA256:  backupSum,
		BackupCommand: backupCommand,
		InstalledAt:   installedAt,
	})
	if err != nil {
		return InstallResult{}, err
	}

	return InstallResult{
		ConfigPath:    configPath,
		BackupPath:    backupPath,
		ManifestPath:  manifestPath,
		ExePath:       exe,
		CommandSHA256: cmdSum,
		ConfigSHA256:  configSum,
		EntrySHA256:   entrySum,
		InstalledAt:   installedAt,
		CreatedNew:    !existed,
		KeptEnv:       keptEnv,
		RiskyEnv:      riskyEnv,
	}, nil
}

// Uninstall removes only mcpServers.<serverName> from the target JSON config,
// preserving all unrelated keys and servers verbatim, or restores from backup
// when opts.Restore is true.
func Uninstall(opts UninstallOpts) (UninstallResult, error) {
	if opts.Restore {
		rr, err := Restore(RestoreOpts{
			Target:     opts.Target,
			BackupPath: opts.BackupPath,
			Force:      opts.Force,
		})
		if err != nil {
			return UninstallResult{}, err
		}
		return UninstallResult{
			ConfigPath: rr.ConfigPath,
			BackupPath: rr.BackupPath,
			Removed:    true,
			Restored:   true,
		}, nil
	}

	if err := validateHarness(opts.Harness); err != nil {
		return UninstallResult{}, err
	}
	serverName, err := resolveServerName(opts.ServerName)
	if err != nil {
		return UninstallResult{}, err
	}
	configPath, _, err := resolveConfigPath(opts.ConfigPath)
	if err != nil {
		return UninstallResult{}, err
	}
	if err := CheckParentChainNoSymlink(configPath, opts.RootDir); err != nil {
		return UninstallResult{}, err
	}
	if err := preValidateManifestPaths(opts.StateDir, opts.Harness); err != nil {
		return UninstallResult{}, err
	}

	unlock, err := acquireOpLock(opts.StateDir, opts.Harness)
	if err != nil {
		return UninstallResult{}, err
	}
	defer unlock()

	if err := CheckParentChainNoSymlink(configPath, opts.RootDir); err != nil {
		return UninstallResult{}, err
	}

	manifest, _, hasRec, recErr := ReadManifest(opts.StateDir, opts.Harness)
	if recErr != nil {
		return UninstallResult{}, recErr
	}
	recordHere := hasRec && sameExecutablePath(manifest.ConfigPath, configPath)

	var own ownership
	if exe, err := resolveExePath(opts.ExePath); err == nil {
		own.programs = append(own.programs, exe)
	}
	if recordHere && manifest.ServerName == serverName {
		own.programs = append(own.programs, manifest.Command)
		own.recorded = true
	}

	rawExisting, existed, err := ReadRegularFileNoFollow(configPath, MaxConfigFileSize)
	if err != nil {
		return UninstallResult{}, err
	}
	if !existed {
		if recordHere {
			if err := RemoveManifest(opts.StateDir, opts.Harness); err != nil {
				return UninstallResult{}, err
			}
		}
		return UninstallResult{ConfigPath: configPath, Removed: false}, nil
	}

	pc, err := parseConfigJSON(rawExisting, configPath)
	if err != nil {
		return UninstallResult{}, err
	}
	rawEntry, hasEntry := pc.rawServers[serverName]
	if !pc.hasServers || !hasEntry {
		if recordHere {
			if err := RemoveManifest(opts.StateDir, opts.Harness); err != nil {
				return UninstallResult{}, err
			}
		}
		return UninstallResult{ConfigPath: configPath, Removed: false}, nil
	}

	isOurs := own.coversJSON(rawEntry, true)
	if !isOurs && !opts.Force {
		return UninstallResult{}, wrapPathErr(ErrForeignEntry, configPath)
	}

	outBytes, err := removeServerFromParsed(pc, serverName)
	if err != nil {
		return UninstallResult{}, err
	}
	if len(outBytes) > MaxConfigFileSize {
		return UninstallResult{}, wrapPathErr(ErrFileTooLarge, configPath)
	}
	if _, err := parseConfigJSON(outBytes, configPath); err != nil {
		return UninstallResult{}, err
	}

	var backupPath string
	if !isOurs || entryNeedsBackupOnUninstall(rawEntry) {
		nowFn := opts.Now
		if nowFn == nil {
			nowFn = time.Now
		}
		backupPath, err = writeBackupExclusive(configPath, nowFn().UTC(), rawExisting)
		if err != nil {
			return UninstallResult{}, err
		}
	}

	if err := writeConfigAtomicChecked(configPath, outBytes, true, rawExisting, opts.RootDir); err != nil {
		cleanupAbortedBackup(configPath, backupPath)
		return UninstallResult{}, err
	}
	if recordHere {
		if err := RemoveManifest(opts.StateDir, opts.Harness); err != nil {
			return UninstallResult{}, err
		}
	}

	return UninstallResult{
		ConfigPath: configPath,
		BackupPath: backupPath,
		Removed:    true,
	}, nil
}

// Restore atomically restores the target JSON config from its pre-edit backup after
// verifying backup containment, backup SHA-256 integrity, JSON validity, and no
// post-install config drift (unless opts.Force is true).
func Restore(opts RestoreOpts) (RestoreResult, error) {
	if err := validateHarness(opts.Harness); err != nil {
		return RestoreResult{}, err
	}
	configPath, parentDir, err := resolveConfigPath(opts.ConfigPath)
	if err != nil {
		return RestoreResult{}, err
	}
	if err := CheckParentChainNoSymlink(configPath, opts.RootDir); err != nil {
		return RestoreResult{}, err
	}
	if bp := strings.TrimSpace(opts.BackupPath); bp != "" {
		if err := checkSafePaths(bp); err != nil {
			return RestoreResult{}, err
		}
		if err := CheckNotSymlinkOrJunction(bp); err != nil {
			return RestoreResult{}, err
		}
	}
	if err := preValidateManifestPaths(opts.StateDir, opts.Harness); err != nil {
		return RestoreResult{}, err
	}

	unlock, err := acquireOpLock(opts.StateDir, opts.Harness)
	if err != nil {
		return RestoreResult{}, err
	}
	defer unlock()

	if err := CheckParentChainNoSymlink(configPath, opts.RootDir); err != nil {
		return RestoreResult{}, err
	}

	manifest, _, hasRec, recErr := ReadManifest(opts.StateDir, opts.Harness)
	if recErr != nil {
		return RestoreResult{}, recErr
	}
	if !hasRec || !sameExecutablePath(manifest.ConfigPath, configPath) {
		return RestoreResult{}, wrapPathErr(ErrNoBackup, configPath)
	}

	backupPath := strings.TrimSpace(opts.BackupPath)
	if backupPath == "" {
		backupPath = manifest.BackupPath
	}
	if backupPath == "" {
		return RestoreResult{}, wrapPathErr(ErrNoBackup, configPath)
	}
	if !isStrictlyInsideDir(backupPath, parentDir) {
		return RestoreResult{}, wrapPathErr(ErrBackupIntegrity, configPath)
	}
	absBackup, err := filepath.Abs(backupPath)
	if err != nil {
		return RestoreResult{}, err
	}
	backupPath = filepath.Clean(absBackup)

	if err := CheckNotSymlinkOrJunction(backupPath); err != nil {
		return RestoreResult{}, err
	}
	rawBackup, exists, err := ReadRegularFileNoFollow(backupPath, MaxConfigFileSize)
	if err != nil {
		return RestoreResult{}, err
	}
	if !exists {
		return RestoreResult{}, wrapPathErr(ErrNoBackup, configPath)
	}
	if !IsValidSHA256Hex(manifest.BackupSHA256) || sha256Hex(rawBackup) != manifest.BackupSHA256 {
		return RestoreResult{}, wrapPathErr(ErrBackupIntegrity, configPath)
	}
	pcBak, err := parseConfigJSON(rawBackup, backupPath)
	if err != nil {
		return RestoreResult{}, err
	}

	serverName := strings.TrimSpace(manifest.ServerName)
	if serverName == "" {
		serverName, err = resolveServerName(opts.ServerName)
		if err != nil {
			return RestoreResult{}, err
		}
	}
	restored := rawBackup
	if pcBak.hasServers {
		if bakEntry, hasBakEntry := pcBak.rawServers[serverName]; hasBakEntry {
			var bakOwn ownership
			if manifest.BackupCommand != "" {
				bakOwn = ownership{programs: []string{manifest.BackupCommand}, recorded: true}
			} else {
				bakOwn = ownership{programs: []string{manifest.Command}, recorded: true}
				if exe, exeErr := resolveExePath(opts.ExePath); exeErr == nil {
					bakOwn.programs = append(bakOwn.programs, exe)
				}
			}
			if bakOwn.coversJSON(bakEntry, true) {
				stripped, stripErr := removeServerFromParsed(pcBak, serverName)
				if stripErr != nil {
					return RestoreResult{}, stripErr
				}
				if len(stripped) > MaxConfigFileSize {
					return RestoreResult{}, wrapPathErr(ErrFileTooLarge, configPath)
				}
				if _, err := parseConfigJSON(stripped, configPath); err != nil {
					return RestoreResult{}, err
				}
				restored = stripped
			}
		}
	}

	curRaw, curExisted, err := ReadRegularFileNoFollow(configPath, MaxConfigFileSize)
	if err != nil {
		return RestoreResult{}, err
	}
	if !opts.Force {
		// Fail closed if config_sha256 is empty or malformed, or if current config drifted.
		if !IsValidSHA256Hex(manifest.ConfigSHA256) {
			return RestoreResult{}, wrapPathErr(ErrDriftDetected, configPath)
		}
		if !curExisted || sha256Hex(curRaw) != manifest.ConfigSHA256 {
			return RestoreResult{}, wrapPathErr(ErrDriftDetected, configPath)
		}
	}

	var driftBackup string
	if opts.Force && curExisted && sha256Hex(curRaw) != manifest.ConfigSHA256 {
		nowFn := opts.Now
		if nowFn == nil {
			nowFn = time.Now
		}
		driftBackup, err = writeBackupExclusive(configPath, nowFn().UTC(), curRaw)
		if err != nil {
			return RestoreResult{}, err
		}
	}

	if err := writeConfigAtomicChecked(configPath, restored, curExisted, curRaw, opts.RootDir); err != nil {
		cleanupAbortedBackup(configPath, driftBackup)
		return RestoreResult{}, err
	}
	if err := RemoveManifest(opts.StateDir, opts.Harness); err != nil {
		return RestoreResult{}, err
	}

	return RestoreResult{
		ConfigPath: configPath,
		BackupPath: backupPath,
	}, nil
}

// CheckStatus inspects the target JSON config and install manifest read-only,
// reporting presence, symlink refusal, JSON validity, manifest errors, command_sha256
// drift, and zero-secrets compliance without silently swallowing manifest errors.
func CheckStatus(opts StatusOpts) (Status, error) {
	if err := validateHarness(opts.Harness); err != nil {
		return Status{}, err
	}
	serverName, err := resolveServerName(opts.ServerName)
	if err != nil {
		return Status{}, err
	}
	wantArgs, err := resolveArgs(opts.Harness, opts.Args)
	if err != nil {
		return Status{}, err
	}
	configPath, _, err := resolveConfigPath(opts.ConfigPath)
	if err != nil {
		return Status{}, err
	}
	st := Status{
		Harness:    opts.Harness,
		ConfigPath: configPath,
	}

	exe, exeErr := resolveExePath(opts.ExePath)

	manifest, _, hasRec, recErr := ReadManifest(opts.StateDir, opts.Harness)
	if recErr != nil {
		switch {
		case errors.Is(recErr, ErrSymlinkRefused):
			st.SymlinkDetected = true
			st.Issues = append(st.Issues, "manifest_symlink_refused")
		case errors.Is(recErr, ErrFileTooLarge):
			st.Issues = append(st.Issues, "manifest_too_large")
		case errors.Is(recErr, ErrDuplicateKey):
			st.Issues = append(st.Issues, "manifest_duplicate_json_key")
		case errors.Is(recErr, ErrMalformedConfig):
			st.Issues = append(st.Issues, "manifest_invalid")
		default:
			st.Issues = append(st.Issues, "manifest_read_error")
		}
	} else if hasRec {
		st.ManifestPresent = true
		st.RecordedExe = manifest.Command
		st.RecordedCommandSHA256 = manifest.CommandSHA256
		st.BackupPath = manifest.BackupPath
		st.InstalledAt = manifest.InstalledAt
	}

	if err := CheckParentChainNoSymlink(configPath, opts.RootDir); err != nil {
		if errors.Is(err, ErrSymlinkRefused) {
			st.SymlinkDetected = true
			st.Issues = append(st.Issues, "symlink_refused")
			return st, nil
		}
		return st, err
	}

	raw, existed, err := ReadRegularFileNoFollow(configPath, MaxConfigFileSize)
	if err != nil {
		if errors.Is(err, ErrSymlinkRefused) {
			st.SymlinkDetected = true
			st.Issues = append(st.Issues, "symlink_refused")
			return st, nil
		}
		if errors.Is(err, ErrFileTooLarge) {
			st.ConfigExists = true
			st.Issues = append(st.Issues, "file_too_large")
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
		if errors.Is(err, ErrDuplicateKey) {
			st.Issues = append(st.Issues, "duplicate_json_key")
		} else {
			st.Issues = append(st.Issues, "malformed_json")
		}
		return st, nil
	}
	st.ConfigValidJSON = true

	if recErr == nil && hasRec {
		if !IsValidSHA256Hex(manifest.ConfigSHA256) || sha256Hex(raw) != manifest.ConfigSHA256 {
			st.ConfigDigestMatches = false
			st.Issues = append(st.Issues, "config_modified_since_install")
		} else {
			st.ConfigDigestMatches = true
		}
	}

	rawEntry, ok := pc.rawServers[serverName]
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
	st.CommandPath, _ = entry["command"].(string)

	wantExe := exe
	if exeErr != nil {
		wantExe = ""
	}
	cmdOK, argsOK, zeroOK := entryMatches(entry, wantExe, wantArgs)
	st.CommandMatchesCurrentEx = wantExe != "" && cmdOK
	st.ArgsValid = argsOK
	st.ZeroSecretsOK = zeroOK

	if wantExe != "" && !st.CommandMatchesCurrentEx {
		st.Issues = append(st.Issues, "stale_exe_path")
	}
	if recErr == nil && hasRec {
		if !IsValidSHA256Hex(manifest.CommandSHA256) {
			st.CommandSHA256Matches = false
			st.Issues = append(st.Issues, "command_sha256_mismatch")
		} else {
			curCmdSum, hashErr := hashExecutableRegularNoFollow(st.CommandPath)
			if hashErr != nil {
				st.CommandSHA256Matches = false
				if errors.Is(hashErr, ErrSymlinkRefused) {
					st.SymlinkDetected = true
				}
				st.Issues = append(st.Issues, "command_sha256_mismatch")
			} else if curCmdSum != manifest.CommandSHA256 {
				st.CommandSHA256Matches = false
				st.Issues = append(st.Issues, "command_sha256_mismatch")
			} else {
				st.CommandSHA256Matches = true
			}
		}
	} else if recErr == nil && !hasRec {
		st.Issues = append(st.Issues, "manifest_missing")
	}
	if !st.ArgsValid {
		st.Issues = append(st.Issues, "invalid_args")
	}
	if !st.ZeroSecretsOK {
		st.Issues = append(st.Issues, "unexpected_env_in_entry")
	}
	var risky []string
	if st.EnvNames, risky = extractJSONEnvNames(entry); len(risky) > 0 {
		st.Issues = append(st.Issues, "risky_env_in_entry")
	}
	own := ownership{}
	if wantExe != "" {
		own.programs = append(own.programs, wantExe)
	}
	if recErr == nil && hasRec && manifest.ServerName == serverName && sameExecutablePath(manifest.ConfigPath, configPath) {
		own.programs = append(own.programs, manifest.Command)
		own.recorded = true
	}
	if !own.coversJSON(rawEntry, true) {
		st.Issues = append(st.Issues, "foreign_entry")
	}
	return st, nil
}
