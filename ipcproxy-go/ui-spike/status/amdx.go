package status

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// Amdx runs the a4sx CLI: preferring a native Go a4sx binary (--a4sx-bin, A4SX_CLI_BIN,
// the installed, manifest-verified binary in DefaultInstallDir, or a SHA-256-pinned
// bundled sibling) for sub-100ms startup, and falling back to the Python amdx.py from
// the installed Claude Code plugin only when no verified native Go binary is configured.
type Amdx struct {
	Bin             string // native Go a4sx executable when configured
	Python, Script  string // Python amdx.py fallback
	Origin          string // "explicit" | "env" | "bundled" | "installed" | "path" | "python" | "none"
	SiblingWarning  string // verbatim texts-desktop-cli-1 or texts-desktop-cli-2 when sibling refused
	SiblingWarnCode string // "untrusted_folder" | "checksum_mismatch"
	SiblingWarnURL  string // download link for texts-desktop-cli-2
	SiblingNote     string // informational note (e.g. dev build with unset pins)
	bundled         *bundledSiblingGuard
}

func isRegularFile(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

func nativeExeName() string {
	if runtime.GOOS == "windows" {
		return "a4sx.exe"
	}
	return "a4sx"
}

// validateExeSecurity performs fail-closed security validation on a candidate executable path:
//   - must be an absolute path with no control/NUL characters (refuses relative paths / bare names)
//   - on Windows, must end in ".exe" (case-insensitive) to prevent BatBadBut (.cmd/.bat) execution
//   - binary and its parent directory must NOT be symlinks or Windows reparse points
//   - binary must be a regular executable file (refuses directories, FIFOs, devices, sockets)
//   - binary and its parent directory must be owner/root-owned and NOT group- or world-writable
//     (on Windows: trusted owner SID and SDDL DACL with no non-owner write/delete ACEs)
func validateExeSecurity(cand, goos string) (string, bool) {
	if hasControlRune(cand) {
		return "", false
	}
	cand = strings.TrimSpace(cand)
	if cand == "" || !filepath.IsAbs(cand) {
		return "", false
	}
	clean := filepath.Clean(cand)
	if goos == "windows" && !strings.EqualFold(filepath.Ext(clean), ".exe") {
		return "", false
	}
	if goos != "windows" && strings.EqualFold(filepath.Ext(clean), ".exe") {
		return "", false
	}
	parent := filepath.Dir(clean)
	if !isTrustedExecutableDir(parent) {
		return "", false
	}
	if !isTrustedExecutableFile(clean, goos) {
		return "", false
	}
	return clean, true
}

// validateNativeCLIBin validates a candidate native a4sx CLI binary path using validateExeSecurity.
func validateNativeCLIBin(cand, goos string) (string, bool) {
	return validateExeSecurity(cand, goos)
}

// validatePATHCandidate validates an executable resolved from PATH on non-Windows hosts.
// Unlike --a4sx-bin / A4SX_CLI_BIN / direct sibling lookups (which refuse symlinks outright),
// PATH entries on macOS/Linux (e.g. Homebrew /opt/homebrew/bin/a4sx) may be symlinks inside
// a trusted non-writable directory pointing to a verified target; both the link's parent
// directory and the final resolved target + its parent directory must pass security checks.
func validatePATHCandidate(found, goos string) (string, bool) {
	if hasControlRune(found) {
		return "", false
	}
	found = strings.TrimSpace(found)
	if found == "" {
		return "", false
	}
	abs, err := filepath.Abs(found)
	if err != nil {
		return "", false
	}
	clean := filepath.Clean(abs)
	if verified, ok := validateExeSecurity(clean, goos); ok {
		return verified, true
	}
	// If it is a symlink in a trusted non-writable directory, resolve once and verify the target strictly.
	if !isTrustedExecutableDir(filepath.Dir(clean)) {
		return "", false
	}
	lfi, err := os.Lstat(clean)
	if err != nil || lfi.Mode()&os.ModeSymlink == 0 {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", false
	}
	return validateExeSecurity(resolved, goos)
}

// NewNativeCLI builds an Amdx handle pointing directly at a verified native Go a4sx binary.
// Invalid or untrusted paths (relative paths, symlinks/reparse points, non-.exe on Windows,
// non-regular files, or writable/foreign directories) yield an empty Amdx handle.
func NewNativeCLI(bin string) Amdx {
	if clean, ok := validateNativeCLIBin(bin, runtime.GOOS); ok {
		return Amdx{Bin: clean, Origin: CLIOriginExplicit}
	}
	return Amdx{}
}

// FindCLI resolves the CLI binary in order:
//  1. explicitBin (--a4sx-bin), strictly validated via validateExeSecurity
//  2. sibling a4sx inside a macOS .app/Contents/MacOS/ bundle (fail-closed; A4SX_CLI_BIN cannot hijack a .app bundle)
//  3. A4SX_CLI_BIN environment variable (outside .app bundle), strictly validated via validateExeSecurity
//  4. Installed, manifest-verified a4sx.exe / a4sx in DefaultInstallDir() (emits no sibling warnings)
//  5. Bundled sibling a4sx(.exe) in filepath.Dir(install.InitialDesktopExecPath()) on Windows/Linux
//     (release builds with all 3 build-time SHA-256 pins: folder + a4sx + a4sx-ipc-proxy + a4sx-watchdog
//     must pass security AND constant-time SHA-256 verification; never CWD or PATH)
//  6. a4sx on PATH (non-Windows outside .app bundle), validated via validatePATHCandidate
//  7. Python amdx.py from <state>/a4sx/claude-code-plugin/a4sx-mesh/.mcp.json
func FindCLI(explicitBin string) Amdx {
	installDir, _ := DefaultInstallDir()
	var lookPathFn func(string) (string, error)
	if runtime.GOOS != "windows" {
		lookPathFn = exec.LookPath
	}
	return findCLIWithPins(explicitBin, A4SX(), installDir, runtime.GOOS, install.InitialDesktopExecPath, lookPathFn, currentBundledPins())
}

func findCLIInDir(explicitBin, a4sxDir, installDir string) Amdx {
	return findCLIWithPins(explicitBin, a4sxDir, installDir, runtime.GOOS, nil, nil, currentBundledPins())
}

func findCLIWith(explicitBin, a4sxDir, goos string, exeFn func() (string, error), lookPathFn func(string) (string, error)) Amdx {
	return findCLIWithPins(explicitBin, a4sxDir, "", goos, exeFn, lookPathFn, currentBundledPins())
}

func findCLIWithPins(explicitBin, a4sxDir, installDir, goos string, exeFn func() (string, error), lookPathFn func(string) (string, error), pins BundledPins) Amdx {
	if clean, ok := validateExeSecurity(explicitBin, goos); ok {
		return Amdx{Bin: clean, Origin: CLIOriginExplicit}
	}

	var initialExe string
	if exeFn != nil {
		if exe, err := exeFn(); err == nil && strings.TrimSpace(exe) != "" {
			initialExe = strings.TrimSpace(exe)
			if _, _, inBundle := AppBundleRoot(initialExe); inBundle {
				// Fail closed inside a .app bundle: never allow A4SX_CLI_BIN, PATH, or amdx.py hijacking.
				if clean, ok := resolveBundleSibling(initialExe, "a4sx", goos); ok {
					return Amdx{Bin: clean, Origin: CLIOriginBundled}
				}
				return Amdx{Origin: CLIOriginNone}
			}
			if resolved, rerr := filepath.EvalSymlinks(initialExe); rerr == nil && resolved != initialExe {
				if _, _, inResolvedBundle := AppBundleRoot(resolved); inResolvedBundle {
					// Fail closed inside a .app bundle: never allow A4SX_CLI_BIN, PATH, or amdx.py hijacking.
					if clean, ok := resolveBundleSibling(resolved, "a4sx", goos); ok {
						return Amdx{Bin: clean, Origin: CLIOriginBundled}
					}
					return Amdx{Origin: CLIOriginNone}
				}
			}
		}
	}

	if clean, ok := validateExeSecurity(os.Getenv("A4SX_CLI_BIN"), goos); ok {
		return Amdx{Bin: clean, Origin: CLIOriginEnv}
	}

	if installDir != "" {
		if verified, ok := ResolveInstalledNativeCLI(installDir); ok {
			return Amdx{Bin: verified, Origin: CLIOriginInstalled}
		}
	}

	var sibWarn, sibWarnCode, sibWarnURL, sibNote string
	if initialExe != "" && filepath.IsAbs(initialExe) {
		appDir := filepath.Dir(filepath.Clean(initialExe))
		if sibCLI, guard, wMsg, wCode, wURL, note, ok := resolveBundledSiblingSet(appDir, goos, pins); ok {
			return Amdx{
				Bin:     sibCLI,
				Origin:  CLIOriginBundled,
				bundled: guard,
			}
		} else {
			sibWarn, sibWarnCode, sibWarnURL, sibNote = wMsg, wCode, wURL, note
		}
	}

	attachSiblingDiag := func(a Amdx) Amdx {
		a.SiblingWarning = sibWarn
		a.SiblingWarnCode = sibWarnCode
		a.SiblingWarnURL = sibWarnURL
		a.SiblingNote = sibNote
		return a
	}

	if lookPathFn != nil && goos != "windows" {
		if found, err := lookPathFn(exeNameForOS("a4sx", goos)); err == nil && strings.TrimSpace(found) != "" {
			if clean, ok := validatePATHCandidate(found, goos); ok {
				return attachSiblingDiag(Amdx{Bin: clean, Origin: CLIOriginPath})
			}
		}
	}
	// Release builds (all bundled companion SHA-256 pins set) never fall back to Python.
	if pins.isCompleteForOS(goos) {
		return attachSiblingDiag(Amdx{Origin: CLIOriginNone})
	}
	py := FindPythonAmdx(a4sxDir)
	if isRegularFile(py.Script) {
		py.Origin = CLIOriginPython
		return attachSiblingDiag(py)
	}
	return attachSiblingDiag(Amdx{Origin: CLIOriginNone})
}

// FindPythonAmdx reads the Python amdx.py launcher configured in
// <a4sxDir>/claude-code-plugin/a4sx-mesh/.mcp.json, or returns an empty Amdx handle.
func FindPythonAmdx(a4sxDir string) Amdx {
	var mcp struct {
		McpServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	p := filepath.Join(a4sxDir, "claude-code-plugin", "a4sx-mesh", ".mcp.json")
	if !readJSON(p, 1<<20, &mcp) {
		return Amdx{}
	}
	s, ok := mcp.McpServers["a4sx_mesh"]
	if !ok {
		return Amdx{}
	}
	for _, a := range s.Args {
		if strings.HasSuffix(strings.ToLower(a), ".py") {
			return Amdx{Python: s.Command, Script: a}
		}
	}
	return Amdx{}
}

// FindAmdx resolves the native Go a4sx binary if available, falling back to Python amdx.py.
func FindAmdx() Amdx {
	return FindCLI("")
}

// IsNative reports whether this handle invokes a native Go a4sx binary rather than Python amdx.py.
func (a Amdx) IsNative() bool {
	_, ok := validateNativeCLIBin(a.Bin, runtime.GOOS)
	return ok
}

// Source returns "a4sx" for the native Go CLI, "amdx" for Python fallback, or "none" if unavailable.
func (a Amdx) Source() string {
	if a.IsNative() {
		return "a4sx"
	}
	if isRegularFile(a.Script) {
		return "amdx"
	}
	return "none"
}

// Path returns the resolved binary or script path.
func (a Amdx) Path() string {
	if a.IsNative() {
		return a.Bin
	}
	return a.Script
}

func (a Amdx) OK() bool {
	return a.IsNative() || isRegularFile(a.Script)
}

// CLIOrigin returns the structured origin label ("bundled" | "installed" | "explicit" |
// "env" | "path" | "python" | "none") for Settings -> Host & Updates diagnostics.
func (a Amdx) CLIOrigin() string {
	if o := strings.TrimSpace(a.Origin); o != "" {
		return o
	}
	if a.IsNative() {
		return CLIOriginExplicit
	}
	if isRegularFile(a.Script) {
		return CLIOriginPython
	}
	return CLIOriginNone
}

// ResolutionInfo returns the structured CLI source, path, and any sibling warning or note.
func (a Amdx) ResolutionInfo() CLIResolution {
	warn := a.SiblingWarning
	warnCode := a.SiblingWarnCode
	warnURL := a.SiblingWarnURL
	if a.bundled != nil {
		if rw, rc, ru := a.bundled.runtimeWarning(); rw != "" {
			warn, warnCode, warnURL = rw, rc, ru
		}
	}
	path := a.Path()
	if path == "" && a.Bin != "" && a.Origin != "" && a.Origin != CLIOriginNone && a.Origin != CLIOriginPython {
		path = a.Bin
	}
	return CLIResolution{
		Source:      a.CLIOrigin(),
		Path:        path,
		Warning:     warn,
		WarningCode: warnCode,
		WarningURL:  warnURL,
		Note:        a.SiblingNote,
	}
}

// VerifyBeforeRun re-verifies a bundled sibling binary if any of the three sibling files
// changed in size or modTime since initial verification (failing closed on tamper/mismatch).
func (a Amdx) VerifyBeforeRun() error {
	if a.bundled == nil {
		return nil
	}
	return a.bundled.verifyBeforeRun()
}

// Run runs the configured CLI with args, without a console window, and returns stdout (or stderr's first line).
func (a Amdx) Run(timeout time.Duration, args ...string) ([]byte, error) {
	return a.runInternal(context.Background(), timeout, "", false, args...)
}

// RunContextInDir runs the configured CLI with fixed argv in dir (when non-empty), without a
// console window, respecting parent ctx and returning an error on any non-zero exit.
func (a Amdx) RunContextInDir(ctx context.Context, timeout time.Duration, dir string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return a.runInternal(ctx, timeout, dir, true, args...)
}

func (a Amdx) runInternal(parent context.Context, timeout time.Duration, dir string, strictExit bool, args ...string) ([]byte, error) {
	if !a.OK() {
		return nil, ErrCLINotFound
	}
	if err := a.VerifyBeforeRun(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	var cmd *exec.Cmd
	name := a.Source()
	if a.IsNative() {
		cmd = exec.CommandContext(ctx, a.Bin, args...)
	} else {
		cmd = exec.CommandContext(ctx, a.Python, append([]string{"-I", a.Script}, args...)...)
	}
	if strings.TrimSpace(dir) != "" {
		cmd.Dir, cmd.Env = dir, pf.NoCurrentDirPrograms(nil)
	}
	hideConsole(cmd)
	cmd.WaitDelay = 500 * time.Millisecond
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr, cmd.Stdin = &out, &errb, nil
	err := cmd.Run()
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, errors.New(name + " " + strings.Join(args, " ") + ": canceled")
		}
		return nil, errors.New(name + " " + strings.Join(args, " ") + ": timed out")
	}
	if err != nil && (strictExit || out.Len() == 0) {
		msg := strings.TrimSpace(errb.String())
		if msg == "" && strictExit {
			msg = strings.TrimSpace(out.String())
		}
		if i := strings.IndexByte(msg, '\n'); i > 0 {
			msg = msg[:i]
		}
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(plainChars(msg))
	}
	return out.Bytes(), nil
}

// decodeCLIJSON unmarshals CLI JSON output and turns structured error envelopes (e.g. {"v":1,"error":{...}})
// into Go errors so callers never mistake a signed-out error payload for a valid response.
func decodeCLIJSON(source string, args []string, b []byte) (any, error) {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, errors.New(source + " " + strings.Join(args, " ") + ": not JSON")
	}
	v = plainValue(v)
	if m, ok := v.(map[string]any); ok {
		if rawErr, has := m["error"]; has && rawErr != nil {
			if msg := cliErrorMessage(rawErr); msg != "" {
				return nil, errors.New(msg)
			}
		}
	}
	return v, nil
}

func cliErrorMessage(raw any) string {
	switch e := raw.(type) {
	case string:
		return strings.TrimSpace(e)
	case map[string]any:
		for _, k := range []string{"message", "detail", "reason", "code"} {
			if s, ok := e[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
		return "error"
	case bool:
		if e {
			return "error"
		}
	}
	return ""
}

// IsSignedIn reports whether a decoded `mesh me --json` payload represents an authenticated account
// (returning false for nil, error envelopes like {"v":1,"error":{...}}, or empty/identity-less maps).
func IsSignedIn(me any) bool {
	m, ok := me.(map[string]any)
	if !ok || len(m) == 0 {
		return false
	}
	if rawErr, has := m["error"]; has && rawErr != nil {
		if b, isBool := rawErr.(bool); !isBool || b {
			return false
		}
	}
	if okFlag, has := m["ok"].(bool); has && !okFlag {
		return false
	}
	if si, has := m["signed_in"].(bool); has {
		return si
	}
	for _, k := range []string{"user", "account", "email", "handle", "username", "id", "user_id", "account_id", "me"} {
		if v, has := m[k]; has && v != nil {
			switch x := v.(type) {
			case string:
				if strings.TrimSpace(x) != "" {
					return true
				}
			case map[string]any:
				if len(x) > 0 {
					return true
				}
			default:
				return true
			}
		}
	}
	if _, ok := m["cells"].([]any); ok {
		return true
	}
	return false
}

// JSON runs the CLI and decodes its stdout as JSON into a generic value.
func (a Amdx) JSON(timeout time.Duration, args ...string) (any, error) {
	b, err := a.Run(timeout, args...)
	if err != nil {
		return nil, err
	}
	return decodeCLIJSON(a.Source(), args, b)
}

// Flow is one running proxy, populated directly from GET /v1/status when available or from `mesh flows --running`.
type Flow struct {
	Proxy     string `json:"proxy,omitempty"`
	PID       int    `json:"pid"`
	State     string `json:"state"`
	Links     int    `json:"links"`
	Relay     int    `json:"relay"`
	Impl      string `json:"impl,omitempty"`
	Version   string `json:"version,omitempty"`
	Harness   string `json:"harness,omitempty"`
	WakeMode  string `json:"wake_mode,omitempty"`
	AgyAttach bool   `json:"agy_attach,omitempty"`
	MCPAttach bool   `json:"mcp_attach,omitempty"`
	Inbox     bool   `json:"inbox,omitempty"`
	Mesh      string `json:"mesh,omitempty"`
}

var (
	flowRx  = regexp.MustCompile(`^\s{2}(\S+)\s+(p-\S+)\s+pid\s+(\d+)\s+(\w+)`)
	linksRx = regexp.MustCompile(`mesh links:\s*(\d+)(?:\s*\((\d+) via a4sx relay\))?`)
)

// ParseFlows reads `mesh flows --running`.
func ParseFlows(text string) map[string]Flow {
	out := map[string]Flow{}
	cur := ""
	for _, line := range strings.Split(plainChars(strings.ReplaceAll(text, "\r\n", "\n")), "\n") {
		if m := flowRx.FindStringSubmatch(line); m != nil {
			pid, _ := strconv.Atoi(m[3])
			out[m[1]] = Flow{Proxy: m[2], PID: pid, State: m[4]}
			cur = m[1]
			continue
		}
		if m := linksRx.FindStringSubmatch(line); m != nil && cur != "" {
			f := out[cur]
			f.Links, _ = strconv.Atoi(m[1])
			if m[2] != "" {
				f.Relay, _ = strconv.Atoi(m[2])
			}
			out[cur] = f
		}
	}
	return out
}
