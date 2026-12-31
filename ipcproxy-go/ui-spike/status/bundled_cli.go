package status

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Build-time SHA-256 pins (64 lowercase hex) stamped via -ldflags for release desktop builds:
//
//	-ldflags "-X github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status.BundledCLISHA256=...
//	          -X github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status.BundledProxySHA256=...
//	          -X github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status.BundledWatchdogSHA256=..."
//
// Development builds where required pins are empty/unset NEVER execute a bundled sibling
// binary outside a macOS .app bundle (fail-closed). On darwin, only CLI and Proxy are
// required because macOS does not ship a4sx-watchdog (LaunchAgent KeepAlive is used).
var (
	BundledCLISHA256      string
	BundledProxySHA256    string
	BundledWatchdogSHA256 string
)

const (
	// CLIOrigin values identifying where the active CLI binary or script was resolved from.
	CLIOriginExplicit  = "explicit"
	CLIOriginEnv       = "env"
	CLIOriginBundled   = "bundled"
	CLIOriginInstalled = "installed"
	CLIOriginPath      = "path"
	CLIOriginPython    = "python"
	CLIOriginNone      = "none"

	// Warning codes for refused bundled sibling binaries.
	CLISiblingWarnUntrustedFolder = "untrusted_folder"
	CLISiblingWarnMismatch        = "checksum_mismatch"
)

// MsgDevBuildBundledSiblingDisabled is a developer text: builds without pinned hashes show it in Settings.
const MsgDevBuildBundledSiblingDisabled = "Development build: bundled sibling CLI disabled."

// ErrBundledCLITampered is returned when a bundled sibling binary fails re-verification before execution.
// The person sees only what to do about it (tampered); this text is for the log.
var ErrBundledCLITampered = errors.New("bundled sibling CLI verification failed")

type bundledCLIError struct{ msg string }

func (e bundledCLIError) Error() string        { return e.msg }
func (e bundledCLIError) Is(target error) bool { return target == ErrBundledCLITampered }

// tampered is ErrBundledCLITampered (errors.Is) that reads as msg alone; the raw text goes into the app's log.
func tampered(msg string) error {
	logInternal(ErrBundledCLITampered.Error() + ": " + msg)
	return bundledCLIError{msg}
}

var (
	errBundledFileUntrusted = errors.New("bundled sibling file or folder is writable by other users")
	errBundledFileMismatch  = errors.New("bundled sibling file missing or checksum mismatch")
)

// CLIResolution describes the active CLI source, resolved path, and any sibling warning or note.
type CLIResolution struct {
	Source      string `json:"source"`
	Path        string `json:"path,omitempty"`
	Warning     string `json:"warning,omitempty"`
	WarningCode string `json:"warning_code,omitempty"`
	WarningURL  string `json:"warning_url,omitempty"`
	Note        string `json:"note,omitempty"`
}

// BundledPins holds the build-time 64-char lowercase hex SHA-256 pins for the three companion binaries.
type BundledPins struct {
	CLI      string
	Proxy    string
	Watchdog string
}

func currentBundledPins() BundledPins {
	return BundledPins{
		CLI:      BundledCLISHA256,
		Proxy:    BundledProxySHA256,
		Watchdog: BundledWatchdogSHA256,
	}
}

// IsReleaseBuild says whether this app was built with the check sums of the a4sx it is packed with.
func IsReleaseBuild(goos string) bool { return currentBundledPins().isCompleteForOS(goos) }

func isExact64LowerHex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (p BundledPins) hasAnyEmpty() bool {
	return p.hasAnyEmptyForOS("")
}

func (p BundledPins) hasAnyEmptyForOS(goos string) bool {
	if strings.TrimSpace(p.CLI) == "" || strings.TrimSpace(p.Proxy) == "" {
		return true
	}
	if goos == "darwin" {
		return false
	}
	return strings.TrimSpace(p.Watchdog) == ""
}

func (p BundledPins) isComplete() bool {
	return p.isCompleteForOS("")
}

func (p BundledPins) isCompleteForOS(goos string) bool {
	if !isExact64LowerHex(strings.TrimSpace(p.CLI)) ||
		!isExact64LowerHex(strings.TrimSpace(p.Proxy)) {
		return false
	}
	wd := strings.TrimSpace(p.Watchdog)
	if goos == "darwin" && wd == "" {
		return true
	}
	return isExact64LowerHex(wd)
}

type bundledFileStamp struct {
	path    string
	size    int64
	modTime time.Time
	sha256  string
}

type bundledSiblingGuard struct {
	mu          sync.Mutex
	appDir      string
	goos        string
	files       []bundledFileStamp // [0]=a4sx, [1]=a4sx-ipc-proxy, optional [2]=a4sx-watchdog
	lastWarn    string
	lastWarnCod string
	lastWarnURL string
}

func (g *bundledSiblingGuard) runtimeWarning() (warn, code, warnURL string) {
	if g == nil {
		return "", "", ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastWarn, g.lastWarnCod, g.lastWarnURL
}

func (g *bundledSiblingGuard) setRuntimeWarning(warn, code, warnURL string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.lastWarn = warn
	g.lastWarnCod = code
	g.lastWarnURL = warnURL
	g.mu.Unlock()
}

// verifyBeforeRun checks whether any of the three verified sibling files changed size or mtime
// since initial verification; if any changed (or disappeared / became a symlink), it re-runs
// full ACL + single-handle SHA-256 verification on all three files and fails closed on error.
func (g *bundledSiblingGuard) verifyBeforeRun() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	appDir := g.appDir
	goos := g.goos
	stamps := append([]bundledFileStamp(nil), g.files...)
	g.mu.Unlock()

	changed := false
	for _, st := range stamps {
		fi, err := os.Lstat(st.path)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(st.path) {
			g.setRuntimeWarning(MsgBundledCLIMismatch, CLISiblingWarnMismatch, DefaultDownloadPageURL)
			return tampered(MsgBundledCLIMismatch)
		}
		if fi.Size() != st.size || !fi.ModTime().Equal(st.modTime) {
			changed = true
		}
	}
	if !changed {
		return nil
	}

	// Re-verify folder trust and all sibling files strictly via single non-symlink open handles.
	if !isTrustedExecutableDir(appDir) {
		g.setRuntimeWarning(MsgBundledCLIUntrustedFolder, CLISiblingWarnUntrustedFolder, "")
		return tampered(MsgBundledCLIUntrustedFolder)
	}
	updated := make([]bundledFileStamp, len(stamps))
	for i, st := range stamps {
		ns, err := verifyBundledSiblingFile(st.path, goos, st.sha256)
		if err != nil {
			if errors.Is(err, errBundledFileUntrusted) {
				g.setRuntimeWarning(MsgBundledCLIUntrustedFolder, CLISiblingWarnUntrustedFolder, "")
				return tampered(MsgBundledCLIUntrustedFolder)
			}
			g.setRuntimeWarning(MsgBundledCLIMismatch, CLISiblingWarnMismatch, DefaultDownloadPageURL)
			return tampered(MsgBundledCLIMismatch)
		}
		updated[i] = ns
	}
	g.mu.Lock()
	g.files = updated
	g.lastWarn = ""
	g.lastWarnCod = ""
	g.lastWarnURL = ""
	g.mu.Unlock()
	return nil
}

func resolveBundledSiblingSet(appDir, goos string, pins BundledPins) (cliPath string, guard *bundledSiblingGuard, warnMsg, warnCode, warnURL, note string, ok bool) {
	dir := strings.TrimSpace(appDir)
	if dir == "" || !filepath.IsAbs(dir) || hasControlRune(dir) {
		return "", nil, "", "", "", "", false
	}
	cleanDir := filepath.Clean(dir)

	// Dev build (required build-time checksums unset): NEVER use a sibling binary.
	if pins.hasAnyEmptyForOS(goos) {
		return "", nil, "", "", "", MsgDevBuildBundledSiblingDisabled, false
	}

	sibCLI := filepath.Join(cleanDir, exeNameForOS("a4sx", goos))
	sibProxy := filepath.Join(cleanDir, exeNameForOS("a4sx-ipc-proxy", goos))
	sibWatchdog := filepath.Join(cleanDir, exeNameForOS("a4sx-watchdog", goos))

	// Only trigger sibling checks/warnings when a4sx(.exe) actually exists in appDir.
	if _, err := os.Lstat(sibCLI); err != nil {
		return "", nil, "", "", "", "", false
	}

	// Non-empty but malformed build-time pin -> fail closed with mismatch warning.
	if !pins.isCompleteForOS(goos) {
		return "", nil, MsgBundledCLIMismatch, CLISiblingWarnMismatch, DefaultDownloadPageURL, "", false
	}

	// Step A: Folder privacy/trust check (non-symlink/reparse, trusted owner, no non-owner write).
	if !isTrustedExecutableDir(cleanDir) {
		return "", nil, MsgBundledCLIUntrustedFolder, CLISiblingWarnUntrustedFolder, "", "", false
	}

	type bundledTarget struct {
		path   string
		sha256 string
	}
	targets := []bundledTarget{
		{path: sibCLI, sha256: strings.TrimSpace(pins.CLI)},
		{path: sibProxy, sha256: strings.TrimSpace(pins.Proxy)},
	}
	if goos != "darwin" || strings.TrimSpace(pins.Watchdog) != "" {
		targets = append(targets, bundledTarget{path: sibWatchdog, sha256: strings.TrimSpace(pins.Watchdog)})
	}

	// Step A+B: Validate all required sibling binaries strictly (regular non-symlink/reparse,
	// private ACL/owner/mode, streaming SHA-256 from a single non-symlink open handle,
	// constant-time digest comparison).
	stamps := make([]bundledFileStamp, len(targets))
	errs := make([]error, len(targets))
	var wg sync.WaitGroup
	wg.Add(len(targets))
	for i, tgt := range targets {
		go func(idx int, t bundledTarget) {
			defer wg.Done()
			stamps[idx], errs[idx] = verifyBundledSiblingFile(t.path, goos, t.sha256)
		}(i, tgt)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			if errors.Is(err, errBundledFileUntrusted) {
				return "", nil, MsgBundledCLIUntrustedFolder, CLISiblingWarnUntrustedFolder, "", "", false
			}
			return "", nil, MsgBundledCLIMismatch, CLISiblingWarnMismatch, DefaultDownloadPageURL, "", false
		}
	}

	guard = &bundledSiblingGuard{
		appDir: cleanDir,
		goos:   goos,
		files:  stamps,
	}
	return stamps[0].path, guard, "", "", "", "", true
}

func hashAndCompareReader(r io.Reader, expectedHex string) bool {
	want, err := hex.DecodeString(strings.TrimSpace(expectedHex))
	if err != nil || len(want) != sha256.Size {
		return false
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return false
	}
	got := h.Sum(nil)
	return subtle.ConstantTimeCompare(got, want) == 1
}
