package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	webView2DownloadURL            = "https://developer.microsoft.com/en-us/microsoft-edge/webview2/"
	webView2MissingShort           = "WebView2 Runtime required"
	webView2MissingDialogTitle     = appName + ": " + webView2MissingShort
	webView2MissingDetail          = TextWebView2MissingDetail
	webView2UnsupportedDialogTitle = appName + TextWebView2UnsupportedTitleSuffix
	webView2UnsupportedDetail      = TextWebView2UnsupportedDetailPrefix + webView2DownloadURL
	webView2MinMajor               = 86
	webView2MinMinor               = 0
	webView2MinPatch               = 616
	webView2MinBuild               = 0
)

// ErrWebView2Missing is returned (non-fatally) when WebView2 Runtime is required
// on Windows (e.g. Win10 21H2/22H2 or LTSC images without it preinstalled) and missing.
var ErrWebView2Missing = errors.New(webView2MissingDetail)

// ErrWebView2Unsupported is wrapped alongside ErrWebView2Missing when an older,
// unsupported WebView2 Runtime is installed so callers can show update guidance
// instead of claiming the runtime is missing.
var ErrWebView2Unsupported = errors.New(webView2UnsupportedDetail)

// detectWebView2RuntimeFunc returns (version, found). Swapped by unit tests so
// missing/present states can be verified without altering the host registry.
var detectWebView2RuntimeFunc = detectWebView2Runtime

// showWebView2ErrorDialog displays a native OS error dialog for a missing or
// unsupported WebView2 Runtime (MessageBoxW with MB_YESNO|MB_ICONERROR on Windows;
// no-op stub on non-Windows). Swapped by unit tests so tests never open a modal dialog.
var showWebView2ErrorDialog = showWebView2ErrorDialogNative

// checkWebView2Runtime reports whether the OS WebView runtime needed for the
// desktop window is available. On Windows it checks EdgeUpdate ClientState keys
// without elevation, without creating a window, and without exiting the process.
// Callers use handleWebView2Check to log the error and display the native dialog.
func checkWebView2Runtime() error {
	ver, ok := detectWebView2RuntimeFunc()
	if !ok {
		return ErrWebView2Missing
	}
	if ver != "" && !webView2VersionSupported(ver) {
		return fmt.Errorf("%w (%w: found unsupported version %s)", ErrWebView2Missing, ErrWebView2Unsupported, ver)
	}
	return nil
}

// handleWebView2Check checks WebView2 availability. When missing or outdated it
// emits err.Error() via logFn and displays the approved text (#15) via
// showWebView2ErrorDialog, deduplicated by once until a supported runtime is seen.
func handleWebView2Check(once *onceLogger, logFn func(string)) error {
	err := checkWebView2Runtime()
	if err == nil {
		if once != nil {
			once.reset()
		}
		return nil
	}
	title, detail := webView2MissingDialogTitle, webView2MissingDetail
	if errors.Is(err, ErrWebView2Unsupported) {
		title, detail = webView2UnsupportedDialogTitle, webView2UnsupportedDetail
	}
	notify := func(msg string) {
		if logFn != nil {
			logFn(msg)
		}
		if showWebView2ErrorDialog != nil {
			showWebView2ErrorDialog(title, detail)
		}
	}
	if once != nil {
		once.log(err.Error(), notify)
	} else {
		notify(err.Error())
	}
	return err
}

// recheckWebView2Missing clears missing and resets once when a supported WebView2
// Runtime becomes available after initially failing detection (e.g. installed while
// the tray app stayed running). It never calls showWebView2ErrorDialog.
func recheckWebView2Missing(missing *atomic.Bool, once *onceLogger) bool {
	if missing == nil || !missing.Load() {
		return false
	}
	if checkWebView2Runtime() != nil {
		return false
	}
	missing.Store(false)
	if once != nil {
		once.reset()
	}
	return true
}

// parseWebView2Version parses up to 4 dot-separated ASCII non-negative integer
// components (stripping an optional trailing channel suffix after a space).
func parseWebView2Version(raw string) ([4]int, bool) {
	var got [4]int
	s := strings.TrimSpace(raw)
	if s == "" {
		return got, false
	}
	if i := strings.IndexByte(s, ' '); i > 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return got, false
	}
	for i, p := range parts {
		if p == "" {
			return got, false
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return got, false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return got, false
		}
		got[i] = n
	}
	return got, true
}

// webView2VersionSupported mirrors Wails v3's minimum compatible WebView2 version (86.0.616.0).
func webView2VersionSupported(raw string) bool {
	got, ok := parseWebView2Version(raw)
	if !ok {
		return false
	}
	min := [4]int{webView2MinMajor, webView2MinMinor, webView2MinPatch, webView2MinBuild}
	for i := 0; i < 4; i++ {
		if got[i] != min[i] {
			return got[i] > min[i]
		}
	}
	return true
}

// onceLogger emits a message at most once until reset (avoids stderr/log spam on repeated clicks).
type onceLogger struct {
	mu   sync.Mutex
	sent bool
}

func (o *onceLogger) log(msg string, emit func(string)) bool {
	if msg == "" || emit == nil {
		return false
	}
	o.mu.Lock()
	if o.sent {
		o.mu.Unlock()
		return false
	}
	o.sent = true
	o.mu.Unlock()
	emit(msg)
	return true
}

func (o *onceLogger) reset() {
	o.mu.Lock()
	o.sent = false
	o.mu.Unlock()
}

// resolveWebView2Version prefers the EdgeUpdate "pv" registry string (rejecting
// empty, "0.0.0.0", and unsupported versions) and falls back to validating the
// EBWebView runtime directory basename.
func resolveWebView2Version(pv, ebDir string) (string, bool) {
	pv = strings.TrimSpace(pv)
	if webView2VersionSupported(pv) {
		return pv, true
	}
	return isValidWebView2RuntimeDir(ebDir)
}

// isValidWebView2RuntimeDir verifies that an EdgeUpdate EBWebView path is an absolute,
// existing directory whose base name parses as a WebView2 version string.
// Minimum-version enforcement is left to checkWebView2Runtime so outdated runtimes
// report their actual unsupported version instead of looking missing.
func isValidWebView2RuntimeDir(ebDir string) (string, bool) {
	ebDir = strings.TrimSpace(ebDir)
	if ebDir == "" || !filepath.IsAbs(ebDir) {
		return "", false
	}
	ver := filepath.Base(ebDir)
	if _, ok := parseWebView2Version(ver); !ok {
		return "", false
	}
	fi, err := os.Stat(ebDir)
	if err != nil || !fi.IsDir() {
		return "", false
	}
	return ver, true
}
