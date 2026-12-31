package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCheckWebView2Runtime(t *testing.T) {
	orig := detectWebView2RuntimeFunc
	t.Cleanup(func() { detectWebView2RuntimeFunc = orig })

	// Missing runtime -> non-fatal error with actionable message and download URL.
	detectWebView2RuntimeFunc = func() (string, bool) { return "", false }
	err := checkWebView2Runtime()
	if !errors.Is(err, ErrWebView2Missing) {
		t.Fatalf("missing runtime: got %v, want ErrWebView2Missing", err)
	}
	if !strings.Contains(err.Error(), webView2DownloadURL) {
		t.Fatalf("missing runtime message lacks URL %q: %q", webView2DownloadURL, err.Error())
	}

	// Present supported runtime -> nil error.
	detectWebView2RuntimeFunc = func() (string, bool) { return "131.0.2903.86", true }
	if err := checkWebView2Runtime(); err != nil {
		t.Fatalf("supported runtime: unexpected error %v", err)
	}

	// Non-Windows sentinel ("", true) -> nil error.
	detectWebView2RuntimeFunc = func() (string, bool) { return "", true }
	if err := checkWebView2Runtime(); err != nil {
		t.Fatalf("non-windows sentinel: unexpected error %v", err)
	}

	// Outdated runtime -> non-fatal ErrWebView2Missing naming the found version.
	detectWebView2RuntimeFunc = func() (string, bool) { return "85.0.500.0", true }
	err = checkWebView2Runtime()
	if !errors.Is(err, ErrWebView2Missing) || !strings.Contains(err.Error(), "85.0.500.0") {
		t.Fatalf("outdated runtime: got %v, want ErrWebView2Missing mentioning 85.0.500.0", err)
	}
}

func TestWebView2VersionSupported(t *testing.T) {
	cases := []struct {
		ver  string
		want bool
	}{
		{"", false},
		{"not-a-version", false},
		{"85.0.616.0", false},
		{"86.0.615.99", false},
		{"86.0.616.0", true},
		{"86.0.616.1", true},
		{"131.0.2903.86", true},
		{"132.0.2950.0 beta", true},
		{"1.2.3.4.5", false},
		{"-1.0.0.0", false},
		{"+86.0.616.0", false},
		{"86.+0.616.0", false},
		{"86..616.0", false},
		{"86.0.616.", false},
	}
	for _, tc := range cases {
		if got := webView2VersionSupported(tc.ver); got != tc.want {
			t.Fatalf("webView2VersionSupported(%q) = %v, want %v", tc.ver, got, tc.want)
		}
	}
}

func TestOnceLogger(t *testing.T) {
	var o onceLogger
	var lines []string
	emit := func(s string) { lines = append(lines, s) }
	if !o.log("missing", emit) {
		t.Fatal("first log should emit")
	}
	if o.log("missing again", emit) {
		t.Fatal("second log should be suppressed")
	}
	if len(lines) != 1 || lines[0] != "missing" {
		t.Fatalf("got %v, want [missing]", lines)
	}
	o.reset()
	if !o.log("missing after reset", emit) {
		t.Fatal("log after reset should emit")
	}
	if len(lines) != 2 {
		t.Fatalf("got %v, want 2 lines", lines)
	}
}

func TestDetectWebView2RuntimeNoCrash(t *testing.T) {
	orig := detectWebView2RuntimeFunc
	t.Cleanup(func() { detectWebView2RuntimeFunc = orig })

	ver, ok := detectWebView2Runtime()
	if runtime.GOOS != "windows" && !ok {
		t.Fatal("non-windows should return ok=true")
	}
	if ok && ver != "" {
		detectWebView2RuntimeFunc = func() (string, bool) { return ver, ok }
		err := checkWebView2Runtime()
		if webView2VersionSupported(ver) && err != nil {
			t.Fatalf("supported version %q: unexpected error %v", ver, err)
		}
		if !webView2VersionSupported(ver) && (!errors.Is(err, ErrWebView2Missing) || !strings.Contains(err.Error(), ver)) {
			t.Fatalf("unsupported version %q: got %v, want ErrWebView2Missing naming version", ver, err)
		}
	}
}

func TestWebView2RuntimeDirValidation(t *testing.T) {
	// Relative path must be rejected even if a matching directory exists in cwd.
	if ver, ok := isValidWebView2RuntimeDir("131.0.2903.86"); ok || ver != "" {
		t.Fatalf("relative path accepted: (%q, %v)", ver, ok)
	}

	root := t.TempDir()
	validDir := filepath.Join(root, "131.0.2903.86")
	if err := os.Mkdir(validDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if ver, ok := isValidWebView2RuntimeDir(validDir); !ok || ver != "131.0.2903.86" {
		t.Fatalf("valid dir rejected: (%q, %v)", ver, ok)
	}

	oldDir := filepath.Join(root, "85.0.500.0")
	if err := os.Mkdir(oldDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ver, ok := isValidWebView2RuntimeDir(oldDir)
	if !ok || ver != "85.0.500.0" {
		t.Fatalf("outdated version dir: got (%q, %v), want (\"85.0.500.0\", true)", ver, ok)
	}
	origDetect := detectWebView2RuntimeFunc
	detectWebView2RuntimeFunc = func() (string, bool) { return ver, ok }
	err := checkWebView2Runtime()
	detectWebView2RuntimeFunc = origDetect
	if !errors.Is(err, ErrWebView2Missing) || !strings.Contains(err.Error(), "found unsupported version 85.0.500.0") {
		t.Fatalf("checkWebView2Runtime() with outdated dir = %v, want ErrWebView2Missing with found unsupported version 85.0.500.0", err)
	}

	for _, badName := range []string{"not-a-version", "EBWebView", "Application"} {
		nonVerDir := filepath.Join(root, badName)
		if err := os.Mkdir(nonVerDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if ver, ok := isValidWebView2RuntimeDir(nonVerDir); ok || ver != "" {
			t.Fatalf("non-version dir %q accepted: (%q, %v)", badName, ver, ok)
		}
	}

	missingDir := filepath.Join(root, "132.0.0.1")
	if ver, ok := isValidWebView2RuntimeDir(missingDir); ok || ver != "" {
		t.Fatalf("missing dir accepted: (%q, %v)", ver, ok)
	}
}

func TestHandleWebView2CheckDialog(t *testing.T) {
	const wantApprovedText15 = TextWebView2MissingDetail

	origDetect := detectWebView2RuntimeFunc
	origDialog := showWebView2ErrorDialog
	t.Cleanup(func() {
		detectWebView2RuntimeFunc = origDetect
		showWebView2ErrorDialog = origDialog
	})

	type dialogCall struct {
		title string
		body  string
	}
	var (
		dialogs []dialogCall
		logs    []string
	)
	showWebView2ErrorDialog = func(title, body string) {
		dialogs = append(dialogs, dialogCall{title: title, body: body})
	}
	logFn := func(msg string) {
		logs = append(logs, msg)
	}

	var once onceLogger

	// 1. Missing runtime -> invokes dialog hook once with exact approved text #15.
	detectWebView2RuntimeFunc = func() (string, bool) { return "", false }
	err := handleWebView2Check(&once, logFn)
	if !errors.Is(err, ErrWebView2Missing) {
		t.Fatalf("missing runtime: got %v, want ErrWebView2Missing", err)
	}
	if len(dialogs) != 1 {
		t.Fatalf("missing runtime: got %d dialog calls, want 1", len(dialogs))
	}
	if dialogs[0].title != webView2MissingDialogTitle {
		t.Fatalf("missing runtime dialog title: got %q, want %q", dialogs[0].title, webView2MissingDialogTitle)
	}
	if dialogs[0].body != wantApprovedText15 {
		t.Fatalf("missing runtime dialog body:\n got: %q\nwant: %q", dialogs[0].body, wantApprovedText15)
	}
	if len(logs) != 1 || logs[0] != wantApprovedText15 {
		t.Fatalf("missing runtime logs: got %v, want [%q]", logs, wantApprovedText15)
	}

	// Repeated check with the same onceLogger suppresses duplicate dialog/log (e.g. newWindow + tray init).
	if err := handleWebView2Check(&once, logFn); !errors.Is(err, ErrWebView2Missing) {
		t.Fatalf("repeated missing runtime: got %v, want ErrWebView2Missing", err)
	}
	if len(dialogs) != 1 || len(logs) != 1 {
		t.Fatalf("repeated missing runtime should deduplicate: dialogs=%d logs=%d", len(dialogs), len(logs))
	}

	// 2. Supported runtime -> no dialog, no log, and resets onceLogger.
	detectWebView2RuntimeFunc = func() (string, bool) { return "131.0.2903.86", true }
	if err := handleWebView2Check(&once, logFn); err != nil {
		t.Fatalf("supported runtime: unexpected error %v", err)
	}
	if len(dialogs) != 1 || len(logs) != 1 {
		t.Fatalf("supported runtime must not emit dialog/log: dialogs=%d logs=%d", len(dialogs), len(logs))
	}

	// 3. Outdated runtime -> invokes dialog hook once with outdated/update guidance (not "missing") and logs found version.
	detectWebView2RuntimeFunc = func() (string, bool) { return "85.0.500.0", true }
	err = handleWebView2Check(&once, logFn)
	if !errors.Is(err, ErrWebView2Missing) || !errors.Is(err, ErrWebView2Unsupported) || !strings.Contains(err.Error(), "85.0.500.0") {
		t.Fatalf("outdated runtime: got %v, want ErrWebView2Missing+ErrWebView2Unsupported mentioning 85.0.500.0", err)
	}
	if len(dialogs) != 2 {
		t.Fatalf("outdated runtime: got %d dialog calls, want 2", len(dialogs))
	}
	if dialogs[1].title != webView2UnsupportedDialogTitle || dialogs[1].body != webView2UnsupportedDetail {
		t.Fatalf("outdated runtime dialog mismatch: got (%q, %q), want (%q, %q)",
			dialogs[1].title, dialogs[1].body, webView2UnsupportedDialogTitle, webView2UnsupportedDetail)
	}
	if len(logs) != 2 || !strings.Contains(logs[1], "85.0.500.0") {
		t.Fatalf("outdated runtime log should mention 85.0.500.0, got %v", logs)
	}
}

func TestResolveWebView2Version(t *testing.T) {
	root := t.TempDir()
	validDir := filepath.Join(root, "131.0.2903.86")
	if err := os.Mkdir(validDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Valid pv is preferred even without EBWebView path.
	if ver, ok := resolveWebView2Version("133.0.3065.59", ""); !ok || ver != "133.0.3065.59" {
		t.Fatalf("valid pv rejected: (%q, %v)", ver, ok)
	}
	// Valid pv wins over EBWebView basename.
	if ver, ok := resolveWebView2Version("133.0.3065.59", validDir); !ok || ver != "133.0.3065.59" {
		t.Fatalf("pv should take precedence: (%q, %v)", ver, ok)
	}
	// Empty, "0.0.0.0", or unsupported pv falls back to valid EBWebView directory.
	for _, pv := range []string{"", "   ", "0.0.0.0", "85.0.500.0", "bad"} {
		if ver, ok := resolveWebView2Version(pv, validDir); !ok || ver != "131.0.2903.86" {
			t.Fatalf("pv=%q fallback failed: (%q, %v)", pv, ver, ok)
		}
	}
	// Invalid pv and invalid EBWebView -> rejected.
	if ver, ok := resolveWebView2Version("0.0.0.0", filepath.Join(root, "missing")); ok || ver != "" {
		t.Fatalf("expected rejection for invalid pv and missing dir, got (%q, %v)", ver, ok)
	}
}

func TestRecheckWebView2Missing(t *testing.T) {
	origDetect := detectWebView2RuntimeFunc
	origDialog := showWebView2ErrorDialog
	t.Cleanup(func() {
		detectWebView2RuntimeFunc = origDetect
		showWebView2ErrorDialog = origDialog
	})

	dialogCalls := 0
	showWebView2ErrorDialog = func(_, _ string) {
		dialogCalls++
	}

	var (
		missing atomic.Bool
		once    onceLogger
	)
	missing.Store(true)
	once.log("initial missing", func(string) {})

	// Still missing -> stays true, once remains latched, no dialog.
	detectWebView2RuntimeFunc = func() (string, bool) { return "", false }
	if recheckWebView2Missing(&missing, &once) {
		t.Fatal("expected false while runtime is still missing")
	}
	if !missing.Load() {
		t.Fatal("missing should remain true while runtime is still missing")
	}
	if once.log("should stay suppressed", func(string) {}) {
		t.Fatal("once should remain suppressed while runtime is still missing")
	}

	// Runtime becomes present -> clears missing, resets once, no dialog.
	detectWebView2RuntimeFunc = func() (string, bool) { return "131.0.2903.86", true }
	if !recheckWebView2Missing(&missing, &once) {
		t.Fatal("expected true once supported runtime becomes available")
	}
	if missing.Load() {
		t.Fatal("missing should be cleared once supported runtime is found")
	}
	if !once.log("after reset", func(string) {}) {
		t.Fatal("once should be reset after runtime becomes available")
	}

	// Already false -> no-op without calling detectWebView2RuntimeFunc.
	detectCalls := 0
	detectWebView2RuntimeFunc = func() (string, bool) {
		detectCalls++
		return "", false
	}
	if recheckWebView2Missing(&missing, &once) {
		t.Fatal("expected false when missing is already false")
	}
	if detectCalls != 0 {
		t.Fatalf("expected 0 detect calls when missing is false, got %d", detectCalls)
	}
	if dialogCalls != 0 {
		t.Fatalf("recheckWebView2Missing must never show dialog, got %d calls", dialogCalls)
	}
}
