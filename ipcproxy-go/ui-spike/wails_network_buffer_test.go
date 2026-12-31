package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestWailsNetworkBufferPatch(t *testing.T) {
	goModPath := filepath.Join("go.mod")
	goModBytes, err := os.ReadFile(goModPath)
	if err != nil {
		t.Fatalf("read %s: %v", goModPath, err)
	}
	goMod := string(goModBytes)
	const wantReplace = "replace github.com/wailsapp/wails/v3 => ./third_party/wails-v3"
	if !strings.Contains(goMod, wantReplace) {
		t.Fatalf("go.mod missing required replace directive %q", wantReplace)
	}

	reqCancelPath := filepath.Join("third_party", "wails-v3", "pkg", "application", "request_cancellation_windows.go")
	srcBytes, err := os.ReadFile(reqCancelPath)
	if err != nil {
		t.Fatalf("read %s: %v", reqCancelPath, err)
	}
	src := string(srcBytes)

	if strings.Contains(src, `{method: "Network.enable", params: struct{}{}}`) {
		t.Fatalf("%s still uses empty Network.enable params (unbounded WebView2 CDP buffer leak)", reqCancelPath)
	}

	re := regexp.MustCompile(`(?s)method:\s*"Network\.enable",\s*params:\s*map\[string\]int\s*\{[^}]*"maxTotalBufferSize"\s*:\s*0,[^}]*"maxResourceBufferSize"\s*:\s*0,[^}]*"maxPostDataSize"\s*:\s*0,[^}]*\}`)
	if !re.MatchString(src) {
		t.Fatalf("%s does not pass zero buffer sizes to Network.enable", reqCancelPath)
	}

	webviewWinPath := filepath.Join("third_party", "wails-v3", "pkg", "application", "webview_window_windows.go")
	wvBytes, err := os.ReadFile(webviewWinPath)
	if err != nil {
		t.Fatalf("read %s: %v", webviewWinPath, err)
	}
	wv := string(wvBytes)

	if strings.Contains(wv, "w.startRequestCancellation(w.navigateInitialPage)") {
		t.Fatalf("%s still calls w.startRequestCancellation(w.navigateInitialPage) (enables leaking WebView2 CDP Network domain)", webviewWinPath)
	}
	if !strings.Contains(wv, "w.navigateInitialPage()") {
		t.Fatalf("%s does not call w.navigateInitialPage() directly", webviewWinPath)
	}
}
