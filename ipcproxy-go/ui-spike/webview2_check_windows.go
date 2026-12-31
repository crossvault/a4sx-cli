//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	winEdgeUpdateClientState         = `Software\Microsoft\EdgeUpdate\ClientState\`
	winMBYesNo               uint32  = 0x00000004
	winMBIconError           uint32  = 0x00000010
	winIDYes                 uintptr = 6
)

// Official WebView2 Evergreen channel GUIDs (stable, beta, dev, canary), matching Wails v3.
var winWebView2ChannelGUIDs = []string{
	`{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`,
	`{2CD8A007-E189-409D-A2C8-9AF4EF3C72AA}`,
	`{0D50BFEC-CD6A-4F9A-964C-C7416E3ACB10}`,
	`{65C35B14-6C1D-4122-AC46-7148CC9D6497}`,
}

// detectWebView2Runtime checks per-machine (HKLM) and per-user (HKCU) EdgeUpdate
// ClientState keys strictly read-only with QUERY_VALUE|WOW64_32KEY. It never shows
// any Win32 dialog, never modifies the registry, and never crashes on missing keys.
// A supported version wins over an outdated channel; if only an outdated version
// is found on disk, it is returned as (ver, true) so checkWebView2Runtime reports
// the actual unsupported version instead of claiming WebView2 is not installed.
func detectWebView2Runtime() (string, bool) {
	roots := []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER}
	return selectWebView2Runtime(roots, winWebView2ChannelGUIDs, readWebView2RuntimeKey)
}

func selectWebView2Runtime(roots []registry.Key, guids []string, read func(registry.Key, string) (string, bool)) (string, bool) {
	outdated := ""
	for _, guid := range guids {
		subKey := winEdgeUpdateClientState + guid
		for _, root := range roots {
			ver, ok := read(root, subKey)
			if !ok {
				continue
			}
			if webView2VersionSupported(ver) {
				return ver, true
			}
			if outdated == "" {
				outdated = ver
			}
		}
	}
	if outdated != "" {
		return outdated, true
	}
	return "", false
}

func readWebView2RuntimeKey(root registry.Key, subKey string) (string, bool) {
	for _, access := range []uint32{registry.QUERY_VALUE | registry.WOW64_32KEY, registry.QUERY_VALUE | registry.WOW64_64KEY} {
		k, err := registry.OpenKey(root, subKey, access)
		if err != nil {
			continue
		}
		pv, _, _ := k.GetStringValue("pv")
		ebDir, _, _ := k.GetStringValue("EBWebView")
		_ = k.Close()
		if ver, ok := resolveWebView2Version(pv, ebDir); ok {
			return ver, true
		}
		if ver, ok := extractWebView2DirVersion(ebDir, os.Stat); ok {
			return ver, true
		}
	}
	return "", false
}

func extractWebView2DirVersion(ebDir string, stat func(string) (os.FileInfo, error)) (string, bool) {
	ebDir = strings.TrimSpace(ebDir)
	if ebDir == "" || !filepath.IsAbs(ebDir) {
		return "", false
	}
	ver := filepath.Base(ebDir)
	if _, ok := parseWebView2Version(ver); !ok {
		return "", false
	}
	fi, err := stat(ebDir)
	if err != nil || !fi.IsDir() {
		return "", false
	}
	return ver, true
}

// showWebView2ErrorDialogNative shows a standard Windows error message box
// (user32.dll!MessageBoxW with MB_YESNO|MB_ICONERROR) so a missing or outdated
// WebView2 Runtime is never silently swallowed to logs alone. Choosing Yes opens
// the official Microsoft download page via status.ActionRunner.OpenURL (reusing
// openURLOS, zero elevation, zero installer download/exec).
func showWebView2ErrorDialogNative(title, body string) {
	prompt := body + TextWebView2OpenDownloadPrompt
	titlePtr, err1 := windows.UTF16PtrFromString(title)
	bodyPtr, err2 := windows.UTF16PtrFromString(prompt)
	if err1 != nil || err2 != nil {
		return
	}
	ret, _, _ := procMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(bodyPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		uintptr(winMBYesNo|winMBIconError),
	)
	if ret == winIDYes {
		_ = status.NewActionRunner(status.Amdx{}).OpenURL(webView2DownloadURL)
	}
}

func checkLinuxGUIRuntime() error {
	return nil
}
