# Our changes to Wails v3.1.0

## Upstream Version
- Module: `github.com/wailsapp/wails/v3`
- Version: `v3.1.0`
- Replaced in `ipcproxy-go/ui-spike/go.mod` via:
  ```go
  replace github.com/wailsapp/wails/v3 => ./third_party/wails-v3
  ```

## Why This Exists
On Windows WebView2, Wails `v3.1.0` enables CDP `Network.enable` inside `startRequestCancellation` (`pkg/application/request_cancellation_windows.go` and `pkg/application/webview_window_windows.go`).

With empty `Network.enable` params (`struct{}{}`), Chromium/WebView2 retains default network response buffers in the renderer process across repeated IPC calls (`wails.localhost`), causing steady renderer `PrivateBytes` growth during idle polling:
- `H3c` (unpatched Wails `v3.1.0`, `t=60..900s`): renderer `+19.60 MB/10m` (`+27.43 MB`), tree `+25.60 MB/10m` (`+35.84 MB`).

Even with zero buffer limits passed to `Network.enable`, the CDP `Network` domain remained active and continued to leak renderer `PrivateBytes` linearly over a 4-hour soak:
- `H3f` (zero-buffer patch only, `t=0..14400s`): renderer `+56.35 MB/h` (`+9.39 MB/10m`, `+225.39 MB`, `63.41 -> 288.80 MB`), tree `+58.75 MB/h` (`+9.79 MB/10m`, `+234.98 MB`, `209.10 -> 444.08 MB`).

Bypassing `startRequestCancellation` in `webview_window_windows.go` and calling `w.navigateInitialPage()` directly eliminates the CDP `Network` domain subscription entirely:
- `H3g` (20-min A/B skipping `startRequestCancellation`, `t=60..1200s`): renderer `-4.40 MB/10m` endpoint / `-4.03 MB/10m` OLS (`-8.36 MB`, `83.73 -> 75.38 MB`), tree `-3.20 MB/10m` endpoint / `-2.63 MB/10m` OLS (`-6.09 MB`, `230.62 -> 224.54 MB`).

Both patched lines are kept in place (defense in depth: `request_cancellation_windows.go:82` zero-buffer limits AND `webview_window_windows.go:2821` skipping `startRequestCancellation`).

## Exact Changes
1. File: `pkg/application/request_cancellation_windows.go` (line 82):

```go
// Before (Wails v3.1.0):
{method: "Network.enable", params: struct{}{}},

// After (our change):
{method: "Network.enable", params: map[string]int{
    "maxTotalBufferSize":    0,
    "maxResourceBufferSize": 0,
    "maxPostDataSize":       0,
}},
```

2. File: `pkg/application/webview_window_windows.go` (line 2821):

```go
// Before (Wails v3.1.0):
w.startRequestCancellation(w.navigateInitialPage)

// After (our change):
w.navigateInitialPage()
```

No other Wails behavior is modified.

## Guard Test
`ipcproxy-go/ui-spike/wails_network_buffer_test.go` fails if:
- `go.mod` no longer contains `replace github.com/wailsapp/wails/v3 => ./third_party/wails-v3`,
- `request_cancellation_windows.go` reverts or alters the `Network.enable` zero-buffer params, or
- `webview_window_windows.go` calls `w.startRequestCancellation(w.navigateInitialPage)` instead of calling `w.navigateInitialPage()` directly.

## How To Drop This Patch
Once an upstream Wails release includes zero-buffer params (or stops retaining CDP network buffers on Windows WebView2):
1. Bump `github.com/wailsapp/wails/v3` in `ipcproxy-go/ui-spike/go.mod`.
2. Remove the `replace github.com/wailsapp/wails/v3 => ./third_party/wails-v3` line.
3. Delete `ipcproxy-go/ui-spike/third_party/wails-v3/`.
4. Delete `ipcproxy-go/ui-spike/wails_network_buffer_test.go` (or update it to assert against the upstream version).
5. Re-run `go vet .`, targeted tests, and a 15-minute per-PID WebView2 memory check.
