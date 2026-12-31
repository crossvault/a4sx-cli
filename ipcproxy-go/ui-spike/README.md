# The a4sx desktop app

A tray icon and one window, in
[Wails v3](https://wails.io) 3.1.0 (WebView2 on Windows, WebKit on macOS) over a small Go data layer (`status/`).
The folder is still called `ui-spike`, from its first weeks as a trial.

- `status/`: Go core data layer with no UI imports:
  - Prefers live per-cell state directly from each cell proxy's loopback `GET /v1/status` (using the bearer token from
    `<state>/a4sx/attach/cells/<iid>.json` strictly inside the loopback HTTP call; never serialized or exposed to the UI),
    decoding both existing fields and W4 fields (`impl`, `version`, `inbox`, `counters`, `rates`, `link_list` / `links`,
    `agy_attach`, `harness`). Falls back cleanly to `<state>/a4sx/agents/<cell>/state/proxy.log` only when `/v1/status`
    is unreachable or lacks W4 counters/links.
  - Uses a native Go `a4sx` binary when configured (`--a4sx-bin`, `A4SX_CLI_BIN`, or a sibling `a4sx.exe` / `a4sx` next
    to the UI binary) for sub-100 ms queries, falling back to Python `amdx.py` only if no native binary is found.
  - Detects Antigravity (`agy-attach`) cells and sessions from `/v1/status` (`agy_attach` / `harness`), attach cell
    state files, and `bindings.json`, alongside Claude Code sessions (`~/.claude/sessions/<pid>.json`).
- `main.go`: tray icon with a status dot (from `icon.png`), lazy window creation when started with `--hidden` (avoiding
  eager WebView2 ~143 MB / WKWebView XPC ~73 MB RAM while idling in the tray), single instance, start at sign-in, and an
  opt-in `--release-webview` flag (`A4SX_RELEASE_WEBVIEW=1`) that also destroys the hidden WebView on close/minimise
  and recreates it lazily on reopen. Default keeps the
  WebView warm after first open for instant reopen.
  - **macOS 13+ login-item note:** Wails v3 `Autostart` uses `SMAppService` for `.app` bundles, which launches the app
    without CLI arguments (silently dropping `AutostartOptions.Arguments: ["--hidden"]`). On macOS product builds,
    start hidden by default (via `LSUIElement` / persisted start-hidden preference or `keyAELaunchedAsLogInItem`)
    instead of relying solely on `--hidden` argv from login items.
- `service.go`: what the window calls. Plain JS, no npm, no generated bindings: `Call.ByName("main.UI.<Method>")`
  through `/wails/runtime.js`.
- `assets/`: This computer, Traffic, Mesh, Settings.
- `cmd/genwinres`: pure-Go (stdlib-only, zero external `windres`/`rsrc`) reproducible
  COFF resource generator embedding a multi-size app icon derived from `icon.png` (16/32/48 DIB + 256 PNG,
  `RT_GROUP_ICON` ID 3 for Wails v3 & Windows Explorer), `VS_VERSION_INFO` (`CompanyName: crossvault`,
  `ProductName: a4sx Mesh`, `FileVersion`, `FileDescription`), and a PerMonitorV2 DPI-aware `asInvoker` XML manifest.
  The generated `rsrc_windows_amd64.syso` is not committed (ignored via `.gitignore`); generate it before building
  on Windows with `go run ./cmd/genwinres` (or `go generate .`).

Build (no Wails CLI, no Node, no external resource tools needed):

    go run ./cmd/genwinres   # or `go generate .` — generates rsrc_windows_amd64.syso for Windows icon/version/DPI manifest
    go build -tags production -trimpath -ldflags "-H=windowsgui -s -w" -o a4sx-ui-spike.exe .
    MACOSX_DEPLOYMENT_TARGET=13.0 CGO_ENABLED=1 CGO_CFLAGS="-mmacosx-version-min=13.0" CGO_LDFLAGS="-mmacosx-version-min=13.0" GOOS=darwin GOARCH=arm64 go build -tags production -trimpath -ldflags "-s -w" -o a4sx-ui-spike-darwin-arm64 .

For full reproducible desktop release packages (companions, SHA-256 pins, scanner check, and archives), use `tools/build_desktop_release.sh`.

Test and check without a GUI. On Linux add `-tags "production purego"` to every `go build`, `go vet` and `go test` of this folder,
for example `go vet -tags "production purego" ./...`:

    go vet ./...
    go test -count=1 ./...
    go test -tags production -count=1 ./...
    A4SX_E2E_PROXY_BIN=/path/to/a4sx-ipc-proxy go test -v -count=1 -run TestLiveW4ProxyStatusE2E ./status
    a4sx-ui-spike --a4sx-bin path\to\a4sx.exe --snapshot out.json
    a4sx-ui-spike --icon out.png
