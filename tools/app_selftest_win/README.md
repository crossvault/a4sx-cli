# `tools/app_selftest_win/` — Windows App Self-Test Harness

Reusable, zero-dependency automated UI walkthrough, UI Automation (UIA) accessibility audit, and visual diff suite for `a4sx-mesh.exe`.

## Files

- `run_selftest.ps1` — PowerShell UIA harness that launches `a4sx-mesh.exe` in an isolated throwaway profile, clicks through every primary view and modal dialog via `InvokePattern` + foreground-hardened `SendKeys {ESC}`, verifies every visible interactive UIA control exposes a non-empty `Name` and stays within window bounds, supports multi-viewport sweeps (`-Sizes`) and keyboard-only `Tab` traversal audits (`-CheckKeyboard`), captures PNG screenshots via `PrintWindow` (with `CopyFromScreen` fallback), and invokes `img_diff.py`.
- `img_diff.py` — Pure-stdlib Python PNG decoder/encoder (8-bit RGB/RGBA/Gray/GrayA/Palette, all 5 filter types), pixel-threshold + redmean perceptual diff engine, diff PNG highlighter, and Markdown/HTML report generator.
- `test_img_diff.py` — Unit tests for `img_diff.py` (`python -m unittest discover -s tools/app_selftest_win`).

## Isolation & Safety Guarantees

`run_selftest.ps1` sets dedicated throwaway directories for every launch:

- `XDG_STATE_HOME`, `XDG_CONFIG_HOME` (so `a4sx-mesh` uses a distinct Wails single-instance ID and skips autostart self-heal)
- `WEBVIEW2_USER_DATA_FOLDER`
- `CLAUDE_CONFIG_DIR`, `CODEX_HOME`
- `TEMP`, `TMP`

It never touches live `a4sx-mesh`, `a4sx-watchdog`, running cells, or `HKCU\Run\a4sx`, and never clicks `setup-watchdog-toggle`, `setup-autostart-toggle`, `Sign in`, `Restart app`, or external links. On exit, it stops only its own spawned PID and WebView2 helpers tied to its unique throwaway `WEBVIEW2_USER_DATA_FOLDER`, then deletes the throwaway profile.

## Usage

```powershell
# 1. Capture baseline PNGs
.\tools\app_selftest_win\run_selftest.ps1 `
  -AppExe C:\path\to\a4sx-mesh.exe `
  -OutDir C:\tmp\w5-out `
  -BaselineDir C:\tmp\w5-baselines `
  -UpdateBaseline

# 2. Verify a build against baselines (generates diff-report.md + diff-report.html)
.\tools\app_selftest_win\run_selftest.ps1 `
  -AppExe C:\path\to\a4sx-mesh.exe `
  -OutDir C:\tmp\w5-out `
  -BaselineDir C:\tmp\w5-baselines

# 3. Multi-viewport sweep + keyboard Tab focus audit (window-only MoveWindow resize)
.\tools\app_selftest_win\run_selftest.ps1 `
  -AppExe C:\path\to\a4sx-mesh.exe `
  -OutDir C:\tmp\w5c-out `
  -BaselineDir C:\tmp\w5c-baselines `
  -Sizes "540x400,1240x800,1366x768" `
  -CheckKeyboard

# 4. Negative test: prove broken-button detection works
.\tools\app_selftest_win\run_selftest.ps1 `
  -AppExe C:\path\to\a4sx-mesh.exe `
  -OutDir C:\tmp\w5-neg `
  -BaselineDir C:\tmp\w5-baselines `
  -SimulateBrokenButton "missing-name:New mesh"
```

### Multi-Viewport & Keyboard Audit Flags

- `-Sizes "540x400,1240x800,1366x768"` — Sweeps multiple window sizes in a single launch by resizing only the throwaway `a4sx-mesh.exe` window via `MoveWindow`/`SetWindowPos` (never altering global Windows display settings, DPI, theme, or High Contrast). Screenshots and step slugs are prefixed with `<size>-` (e.g., `540x400-view-home.png`, `1240x800-dialog-create-mesh.png`). Verifies no crashes, no missing UIA names, and no visible interactive controls clipped outside the window rectangle. On compact `< 900px` viewports where the sidebar collapses to the icon rail, below-the-fold triggers use `ScrollIntoView` when available and collapsed-drawer triggers are explicitly marked skipped.
- `-CheckKeyboard` — Sends a bounded sequence of `Tab` presses (configured by `-KeyboardTabs`, default `10`) inside `This computer` and the `Create new mesh` modal. Verifies `AutomationElement.FocusedElement` moves, stays within the throwaway window's UIA tree and foreground HWND (safe even when WebView2 shares a browser host PID across instances), never traps/freezes on one control, and never escapes outside the open modal dialog. Writes `keyboard-audit.json` alongside `walkthrough.json`.
- `-CheckKeyboardAllSizes` — Runs `-CheckKeyboard` at every size in `-Sizes` instead of only the primary viewport (`1240x800` if present, otherwise the first listed size).
- **Hardened `ESC` modal close** — Uses `AttachThreadInput`-backed `SetForegroundWindow` and retries focusing the dialog's close button before re-sending `{ESC}`, failing cleanly with foreground HWND and focused-element diagnostics if a modal genuinely refuses `ESC`.

### Sample CI / Nightly Invocation

```powershell
# Nightly job against a freshly unpacked release binary (exits non-zero on any regression)
.\tools\app_selftest_win\run_selftest.ps1 `
  -AppExe "$env:RUNNER_TEMP\a4sx-release\a4sx-mesh.exe" `
  -OutDir "$env:RUNNER_TEMP\selftest-out" `
  -BaselineDir "$PWD\selftest-baselines" `
  -Sizes "540x400,1240x800,1366x768" `
  -CheckKeyboard `
  -KeyboardTabs 10
```

Supported `-SimulateBrokenButton` modes:
- `missing-name:<substring>` — simulates an interactive control losing its UIA `Name`.
- `unclickable:<substring>` — simulates a target button failing `InvokePattern`.
- `visual-tamper:<view-slug>` — paints a defect rectangle into a captured PNG before diffing.

## Exit Codes

- `0` — All views/dialogs walked cleanly, zero missing UIA names, zero clipped controls, keyboard focus checks passed (if enabled), and all screenshots within diff thresholds.
- `1` — One or more walkthrough, UIA name, clipping, ESC-close, keyboard focus, missing baseline, or visual diff assertions failed.
