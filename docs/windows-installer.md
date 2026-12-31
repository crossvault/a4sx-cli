# Windows Installer (Per-User, Single File)

`tools/windows/a4sx-mesh.iss` and `tools/build_windows_installer.sh` build a single, self-contained, non-admin Windows installer executable:

```
a4sx-mesh-<version>-windows-x64-setup.exe
```

## What It Installs

All 4 release binaries into `%LOCALAPPDATA%\Programs\a4sx\native\` (matching `install.DefaultInstallDir()` so `a4sx.exe` never shadows legacy `%LOCALAPPDATA%\Programs\a4sx\a4sx.cmd` or `amdx.cmd`):

- `a4sx.exe` — Go CLI
- `a4sx-ipc-proxy.exe` — Go IPC proxy
- `a4sx-watchdog.exe` — windowless GUI-subsystem host watchdog
- `a4sx-mesh.exe` — desktop tray/window app

It also writes:

- `install-manifest.json` (schema v1, strict 3-binary allowlist: `a4sx.exe`, `a4sx-mesh.exe`, `a4sx-watchdog.exe`)
- `desktop-install.json` (schema v1, `cli_version`, `app_version`, `file_hashes` for all 4 binaries, `extra_files=[a4sx-ipc-proxy.exe]`)
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\a4sx` (appears in Windows Settings → Apps & Features without admin)
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\a4sx` = `"<app>\a4sx-mesh.exe" --hidden --signin` (optional task `autostart`, checked by default)
- Per-user Scheduled Task `\a4sx\host-watchdog-<12-hex-sid-sha256>` (optional task `watchdog`, checked by default; `InteractiveToken`, `LeastPrivilege`)
- Start Menu shortcut `a4sx Mesh.lnk` (optional task `startmenu`, checked by default) and optional Desktop shortcut (task `desktopicon`, unchecked by default)

## Upgrade & Uninstall Guarantees

- **Per-user only**: `PrivilegesRequired=lowest`, no `HKLM` writes, no UAC prompt.
- **Upgrade from `0.1.5-beta` (or any prior version)**:
  - Preserves existing `install-manifest.json` plugin/shortcut metadata (`shortcut_path`, `plugin_dir`, `marketplace_dir`, `plugin_registered`, `plugin_pre_existing`).
  - Stops running `a4sx-mesh.exe`, `a4sx-watchdog.exe`, and ends `\a4sx\host-watchdog-*` before replacing files.
  - Refuses silent downgrade unless `/ALLOWDOWNGRADE` is explicitly passed.
  - Cleans up legacy `HKCU\Run\a4sx-mesh` only when its command targets `a4sx-mesh.exe`, and clears disabled `StartupApproved\Run\a4sx` when `autostart` is selected.
  - Never modifies or deletes user data (`cells.json`, `keys\`, `%LOCALAPPDATA%\a4sx\`, `%USERPROFILE%\.agent-mdx\`).
- **Uninstall** (via Windows Settings → Apps & Features or `unins000.exe`):
  - Stops running binaries and ends/deletes the per-user watchdog task.
  - Delegates plugin/hook/inbox cleanup to `a4sx.exe uninstall --dir "<app>" --skip-stop-proxies` when present.
  - Removes `install-manifest.json`, `desktop-install.json`, `update.lock`, and `*.old.*` / `*.prev.*` / `*.failed.*` sidecars.
  - Removes `HKCU\Run\a4sx` (only when pointing into `{app}`), any stale `StartupApproved\Run\a4sx` (and owned legacy `a4sx-mesh`), shortcuts, and `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\a4sx`.
  - Removes `{app}` and parent `Programs\a4sx` **only if empty** (never touches sibling `a4sx.cmd` / `amdx.cmd`).
  - Preserves user data (`cells.json`, `keys\`, settings).

## Build

Requires Inno Setup 6 (`ISCC.exe`) and pre-built Windows release binaries from `tools/build_desktop_release.sh`:

```bash
bash tools/build_windows_installer.sh \
  --zip dist/desktop/a4sx-mesh-0.1.6-windows-x64.zip \
  --out-dir dist/installer
```

To inspect the plan without `ISCC.exe`:

```bash
bash tools/build_windows_installer.sh \
  --zip dist/desktop/a4sx-mesh-0.1.6-windows-x64.zip \
  --dry-run
```

Offline recipe verification tests (zero mutation to the host account):

```bash
python3 tools/windows/test_installer_recipe.py
```

## Signing

The installer is currently produced **unsigned**. Once the owner provisions a Microsoft Artifact Signing (Trusted Signing) certificate profile, sign both the inner 4 binaries and the compiled setup `.exe` via `tools/sign_windows_artifact_signing.py`.
