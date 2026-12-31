# Second-User Windows Installer Verification Runbook

This runbook walks an operator through verifying the per-user Windows installer (`a4sx-mesh-<version>-windows-x64-setup.exe`) inside a **dedicated, non-admin second Windows user account**.

> **Safety rule:** Never run live installer, upgrade, or uninstall checks inside your primary account (or `exampleuser`). Both `tools/windows/verify-installer-second-user.ps1` and `tools/windows/check-installer-artifacts.ps1 -Live` refuse to run when the current username matches `-RefuseCurrentUser` (default: `exampleuser`, exit code `2`).

## Prerequisites

1. A dedicated standard (non-Administrator) Windows user account — e.g. `a4sx-verify` — with a clean `%LOCALAPPDATA%\Programs\a4sx\native\` directory.
2. The target setup `.exe` and its matching `installer-build-info.json` copied to a local folder readable by the second user (for example `C:\Temp\a4sx-verify-in\`). Do not embed unpublished binary checksums or private paths in repo docs.
3. Optional: an older setup `.exe` (such as `0.1.5-beta`) for testing real downgrade refusal; without it, the harness seeds a synthetic `99.0.0` `desktop-install.json` temporarily and restores the original file.

## Quick Offline Pre-Check (Safe in Any Account)

Before signing in as the second user, run the offline verification suite:

```powershell
python tools\windows\test_installer_recipe.py
python tools\windows\test_upgrade_state_matrix.py
powershell -NoProfile -ExecutionPolicy Bypass -File tools\windows\verify-installer-second-user.ps1 -DryRun -ReportDir C:\Temp\a4sx-dryrun
```

Confirm all unit tests pass and `verify-report.json` shows `mode: "dry-run"`.

## Step 1: Sign In to the Dedicated Non-Admin Account

Sign in as the dedicated second user (`a4sx-verify`). Confirm it is not elevated:

```powershell
whoami
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
```

Expected: `False`.

## Step 2: Run the Automated Harness

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\windows\verify-installer-second-user.ps1 `
  -InstallerPath C:\Temp\a4sx-verify-in\a4sx-mesh-<version>-windows-x64-setup.exe `
  -BuildInfoPath C:\Temp\a4sx-verify-in\installer-build-info.json `
  -ReportDir C:\Temp\a4sx-verify-report
```

The harness executes and verifies:

1. **Fresh silent install** (`/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=...`) with exit code `0`.
2. **4 binaries & SHA-256** under `%LOCALAPPDATA%\Programs\a4sx\native\` (`a4sx.exe`, `a4sx-ipc-proxy.exe`, `a4sx-watchdog.exe`, `a4sx-mesh.exe`) matching `installer-build-info.json` and `desktop-install.json`.
3. **Manifests:** `install-manifest.json` (v1, strict 3-binary allowlist, no `a4sx-ipc-proxy.exe`) and `desktop-install.json` (v1, `app_version`, `file_hashes`, `extra_files=[a4sx-ipc-proxy.exe]`).
4. **Windows registration:** `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\a4sx` (Settings -> Apps & Features), `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\a4sx`, and Scheduled Task `\a4sx\host-watchdog-<12-hex-sha256-of-UPPER-SID>`.
5. **Simulated `0.1.5-beta` -> target upgrade:** seeds dummy `cells.json`, `keys\verify-dummy.key`, `settings.json`, plugin/shortcut manifest metadata, and legacy `HKCU\Run\a4sx-mesh`; runs silent upgrade; asserts user data and metadata are preserved and legacy `Run\a4sx-mesh` is removed.
6. **Downgrade guard:** confirms silent downgrade is refused (non-zero exit code) without `/ALLOWDOWNGRADE` and the installed version stays intact.
7. **Clean silent uninstall:** runs `unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=...`; asserts binaries, sidecars, manifests, shortcuts, `Run\a4sx`, watchdog task, ARP key, and empty dirs are removed while dummy user data (and any pre-existing sibling `a4sx.cmd`) remains.

## Step 3: Optional Read-Only Spot Checks Between Phases

To inspect a phase read-only without running the full uninstall step, run `verify-installer-second-user.ps1` with `-SkipUninstall`, then run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\windows\check-installer-artifacts.ps1 `
  -Live -Phase post-upgrade `
  -ExpectedVersion <version> `
  -ReportPath C:\Temp\a4sx-verify-report\artifact-check-post-upgrade.json
```

Supported `-Phase` values: `post-install`, `post-upgrade`, `post-uninstall`.

To validate an exported JSON state snapshot offline on any machine (including `exampleuser`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\windows\check-installer-artifacts.ps1 `
  -StateJson .\snapshot.json -Phase post-upgrade
```

## Step 4: Evidence Collection

Collect the contents of `C:\Temp\a4sx-verify-report\` and verify no private keys or credentials from any real account were copied:

- `verify-report.json` and `verify-report.md`
- `fresh-install.log`
- `upgrade.log`
- `downgrade-refusal.log`
- `uninstall.log`
- Optional: `artifact-check-*.json`

Record the overall exit code (`0` = all checks passed) and attach a summary noting Windows build number, non-admin account name, installer version, and pass/fail count.

## Cleanup

After evidence collection, confirm `%LOCALAPPDATA%\Programs\a4sx\native\` is absent and `Get-ScheduledTask -TaskPath '\a4sx\' -ErrorAction SilentlyContinue` (or `schtasks /Query /FO LIST | findstr /I "\a4sx\host-watchdog-"`) returns no leftover task. Remove `C:\Temp\a4sx-verify-in\` and any temporary files once archived.
