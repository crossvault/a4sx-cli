# Going Back to an Earlier Version of a4sx

If a new version of a4sx causes trouble on your machine, you can go back to an earlier release. Your saved cells, keys, and settings stay in your user state folder and are not removed by downgrading.

## Automatic rollback (when enabled)

When post-update rollback protection is active and a newly installed version fails to start locally, a4sx restores the previous version automatically. Automatic rollback never restores a version below the current security floor or a version taken down as unsafe.

## Picking an earlier version

Older versions of a4sx stay available for download for at least 12 months. We take one down earlier only if it isn't safe to use, and then we say so.

- **a4sx CLI:** the versions on [GitHub Releases](https://github.com/crossvault/a4sx-cli/releases). From `1.1.0`, go back to `1.0.7`. Versions before `1.0.7` have security faults that were repaired later; use them only if you must.
- **a4sx Mesh desktop app (Windows and macOS):** the versions on the same page. From `0.2.0-beta`, go back to `0.1.7-beta`.

Settings for single cells that are new in the later version can get lost when you go back.

## 1. Go back with the a4sx CLI

Run `a4sx update` with the exact version you want and `--allow-downgrade`:

```sh
a4sx update --version <version> --allow-downgrade
```

For example, to move back to CLI `1.0.7`:

```sh
a4sx update --version 1.0.7 --allow-downgrade
```

`a4sx update` verifies the release signature and SHA-256 checksum before it replaces anything. Versions below the security floor are refused even with `--allow-downgrade`.

### If `a4sx` won't start at all

If your installed CLI crashes on startup so `a4sx update` cannot run, reinstall a specific earlier version directly with `A4SX_VERSION`:

- **macOS, Linux, and WSL:**

```sh
curl -fsSL https://session-exchange.com/install.sh | A4SX_VERSION=1.0.7 sh
```

- **Windows (PowerShell):**

```powershell
$env:A4SX_VERSION="1.0.7"; irm https://session-exchange.com/install.ps1 | iex
```

Replace `1.0.7` with the exact `X.Y.Z` version you want. The installer refuses versions below the security floor and checks the SHA-256 of what it downloads. On macOS, Linux and WSL it also checks our release signature; `install.ps1` on Windows doesn't (see [SECURITY.md](../SECURITY.md#installer-verification)).

## 2. Go back with the a4sx Mesh desktop app

1. **Stop your cells and quit a4sx Mesh** from the Windows tray icon or the macOS menu bar icon.
2. **Remove the version you have:**
   - **Windows:** open PowerShell in the folder you unzipped the app into and run `.\a4sx.exe uninstall`.
   - **macOS:** move **a4sx Mesh** from your Applications folder to the Trash.
3. **Download the earlier version** from [GitHub Releases](https://github.com/crossvault/a4sx-cli/releases) (Windows `.zip` or macOS `.dmg`) and compare its SHA-256 with the one on the release page.
4. **Install and start it:**
   - **Windows:** unzip it into a folder of your own and open `a4sx-mesh.exe`. If Windows SmartScreen warns you, choose **More info → Run anyway**.
   - **macOS:** open the `.dmg` and drag **a4sx Mesh** into Applications. Run `xattr -dr com.apple.quarantine "/Applications/a4sx Mesh.app"` once in Terminal, then open the app.
5. **Look at your cells** in the app. Their keys stay on your computer.

### If you installed with a setup file

The Releases page has no setup file for Windows today. If you have one (`a4sx-mesh-<version>-windows-x64-setup.exe`), it refuses to install an older version unless you add `/ALLOWDOWNGRADE`:

1. **Quit a4sx Mesh** from the tray icon and stop the watchdog task (`\a4sx\host-watchdog-*` in Task Scheduler, or `a4sx-watchdog.exe`).
2. **Run the earlier installer** with `/ALLOWDOWNGRADE` from PowerShell or Command Prompt:

   ```powershell
   .\a4sx-mesh-<version>-windows-x64-setup.exe /ALLOWDOWNGRADE
   ```

3. **Confirm your cells:** Open **a4sx Mesh** — your saved cells, keys, and settings stay intact.

Note: If you uninstall using an older build from before `a4sx-recover` existed, `a4sx-recover` (or `a4sx-recover.exe` on Windows) may remain in the install folder and can safely be deleted.
