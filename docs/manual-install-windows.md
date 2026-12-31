# a4sx on Windows (x64): the app and the command line

The desktop app **a4sx Mesh** brings the Go version of `a4sx`, which can connect every supported program. If you only want the command line for Claude Code, use the Python version instead: `irm https://session-exchange.com/install.ps1 | iex` (needs Python 3.10 or newer). See [Which a4sx do I need?](guides/README.md#which-a4sx-do-i-need)

## 1. Install (no administrator rights needed)

1. Download `a4sx-mesh-<version>-windows-x64.zip` from the [Releases](https://github.com/crossvault/a4sx-cli/releases) page and compare its SHA-256 with the one there.
2. Unpack it into a folder of your own, keep the files together, and run `a4sx-mesh.exe`.
3. In the app, on **This computer**, under **After a restart**, next to **a4sx starts when you sign in: off**, click **Turn on**, then click **Install a4sx**.

This puts the programs into `%LOCALAPPDATA%\Programs\a4sx\native\`. That folder isn't on your `PATH`, so it can't hide an `a4sx` you have already.

## 2. First launch (Windows SmartScreen)

Start the desktop app:

```powershell
& "$env:LOCALAPPDATA\Programs\a4sx\native\a4sx-mesh.exe"
```

The app is a beta and isn't signed yet, so Windows SmartScreen shows **"Windows protected your PC"**:
1. Click **More info**.
2. Click **Run anyway**.

Never disable Windows SmartScreen globally. Allow only this specific app on first launch.

## 3. Sign in

1. Open the **a4sx Mesh** window (click the tray icon or choose **Open a4sx Mesh** from the tray menu), then click **Sign in to a4sx**.
2. Complete sign-in in your browser.
3. Once signed in, connect or launch your cells from the app.

## 4. Clean uninstall

To remove it while keeping your saved cell keys and settings:

```powershell
& "$env:LOCALAPPDATA\Programs\a4sx\native\a4sx.exe" uninstall
```

You can also remove the `%LOCALAPPDATA%\Programs\a4sx\native\` folder manually after closing `a4sx-mesh.exe`.

> **Installed with a setup file?** Then open Windows **Settings → Apps → Installed apps**, select **a4sx Mesh**, and click **Uninstall**. It keeps your saved cell keys and settings. The Releases page has no setup file today; [windows-installer.md](windows-installer.md) describes it.
