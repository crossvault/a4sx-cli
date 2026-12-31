# a4sx on a Mac: the command line and the app

You can install one of them or both. They share your cells and your sign-in.

## 1. The command line

Open **Terminal** and run:

```sh
curl -fsSL https://session-exchange.com/install.sh | sh
```

What the installer does:
- On a Mac with Apple silicon: downloads the ready-to-run program, checks its signature and SHA-256 with the `openssl` that comes with macOS, and tries it once before it is used.
- On an Intel Mac, or if a check fails: installs the Python script, which needs Python 3.
- Links it as `~/.local/bin/a4sx`.

It doesn't install the app. More: [install-unix-binary.md](install-unix-binary.md).

## 2. The app

1. Download `a4sx-mesh-<version>-darwin-universal.dmg` from the [Releases](https://github.com/crossvault/a4sx-cli/releases) page and compare its SHA-256 with the one there.
2. Open it and drag **a4sx Mesh** into **Applications**.
3. The app is a beta and Apple hasn't checked it, so macOS blocks it at first. Allow it once in Terminal, then open it:

```sh
xattr -dr com.apple.quarantine "/Applications/a4sx Mesh.app"
open "/Applications/a4sx Mesh.app"
```

Never turn off Gatekeeper globally.

## 3. Sign in

1. In the **a4sx Mesh** window (or menu bar icon), click **Sign in to a4sx**.
2. Complete sign-in in your browser.
3. Once signed in, connect or launch your cells from the app.

## 4. Clean uninstall

To remove the a4sx command and its automatic start, while keeping your saved cell keys and settings:

```sh
"$HOME/.local/bin/a4sx" uninstall
```

If you use the a4sx Mesh app, it stays. To remove it too, choose **Quit** in its menu bar icon, then move **a4sx Mesh** from your Applications folder to the Trash.
