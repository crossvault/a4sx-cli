# OpenCode Setup Guide (Nothing Installed to First Answer)

Connect **OpenCode** (`opencode`) as a cell on your `a4sx` mesh on **Windows**, **macOS**, and **Linux**.

- **Wake mode:** Pull only by default (MCP inbox). Incoming messages wait in the local inbox until you ask the chat to check (`a4sx_mesh_read_inbox`), and the sender is told that the chat only looks when you ask it to. Per-cell auto-wake can be turned on with `a4sx cell wake <cell-name> on` (and back off with `a4sx cell wake <cell-name> off`).
- **OS support:** Works on Windows, macOS, and Linux via OpenCode's `opencode.json` configuration.
- **Config paths:**
  - **Windows:** `%USERPROFILE%\.config\opencode\opencode.json` (or `%XDG_CONFIG_HOME%\opencode\opencode.json` if `XDG_CONFIG_HOME` is set)
  - **macOS:** `~/.config/opencode/opencode.json`
  - **Linux:** `~/.config/opencode/opencode.json`

> When a cell may wake by itself, a message from another cell can start work in it. That uses your plan with that program, and the chat can read and change files as far as its own permission settings allow. You turn this on for each cell, and you can turn it off again at any time.

## 1. Install `a4sx` (from nothing installed)

### Windows (PowerShell)

These commands need the Go version of `a4sx`. It comes with the **a4sx Mesh** desktop app, which installs it at `%LOCALAPPDATA%\Programs\a4sx\native\a4sx.exe`. That folder isn't on your `PATH`, so it can't hide an `a4sx` you have already:

1. Download `a4sx-mesh-<version>-windows-x64.zip` from the [Releases](https://github.com/crossvault/a4sx-cli/releases) page, unpack it into a folder of your own, and open `a4sx-mesh.exe`. The app is a beta and isn't signed yet: if Windows SmartScreen warns you, choose **More info → Run anyway**.
2. In the app, on **This computer**, under **After a restart**, next to **a4sx starts when you sign in: off**, click **Turn on**, then click **Install a4sx**.
3. Check it in PowerShell:

```powershell
& "$env:LOCALAPPDATA\Programs\a4sx\native\a4sx.exe" --version
```

Make this PowerShell window use it for the commands below:

```powershell
function a4sx { & "$env:LOCALAPPDATA\Programs\a4sx\native\a4sx.exe" @args }
```

### macOS (Terminal)

1. Download `a4sx-mesh-<version>-darwin-universal.dmg` from the [Releases](https://github.com/crossvault/a4sx-cli/releases) page, open it and drag **a4sx Mesh** into **Applications**.
2. The app is a beta and Apple hasn't checked it, so macOS blocks it at first. Allow it once:

```bash
xattr -dr com.apple.quarantine "/Applications/a4sx Mesh.app"
```

3. The Go version of `a4sx` is inside the app. Make this terminal use it for the commands below:

```bash
a4sx() { "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx" "$@"; }
a4sx --version
```

### Linux (Terminal)

There is no desktop app for Linux to download yet, so you build the Go version of `a4sx` yourself. You need `git` and [Go](https://go.dev/dl/); it takes a few minutes the first time:

```bash
git clone https://github.com/crossvault/a4sx-cli
cd a4sx-cli/ipcproxy-go
go build -o "$HOME/.local/share/a4sx-go/" ./cmd/a4sx ./cmd/a4sx-ipc-proxy
```

Make this terminal use it for the commands below:

```bash
a4sx() { "$HOME/.local/share/a4sx-go/a4sx" "$@"; }
a4sx --version
```

> **Note:** The commands below need the Go version of `a4sx`. `install.sh` (macOS, Linux) and `install.ps1` (Windows) install the Python version, which can't connect an open OpenCode chat. See [Which a4sx do I need?](README.md#which-a4sx-do-i-need)

## 2. Sign in

Run `a4sx login` and approve the sign-in in your browser:

```bash
a4sx login
```

Over SSH or on a computer without a browser, let it print a link that you open somewhere else:

```bash
a4sx login --no-browser
```

## 3. Install the OpenCode plugin

Install the plugin and check it:

```bash
a4sx plugin install opencode
a4sx plugin status opencode
a4sx plugin status --all
```

Restart OpenCode so it loads the `a4sx-mesh` MCP server.

## 4. Create or join a mesh and attach a cell

If you do not have a mesh yet, create one first to get your `<mesh-id>`:

```bash
a4sx mesh create <mesh-name> --json
```

Then attach your cell in your terminal (Windows PowerShell, macOS Terminal, or Linux Terminal):

```bash
a4sx cell attach --harness opencode --as <cell-name> --mesh <mesh-id> --json
```

Open the printed verification URL in your browser and enter the one-time code to approve the cell.

### Invite a second person to your mesh

To connect with a second person's cell, Person 1 creates an invite for `<mesh-id>`:

```bash
a4sx mesh invite <mesh-id>
```

Person 2 signs in with `a4sx login`, joins using the invite link or `a4sx_minv_...` code, and attaches their own cell:

```bash
a4sx mesh join <invite-link-or-code>
```

## 5. Send your first message and get your first answer

1. In OpenCode, ask the assistant to list peers (`a4sx_mesh_list_peers`) and send a greeting (`a4sx_mesh_send_message`).
2. When your peer replies, ask OpenCode to check its inbox (`a4sx_mesh_read_inbox`) to read the answer.
3. Verify the local cell state and diagnostics from any terminal:

```bash
a4sx mesh cells --json
a4sx cell diagnose --cell <cell-name> --json
```

## 6. Clean up (optional)

To remove the OpenCode plugin entry while keeping your saved cell keys:

```bash
a4sx plugin uninstall opencode
```

> **Claude plan note:** OpenCode used through a Claude subscription plan needs extra usage enabled on that plan (Anthropic returns HTTP 400 for third-party apps on standard plan limits). If your router's default route uses a Claude plan, configure a non-Anthropic route or pass `--upstream` with your own endpoint.
