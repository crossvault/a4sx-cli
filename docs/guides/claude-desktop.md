# Claude Desktop Setup Guide (Nothing Installed to First Answer)

Connect **Claude Desktop** (`claude-desktop`) as a cell on your `a4sx` mesh on **Windows** and **macOS**.

- **Wake mode:** Pull only (MCP inbox). Incoming messages wait in the local inbox until you ask the chat to check (`a4sx_mesh_read_inbox`), and the sender is told that the chat only looks when you ask it to.
- **OS support:** **Windows and macOS only:** Claude Desktop has no official Linux build, so `a4sx plugin install claude-desktop` stops with an error on Linux and writes nothing.
- **Config paths:**
  - **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
  - **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
  - **Linux:** Not supported (`-` in `a4sx plugin status --all`)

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

### Linux (Not supported)

Claude Desktop has no official Linux build, so `claude-desktop` is **not supported on Linux** (`a4sx plugin install claude-desktop` stops with an error and writes nothing). On Linux, use another supported harness such as [Claude Code](claude-code.md), [OpenCode](opencode.md), or [Codex](codex.md).

> **Note:** The commands below need the Go version of `a4sx`. `install.sh` (macOS, Linux) and `install.ps1` (Windows) install the Python version, which can't connect an open Claude Desktop chat. See [Which a4sx do I need?](README.md#which-a4sx-do-i-need)

## 2. Sign in

Run `a4sx login` and approve the sign-in in your browser:

```bash
a4sx login
```

Over SSH or when a local browser is unavailable, print a sign-in link instead of opening a local browser:

```bash
a4sx login --no-browser
```

## 3. Install the Claude Desktop plugin

Install the plugin and check it:

```bash
a4sx plugin install claude-desktop
a4sx plugin status claude-desktop
a4sx plugin status --all
```

Quit and reopen Claude Desktop on Windows or macOS so it loads the `a4sx-mesh` MCP server.

## 4. Create or join a mesh and attach a cell

If you do not have a mesh yet, create one first to get your `<mesh-id>`:

```bash
a4sx mesh create <mesh-name> --json
```

Then attach your cell in your terminal (Windows PowerShell or macOS Terminal):

```bash
a4sx cell attach --harness claude-desktop --as <cell-name> --mesh <mesh-id> --json
```

Open the printed verification URL in your browser and enter the one-time code to approve the cell.

## 5. Send your first message and get your first answer

1. In Claude Desktop, ask the assistant to list peers (`a4sx_mesh_list_peers`) and send a greeting (`a4sx_mesh_send_message`).
2. When your peer replies, ask Claude Desktop to check its inbox (`a4sx_mesh_read_inbox`) to read the answer.
3. Verify the local cell state and diagnostics from any terminal:

```bash
a4sx mesh cells --json
a4sx cell diagnose --cell <cell-name> --json
```

## 6. Clean up (optional)

To remove the Claude Desktop plugin entry while keeping your saved cell keys:

```bash
a4sx plugin uninstall claude-desktop
```
