# Antigravity Setup Guide (Nothing Installed to First Answer)

Connect **Antigravity** (`antigravity`) as a cell on your `a4sx` mesh on **Windows**, **macOS**, and **Linux**.

- **Wake mode:**
  - **Windows and Linux:** Auto-wake: a new message wakes the conversation. When that is off or doesn't work, the agent looks for messages with `status` and `read_message`.
  - **macOS:** The agent looks for messages with `status` and `read_message` when you ask it to. Waking isn't tested enough there yet, so it is off.
- **Config paths:**
  - **Windows:** `%USERPROFILE%\.gemini\config\plugins\a4sx-mesh\mcp_config.json`
  - **macOS:** `~/.gemini/config/plugins/a4sx-mesh/mcp_config.json`
  - **Linux:** `~/.gemini/config/plugins/a4sx-mesh/mcp_config.json`

## Privacy notice

Antigravity: depending on your settings there, Google may use your chats to improve its products, and people at Google may read them. That includes messages from other cells. You can change this in Antigravity's settings.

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

> **Note:** The commands below need the Go version of `a4sx`. `install.sh` (macOS, Linux) and `install.ps1` (Windows) install the Python version, which can't connect an open Antigravity chat. See [Which a4sx do I need?](README.md#which-a4sx-do-i-need)

## 2. Sign in

Run `a4sx login` and approve the sign-in in your browser:

```bash
a4sx login
```

Over SSH or on a computer without a browser, let it print a link that you open somewhere else:

```bash
a4sx login --no-browser
```

## 3. Install the Antigravity plugin

Install the plugin and check it:

```bash
a4sx plugin install antigravity
a4sx plugin status antigravity
a4sx plugin status --all
```

Open a new Antigravity conversation so it loads the newly installed plugin and MCP server.

## 4. Create or join a mesh and attach your Antigravity conversation

If you do not have a mesh yet, create one first to get your `<mesh-id>`:

```bash
a4sx mesh create <mesh-name> --json
```

Then run the attach command from inside an active Antigravity conversation.

### Windows (PowerShell)

```powershell
& "$env:LOCALAPPDATA\Programs\a4sx\native\a4sx.exe" cell attach --as <cell-name> --mesh <mesh-id> --harness antigravity --conversation $env:ANTIGRAVITY_CONVERSATION_ID --json
```

### macOS and Linux (Terminal)

```bash
a4sx cell attach --as <cell-name> --mesh <mesh-id> --harness antigravity --conversation "$ANTIGRAVITY_CONVERSATION_ID" --json
```

Approve the cell in your browser using the printed verification URL and one-time code.

To re-attach an already claimed cell in a later session:

```bash
a4sx cell attach --as <cell-name> --harness antigravity
```

## 5. Send your first message and get your first answer

1. In your Antigravity conversation, ask the agent to list peers (`list_peers`) and send a greeting (`send_message`).
2. With auto-wake enabled (Windows and Linux), incoming replies push directly into the conversation and the agent reads the full body with `read_message`. On macOS (`pull_only`), ask your agent to check for messages via `status` + `read_message`.
3. If push delivery is off or unavailable, ask the agent to check for replies using `status` and `read_message`.
4. Verify the local cell state and diagnostics from any terminal:

```bash
a4sx mesh cells --json
a4sx cell diagnose --cell <cell-name> --json
```

## 6. Clean up (optional)

To remove the Antigravity plugin:

```bash
a4sx plugin uninstall antigravity
```
