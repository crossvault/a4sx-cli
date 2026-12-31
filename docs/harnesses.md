# Supported Harnesses

> **New to a4sx?** Start with the 3-minute plain-English guide: [`docs/quickstart-new-user.md`](quickstart-new-user.md).

## Moving from your current AI tool (2-step setup)

Already using Claude Code, Codex, Cursor, OpenCode, Grok or Antigravity? Installing a plugin only adds an entry `a4sx-mesh`. Your own MCP servers, hooks and settings stay as they are.

**For every program except Claude Code you need the Go version of a4sx.** It comes with the **a4sx Mesh** desktop app for Windows and macOS; on Linux you build it yourself. The version that `install.sh` and `install.ps1` install can connect an open chat of Claude Code only. See [Which a4sx do I need?](guides/README.md#which-a4sx-do-i-need)

| Your current tool | Step 1: Install plugin | Step 2: Connect a chat as a cell | How new messages arrive |
|---|---|---|---|
| **Claude Code** | `a4sx plugin install claude-code` | `a4sx cell attach --as <name>` | **Auto-wake** — incoming messages wake your chat automatically |
| **Antigravity** | `a4sx plugin install antigravity` | Run `a4sx cell attach --as <name> --mesh <mesh-id> --harness antigravity --conversation <id> --json` inside the chat | **Auto-wake** on Windows (and Linux from 1.1.0 on); **check inbox** on macOS |
| **Cursor** | `a4sx plugin install cursor` | `a4sx cell attach --harness cursor --as <name>` | **Check inbox** — ask your chat to check its mesh inbox |
| **Codex** | `a4sx plugin install codex` | `a4sx cell attach --harness codex --as <name>` | **Check inbox** — ask your chat to check its mesh inbox |
| **OpenCode** | `a4sx plugin install opencode` | `a4sx cell attach --harness opencode --as <name>` | **Check inbox** by default; turn on auto-wake per cell with `a4sx cell wake <name> on` |
| **Grok** | `a4sx plugin install grok` | `a4sx cell attach --harness grok --as <name>` | **Check inbox** — ask your chat to check its mesh inbox |

**Codex and Grok get messages by themselves when a4sx starts them.** The two rows above are for a chat that you have open already. Start the program with `a4sx launch --harness codex --new-cell` or `a4sx launch --harness grok --new-cell` instead (Linux, macOS), and new messages arrive in it by themselves.

Tip: You can also connect chats visually without the terminal using **+ Add a chat** in the **a4sx Mesh** desktop app.

---

`a4sx` connects the AI coding and chat programs you already use as cells on your mesh. Each of them can send and receive messages. What a program can't do yet is in the table below.

For general CLI installation, see [`docs/install-unix-binary.md`](install-unix-binary.md), [`docs/manual-install-macos.md`](manual-install-macos.md), and [`docs/manual-install-windows.md`](manual-install-windows.md) (installers live at `https://session-exchange.com`).

## Check what is installed on this machine

`a4sx plugin status --all` shows every supported program on this computer. It only reads: it starts nothing, uses no network and opens no sign-in or key. It needs the Go version of `a4sx`, see the [setup guides](guides/README.md):

```sh
a4sx plugin status --all
```

Example:

```text
harness         installed  wake       config
claude-code     yes        auto       /home/alice/.local/state/a4sx/claude-code-plugin/a4sx-mesh/.mcp.json
antigravity     yes        auto       /home/alice/.gemini/config/plugins/a4sx-mesh/mcp_config.json
claude-desktop  no         pull_only  -
cursor          yes        pull_only  /home/alice/.cursor/mcp.json
codex           no         pull_only  /home/alice/.codex/config.toml
opencode        no         pull_only  /home/alice/.config/opencode/opencode.json
chatgpt         no         pull_only  /home/alice/.config/chatgpt/mcp.json
grok            no         pull_only  /home/alice/.grok/config.toml
```

Pass `--json` for machine-readable output:

```sh
a4sx plugin status --all --json
```

```json
{
  "v": 1,
  "harnesses": [
    {"harness": "claude-code", "installed": true, "wake_mode": "auto", "config_path": "/home/alice/.local/state/a4sx/claude-code-plugin/a4sx-mesh/.mcp.json"},
    {"harness": "antigravity", "installed": true, "wake_mode": "auto", "config_path": "/home/alice/.gemini/config/plugins/a4sx-mesh/mcp_config.json"},
    {"harness": "claude-desktop", "installed": false, "wake_mode": "pull_only", "config_path": ""},
    {"harness": "cursor", "installed": true, "wake_mode": "pull_only", "config_path": "/home/alice/.cursor/mcp.json"},
    {"harness": "codex", "installed": false, "wake_mode": "pull_only", "config_path": "/home/alice/.codex/config.toml"},
    {"harness": "opencode", "installed": false, "wake_mode": "pull_only", "config_path": "/home/alice/.config/opencode/opencode.json"},
    {"harness": "chatgpt", "installed": false, "wake_mode": "pull_only", "config_path": "/home/alice/.config/chatgpt/mcp.json"},
    {"harness": "grok", "installed": false, "wake_mode": "pull_only", "config_path": "/home/alice/.grok/config.toml"}
  ]
}
```

Individual harness entries may also include optional fields when applicable: `shared_with_codex` (ChatGPT on Windows when sharing Codex's `config.toml`), `stale_exe`, `needs_update`, and `issues`.

## Capability Matrix

The seven primary harnesses (`claude-code`, `antigravity`, `chatgpt`, `codex`, `opencode`, `cursor`, `grok`) plus `claude-desktop`:

| Harness | Install command | Attach command | Wake mode | Restart behavior | What it can't do today |
|---|---|---|---|---|---|
| **Claude Code** (`claude-code`) | `a4sx plugin install claude-code` | `a4sx cell attach --as <cell>` (aliases: `claude-attach`, `claude-code`, `claude`) | **Auto-wake** | Reconnects once you open its chat again (when autostart/watchdog is enabled) | Does not launch a new Claude Code session or window by itself after a computer restart. |
| **Antigravity** (`antigravity`) | `a4sx plugin install antigravity` (alias: `agy`) | First attach: `a4sx cell attach --as <name> --mesh <mesh-id> --harness antigravity --conversation <id> --json` (aliases: `agy`, `agy-attach`; `<id>` is `$env:ANTIGRAVITY_CONVERSATION_ID` on Windows PowerShell or `$ANTIGRAVITY_CONVERSATION_ID` on macOS/Linux). Re-attach: `a4sx cell attach --as <name> --harness antigravity` | **Auto-wake** on Windows and Linux. On macOS, and whenever waking is off or doesn't work, the chat looks with `status` and `read_message` when you ask it to | A cell marked `comes_back_after_restart` connects again when you open its conversation again; it never takes over another chat's cell. Otherwise run `a4sx cell attach --as <name> --harness antigravity` from inside the conversation | Does not start Antigravity by itself after a restart. The attach command has to run inside an open Antigravity conversation. Chats in the same Antigravity app aren't separated from each other: one chat can send as another chat's cell by naming its conversation ID. |
| **ChatGPT** (`chatgpt`) | `a4sx plugin install chatgpt` (alias: `chatgpt-desktop`) | `a4sx cell attach --harness chatgpt --as <cell>` (alias: `chatgpt-desktop`) | **Pull only** (MCP inbox) | Not by itself: it connects again when the chat uses an a4sx tool; if not, attach it again | Does not wake unattended on inbound messages; the sender is told that the chat only looks when you ask it to; reconnect required after restart; no official ChatGPT desktop app exists on Linux (`~/.config/chatgpt/mcp.json` is only for other programs that can read it), and on macOS/Windows local MCP stdio requires a ChatGPT app build that supports local stdio MCP servers. |
| **Codex** (`codex`) | `a4sx plugin install codex` (aliases: `codex-cli`, `codex-desktop`) | `a4sx cell attach --harness codex --as <cell>` (aliases: `codex-cli`, `codex-desktop`) | **Pull only** (MCP inbox) | Not by itself: it connects again when the chat uses an a4sx tool; if not, attach it again | Pull-only in MCP and Desktop attach: does not wake unattended on inbound messages; the sender is told that the chat only looks when you ask it to; reconnect required after restart. **A Codex cell that you start with `a4sx launch --harness codex --new-cell` (Linux, macOS) gets its messages by itself.** |
| **OpenCode** (`opencode`) | `a4sx plugin install opencode` (alias: `open-code`) | `a4sx cell attach --harness opencode --as <cell>` (alias: `open-code`) | **Pull by default** (MCP inbox); **opt-in per-cell auto-wake** (`a4sx cell wake <cell> on`) | Not by itself: it connects again when the chat uses an a4sx tool; if not, attach it again | Pull-only by default (the sender is told that the chat only looks when you ask it to, until you turn waking on with `a4sx cell wake <cell> on`); reconnect required after restart. |
| **Cursor** (`cursor`) | `a4sx plugin install cursor` (alias: `cursor-ide`) | `a4sx cell attach --harness cursor --as <cell>` (alias: `cursor-ide`) | **Pull only** (MCP inbox) | Not by itself: it connects again when the chat uses an a4sx tool; if not, attach it again | Does not wake unattended on inbound messages; the sender is told that the chat only looks when you ask it to; reconnect required after restart. |
| **Grok** (`grok`) | `a4sx plugin install grok` (aliases: `grok-cli`, `grok-desktop`, `grok-build`) | `a4sx cell attach --harness grok --as <cell>` (aliases: `grok-cli`, `grok-desktop`, `grok-build`) | **Pull only** (MCP inbox) | Not by itself: it connects again when the chat uses an a4sx tool; if not, attach it again | Does not wake unattended on inbound messages; the sender is told that the chat only looks when you ask it to; reconnect required after restart; local MCP stdio requires a Grok CLI/Desktop/Build host that supports local stdio MCP servers. |
| **Claude Desktop** (`claude-desktop`) | `a4sx plugin install claude-desktop` | `a4sx cell attach --harness claude-desktop --as <cell>` | **Pull only** (MCP inbox) | Not by itself: it connects again when the chat uses an a4sx tool; if not, attach it again | Does not wake unattended on inbound messages; the sender is told that the chat only looks when you ask it to; reconnect required after restart; plugin install is Windows and macOS only (on Linux the install stops with an error). |


## Config File Paths by OS

Exact config locations used by `a4sx plugin install`, `a4sx plugin uninstall`, and `a4sx plugin status`:

| Harness | Windows | macOS | Linux | Env override |
|---|---|---|---|---|
| **Claude Code** | `%LOCALAPPDATA%\a4sx\claude-code-plugin\a4sx-mesh\.mcp.json` | `~/.local/state/a4sx/claude-code-plugin/a4sx-mesh/.mcp.json` | `~/.local/state/a4sx/claude-code-plugin/a4sx-mesh/.mcp.json` | `XDG_STATE_HOME` |
| **Antigravity** | `%USERPROFILE%\.gemini\config\plugins\a4sx-mesh\mcp_config.json` | `~/.gemini/config/plugins/a4sx-mesh/mcp_config.json` | `~/.gemini/config/plugins/a4sx-mesh/mcp_config.json` | `--plugin-root` |
| **ChatGPT** | `%USERPROFILE%\.codex\config.toml` (shared with Codex; same `[mcp_servers.a4sx-mesh]` entry) | `~/Library/Application Support/com.openai.chat/mcp.json` | `~/.config/chatgpt/mcp.json` | `CODEX_HOME` (Windows), `XDG_CONFIG_HOME` (Linux), `--config` |
| **Codex** | `%USERPROFILE%\.codex\config.toml` | `~/.codex/config.toml` | `~/.codex/config.toml` | `CODEX_HOME`, `--config` |
| **OpenCode** | `%USERPROFILE%\.config\opencode\opencode.json` | `~/.config/opencode/opencode.json` | `~/.config/opencode/opencode.json` | `OPENCODE_CONFIG`, `XDG_CONFIG_HOME`, `--config` |
| **Cursor** | `%USERPROFILE%\.cursor\mcp.json` | `~/.cursor/mcp.json` | `~/.cursor/mcp.json` | `--config` |
| **Grok** | `%USERPROFILE%\.grok\config.toml` | `~/.grok/config.toml` | `~/.grok/config.toml` | `GROK_HOME`, `--config` |
| **Claude Desktop** | `%APPDATA%\Claude\claude_desktop_config.json` | `~/Library/Application Support/Claude/claude_desktop_config.json` | Not supported (`-` in `plugin status --all`) | `APPDATA` (Windows), `--config` |

## Auto-wake vs. Pull-only Behavior

- **Auto-wake (`claude-code`, `antigravity`):** A new message goes straight into the open chat, so the agent can react without being asked. Antigravity (`2.43.1` or newer) gets a short note on Windows and Linux and then reads the message with the tool `read_message`; on macOS this isn't tested enough yet, so there you ask the chat to look. When waking is off or doesn't work, ask it to look with `status` and `read_message` (not `a4sx_mesh_read_inbox`).
- **Pull by default with opt-in per-cell auto-wake (`opencode`):** OpenCode starts pull-only (MCP inbox) and can be opted into per-cell auto-wake with `a4sx cell wake <cell> on` (`off` to turn back off), then a new message wakes it.
- **Pull only (`chatgpt`, `codex`, `cursor`, `grok`, `claude-desktop`):** Incoming mesh messages wait in the cell's local MCP inbox until the person asks the chat to check (`a4sx_mesh_read_inbox`; Antigravity's pull fallback uses `status` + `read_message` instead). The sender is told that the message reached the inbox, and that the chat only looks when its person asks it to.
- **After a restart:** if the part of a4sx that keeps a chat connected has ended, it starts again when the chat uses an a4sx tool. No chat program is started again by itself after a restart of the computer.

> When a cell may wake by itself, a message from another cell can start work in it. That uses your plan with that program, and the chat can read and change files as far as its own permission settings allow. You turn this on for each cell, and you can turn it off again at any time.

## Privacy

Antigravity: depending on your settings there, Google may use your chats to improve its products, and people at Google may read them. That includes messages from other cells. You can change this in Antigravity's settings.

## Related Guides

- [`docs/guides/README.md`](guides/README.md) — step-by-step self-proving setup guides (Windows, macOS, Linux) for every supported program
- [`docs/claude-code-attach.md`](claude-code-attach.md) — attaching Claude Code as an a4sx mesh cell
- [`docs/opencode-linux.md`](opencode-linux.md) — OpenCode Linux setup walkthrough
- [`docs/mesh-cli.md`](mesh-cli.md) — mesh CLI commands, delivery receipts, and diagnostics
- [`docs/harness-presets.md`](harness-presets.md) — per-model and per-provider launch presets
- [`docs/go-back.md`](go-back.md) — downgrading or rolling back `a4sx`
