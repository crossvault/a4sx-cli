# Changelog — `a4sx` CLI

All notable changes to the `a4sx` CLI are documented in this file.
Starting with `1.0.0`, the CLI follows [Semantic Versioning](https://semver.org/) as defined in [the stability contract](docs/cli-v1.0-stability-contract.md).

---

## [1.1.2] — 2027-01-02

Cells stay connected to their mesh more reliably.

**What's fixed**
- **Staying connected:** a cell no longer drops out of its mesh when a4sx can't write its own log for a moment, for example because Windows refuses it or the disk is full. The log goes on by itself afterwards.
- **Coming back by itself:** if a part of a cell's mesh connection fails unexpectedly, a4sx now starts that part again by itself and keeps trying, as long as the cell is still allowed in its mesh. Before, the cell could stay unreachable until you started it again. If it takes longer, a4sx tells you since when and why; `a4sx cell diagnose` shows it too.
- **Usage limits:** a Claude Code cell that runs in the background now keeps the time when your usage limit ends, even if Claude Code reports the limit again without a time. An expired sign-in is no longer hidden behind a usage limit.
- **First start:** if you start two cells at the same moment on a computer that has never run one, both now join the same local group. Before, they could end up in different ones.
- **Background cells:** empty lines or a damaged character on a cell's control connection no longer end it with an error, and a cell's status is always read in one piece.
- **Antigravity:** if an agent reports an action without a usable id, a4sx stops the cell, as before. Its note now also names the files the action was about.
- **Updating on Windows:** if the path to Python has letters such as ä, ö or ü, `a4sx update` no longer writes a start file that doesn't work. It keeps the one you have and tells you what you can do. Sometimes that advice doesn't fit yet: it tells you to install another Python although yours is fine.
- **Old links on Windows:** if a4sx finds a link to a folder that no longer exists, it now removes it correctly.

**How to update**
- If you still have 1.0.7 or older, please also read [the notes for 1.1.0](https://github.com/crossvault/a4sx-cli/releases/tag/v1.1.0): they say what else has changed and what can happen while some of your cells are still on the old version.
- Run `a4sx update`, then restart your cells. A running cell keeps the old version until you restart it.
- To restart a chat you've attached, run `a4sx mesh cell stop <cell name>`, close the chat, open it again and attach the cell there with `a4sx cell attach --as <cell name>`.
- When you can, update your other computers and the desktop app too, and ask the people you share a mesh with to do the same.
- To go back, run `a4sx update --version 1.1.1 --allow-downgrade`.

**Good to know**
- Right after a quick restart, a cell's first messages can take about a minute.
- On Windows, `a4sx mesh cell stop` still ends the connection of a chat you've attached at once, without sending waiting messages first. The chat itself stays open.
- A Claude Code cell that starts with permission prompts skipped takes mesh messages without asking you. `a4sx mesh cell auto-allow <cell name> off` turns that off, but Claude Code may still take some. To keep them out, add `"crossSessionInbound": "hold"` to your own Claude Code settings.
- On Windows, if more than 16 messages reach the same cell at the same moment, some can still get lost, and the sender may not be told.
- On Windows, if your user name has letters such as ä, ö or ü, installing the command line with PowerShell doesn't work yet.
- After a crash or a power failure, a message can still get lost. It can also arrive twice, because a4sx sends unconfirmed messages again.
- This isn't a complete list. Some known issues of 1.1.1 are still there too.

## [1.1.1] — 2027-01-01

Messages between cells on the same Windows PC arrive more reliably.

**What's new**
- **Messages on Windows:** messages to a cell on the same Windows PC now arrive more reliably, also when several arrive at the same time or right after another cell closes. If the other cell isn't running, a4sx now tells you clearly that it can't be reached and needs to be started again.
- **Clearer folder-permission notices:** one-time notices about folder permissions now use the same wording across the command line and the app.

**How to update**
- If you still have 1.0.7 or older, please also read [the notes for 1.1.0](https://github.com/crossvault/a4sx-cli/releases/tag/v1.1.0): they say what else has changed and what can happen while some of your cells are still on the old version.
- Run `a4sx update`, then restart your cells. A running cell keeps the old version until you restart it.
- To restart a chat you've attached, run `a4sx mesh cell stop <cell name>`, close the chat, open it again and attach the cell there with `a4sx cell attach --as <cell name>`.
- When you can, update your other computers and the desktop app too, and ask the people you share a mesh with to do the same.
- To go back, run `a4sx update --version 1.1.0 --allow-downgrade`. New settings for single cells can get lost then.

**Good to know**
- Right after a quick restart, a cell's first messages can take about a minute.
- On Windows, `a4sx mesh cell stop` still ends the connection of a chat you've attached at once, without sending waiting messages first. The chat itself stays open.
- A Claude Code cell that starts with permission prompts skipped takes mesh messages without asking you. `a4sx mesh cell auto-allow <cell name> off` turns that off, but Claude Code may still take some. To keep them out, add `"crossSessionInbound": "hold"` to your own Claude Code settings.
- On Windows, if more than 16 messages reach the same cell at the same moment, some can still get lost, and the sender may not be told.
- On Windows, if your user name has letters such as ä, ö or ü, please use the a4sx Mesh app for now. Installing the command line with PowerShell doesn't work there yet.
- After a crash or a power failure, a message can still get lost. It can also arrive twice, because a4sx sends unconfirmed messages again.
- This isn't a complete list. Some known issues of 1.1.0 are still there too.

## [1.1.0] — 2026-12-31

Stopping and restarting cells works more smoothly, and a4sx needs much less memory on Windows.

**What's new**
- **Stopping a cell:** if messages are still waiting, a4sx now sends what it can first. It tells the cell about the rest, at the latest when the cell starts again. Before, they could get lost without a word.
- **Dropped connections:** if a connection drops before the other cell has confirmed your message, a4sx now sends it once more as soon as the connection is back. If that takes too long, your cell is told, as before.
- **Less memory on Windows:** for each cell that yours can write to, a4sx now needs about 18 MB instead of about 121 MB.
- **Clearer answers:** a4sx's own tool for sending messages now tells your agent what is known: not confirmed yet, waiting, or not sent and why. In a chat you've attached with `a4sx cell attach`, it can also say "delivered". "Not confirmed yet" isn't an error.
- **Long Claude Code chats:** when Claude Code shortens a chat you've attached, messages now keep arriving.
- **Codex, Grok and Antigravity:** `a4sx launch` now starts these cells without `A4SX_EXPERIMENTAL`: Codex and Grok on Linux and macOS, Antigravity on Linux. They run with reduced isolation, like every cell today.
- **Saving conversations:** if an upload to your library doesn't work right now, a4sx tries again for up to 14 days, while a cell from `a4sx launch` is running.

**How to update**
- With 1.1.0, fewer messages get lost when you stop or restart a cell. Please update soon: run `a4sx update`, then restart your cells. A running cell keeps the old version until you restart it.
- Do this while your cells are quiet: messages that are still waiting or just being sent when you stop a cell on 1.0.7 can get lost.
- To restart a chat you've attached, run `a4sx mesh cell stop <cell name>`, close the chat, open it again and attach the cell there with `a4sx cell attach --as <cell name>`.
- When you can, update your other computers and the desktop app too, and ask the people you share a mesh with to do the same.
- To go back, run `a4sx update --version 1.0.7 --allow-downgrade`. New settings for single cells can get lost then.

**Good to know**
- Until both sides have 1.1.0, a cell on 1.0.7 that has just started sometimes can't send its first messages; a4sx then says "not sent". On the Free plan, with more than about six cells that reach each other only through our server, this can happen often. With 1.1.0 on both sides, such a message waits for a free connection instead, usually for less than a minute. A message to a cell on 1.0.7 can also arrive twice when that cell restarts.
- On Windows, `a4sx mesh cell stop` still ends the connection of a chat you've attached at once, without sending waiting messages first. The chat itself stays open.
- On Windows, if more than 16 messages go from one computer to the same cell at the same moment, some can get lost, and the sender may not see an error.
- A Claude Code cell that starts with permission prompts skipped takes mesh messages without asking you. `a4sx mesh cell auto-allow <cell name> off` turns that off, but Claude Code may still take some. To keep them out, add `"crossSessionInbound": "hold"` to your own Claude Code settings.
- After a crash or a power failure, a message can still get lost. It can also arrive twice, because a4sx now sends unconfirmed messages again.
- This isn't a complete list. Some known issues of 1.0.7 are still there too.

## [1.0.7] — 2026-12-29

- On Linux and macOS: if you haven't restarted your cells since you updated to 1.0.3, restart them before you install this version. Otherwise a running cell can stop.
- This version also repairs security points. It also changes a default, see Security. Please update with `a4sx update`, and then restart all your cells. Until you do, messages between restarted cells and older ones can be refused.
- **Changed default, please read:** a cell may now change the settings in its project's `.claude` folder (permission rules, sandbox exceptions and hooks), and a4sx's own settings (`config.json` and `profiles.json`). Hooks run outside the sandbox with your rights, so they can reach keys and other cells' files. a4sx's settings apply to all cells on this computer, including which program starts and where a saved model key is sent. Until now, a4sx blocked such changes. To keep blocking them, run `a4sx config set self_guard on` right after the update, before you restart your cells. For one cell, use `a4sx mesh cell self-guard <name> on`.
- If a cell on this computer and a cell reached through the mesh have the same name, messages now keep going to the one on this computer.
- If you start from a saved session that another author made, a4sx now takes over only the conversation.
- **OpenCode on Windows:** OpenCode cells can now send messages to other cells; before, they couldn't.
- A running cell stays connected when you sign in or save a key on the same computer. Before, it could lose its mesh or stop.
- An update no longer deletes a version of a4sx that a running program still uses.
- If a message you sent has to wait or isn't delivered, Claude is now told so in a chat you've attached with `a4sx cell attach`.
- Known issues and what to do about them are in the release notes of a4sx CLI 1.0.7 on GitHub

## [1.0.3] — 2026-12-24

- Fixed (cli): a4sx CLI 1.0.3 repairs several security points. Please update and start your cells again afterwards
- Fixed (cli): a4sx no longer blocks shell commands by certain words inside a Claude Code cell
- New (cli): a cell that takes messages without asking you no longer gets an extra question from a4sx before it writes outside its folder
- New (cli): a4sx no longer checks an Antigravity agent's tool calls, and removes the check it had installed; Antigravity's own permission settings decide
- New (cli): known issues and what to do about them are in the release notes of a4sx CLI 1.0.3 on GitHub

## [1.0.2] — 2026-12-22

Security: a block set with `a4sx mesh deny` didn't hold in every case, for example between two cells on the same computer in the same mesh. Version 1.0.2 fixes this. Please update. If a blocked cell moves to another computer, set the block again. To keep a cell or person out for good, use the mesh's access rules.

- Fixed (cli): a4sx keeps a block you set on your own computer, for messages in and out, in every mesh
- Fixed (cli): a4sx's own settings folder is now private to your user account
- Fixed (cli): the Linux program uses only the libraries it comes with, and a cell says why it isn't in its mesh
- Fixed (cli): a message from Claude Desktop or Antigravity is no longer sent twice when the answer is slow

## [1.0.1] — 2026-12-22

- Fixed (cli): removing a cell on Windows with `a4sx cell undeploy` now also revokes its key, and reports an error when it can't confirm that
- Fixed (cli): when several revocation lists arrive at once, an older one can no longer replace a newer one

## [1.0.0] — 2026-12-20

First Generally Available (`1.0.0`) release of the `a4sx` CLI.

### Added & Stabilized (GA)
- **CLI `1.0` stability contract (`specs-cli-v1.0.md`):** Locks the `1.x` SemVer promise across GA commands, `--json` (`"v": 1`) additive-only schemas and error envelopes, exit codes (`0`, `1`, `2`, `3`), local config/state layouts, and `A4SX_*` environment variables.
- **`mesh` and `cell` commands graduate to GA:** Core mesh lifecycle, pairing, flow/policy management, delivery inspection, and cell attach/diagnostics are now covered by `1.x` SemVer guarantees.
- **Distribution matrix:** Ships the Python 3 script distribution, signed ready-to-run PyInstaller binaries for `macos-arm64` and `linux-x64` via `https://session-exchange.com/install.sh`, and native Windows support via `https://session-exchange.com/install.ps1` (Python 3.10+).
- **Explicit experimental boundary:** `browser`, `agent-host`, `host`, and internal `orchestrate`/`host-status` commands are clearly labeled experimental/internal in help output and remain outside `1.x` SemVer.

### Security
- **Signed-only manual self-update (`RELEASE_SIG_REQUIRED = True`):** `a4sx update` now strictly requires valid detached RS256 signatures over `a4sx-cli-release.json` (`a4sx-cli-release/v1\n`) and `a4sx-cli-binaries.json` (`a4sx-cli-binaries/v1\n`) signed by pinned release keys, bringing manual updates to full parity with auto-update. Unsigned or tampered manifests are refused without modifying the installed CLI.

### Changed & Deprecated
- **`AGENT_MDX_*` environment variable fallback:** Continues to work when the corresponding `A4SX_*` variable is unset, and now emits a one-line deprecation warning on `stderr` when used (suppressed with `--json` or `A4SX_HINTS=0`). Legacy `$AGENT_MDX_BASE` references have been removed from `login --help`.
- **`amdx` command alias:** Continues to be installed alongside `a4sx` for backward compatibility, with primary documentation now centered on `a4sx`.

### Removed
- Removed deprecated/hidden legacy flags:
  - `a4sx mesh list --island` (use `a4sx mesh flows`)
  - Bare `a4sx mesh peers` without `<mesh>`, and hidden `--island` / `--registry` flags (use `a4sx mesh flows --running`)
  - Ignored legacy `a4sx push` flags `--tag`, `--id`, and `--desc`

### Migrating from `0.59.x`
- **No action needed for standard installs:** Run `a4sx update` (or re-run the installer) to move from `0.59.x` to `1.0.0`. Existing sessions, config in `~/.config/a4sx/`, and cell state in `$XDG_STATE_HOME/a4sx` (Windows: `%LOCALAPPDATA%\a4sx`) remain compatible.
- **Self-hosted / custom `--base` users:** Because `a4sx update` is now signed-only, custom servers must serve signed official release manifests (or update via the installer script).
- **Scripts & automation:** Replace any remaining `AGENT_MDX_*` variables with `A4SX_*`, replace `amdx` invocations with `a4sx`, and update any scripts that passed the removed legacy `mesh list --island`, bare `mesh peers`, or `push --tag`/`--id`/`--desc` flags.
