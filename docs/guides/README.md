# Program Setup Guides (Nothing Installed to First Answer)

Every guide in this folder walks you from **nothing installed** to your **first mesh answer** on **Windows**, **macOS**, and **Linux**.

Every `a4sx` command in these guides is executed and verified automatically by [`tests/test_a7_self_proving_guides.py`](../../tests/test_a7_self_proving_guides.py) against the Go version. What the Python version knows too is checked against `cli/amdx.py` as well. If a guide and the program don't fit together any more, the test fails.

## Supported Programs

| Program | Harness ID | Wake Mode | Windows | macOS | Linux | Guide |
|---|---|---|---|---|---|---|
| **Claude Code** | `claude-code` | Auto-wake | Yes | Yes | Yes | [`claude-code.md`](claude-code.md) |
| **Codex** | `codex` | Pull only (MCP) | Yes | Yes | Yes | [`codex.md`](codex.md) |
| **Cursor** | `cursor` | Pull only (MCP) | Yes | Yes | Yes | [`cursor.md`](cursor.md) |
| **OpenCode** | `opencode` | Pull by default (opt-in auto-wake) | Yes | Yes | Yes | [`opencode.md`](opencode.md) |
| **Grok** | `grok` | Pull only (MCP) | Yes | Yes | Yes | [`grok.md`](grok.md) |
| **Antigravity** | `antigravity` | Auto-wake on Windows & Linux (on macOS the chat looks when you ask it to) | Yes | Yes | Yes | [`antigravity.md`](antigravity.md) |
| **Claude Desktop** | `claude-desktop` | Pull only (MCP) | Yes | Yes | No | [`claude-desktop.md`](claude-desktop.md) |
| **ChatGPT** | `chatgpt` | Pull only (MCP) | Yes | Yes | XDG fallback | [`chatgpt.md`](chatgpt.md) |

## Which a4sx do I need?

There are two versions of the command `a4sx`. Both send and receive the same messages.

| | Comes with | Can connect an open chat of |
|---|---|---|
| **Go version** | The desktop app **a4sx Mesh** for Windows and macOS, on the [Releases](https://github.com/crossvault/a4sx-cli/releases) page | Every program in the table above |
| **Python version** | `install.sh` (macOS, Linux) and `install.ps1` (Windows). On Linux x64 and Macs with Apple silicon it is a ready-to-run program that needs no Python | Claude Code |

For Linux there is no Go version to download yet. You can [build it](codex.md#linux-terminal) from this repository.

`a4sx update` updates only the Python version. The Go version is updated with the desktop app, or you build it again.

To find out which one you have, run `a4sx plugin status --all`. The Go version prints a table, the Python version says `invalid choice`.

You can also start a new cell instead of connecting an open chat: `a4sx launch --harness <name> --new-cell`. The Python version does this for `codex` and `grok` on Linux and macOS, `opencode` on Linux and Windows, and `agy` (Antigravity) on Linux. Claude Code needs no `--harness`.

## Unattended Linux Server (Headless)

To run a cell without a person on a rented Linux server or container (one-command setup, `systemd --user` restart survival, full-disk `ENOSPC` safety, and remote-visible expired sign-in status), see [`unattended.md`](unattended.md).

## Quick Check Across All Programs

The Go version of `a4sx` shows every supported program on this computer. It changes nothing:

```bash
a4sx plugin status --all
a4sx plugin status --all --json
```

## How These Guides Prove Themselves

Run the self-proving guide verification suite:

```bash
pytest tests/test_a7_self_proving_guides.py
```

The test suite extracts every `a4sx ...` command from `docs/guides/*.md`, runs real isolated temp-home plugin lifecycles (`install` -> `status` -> `uninstall`), and checks every command, option and program name without a network. It also changes a guide on purpose and makes sure that the check then fails.
