# Documents

## Start

| | |
|---|---|
| [quickstart-new-user.md](quickstart-new-user.md) | What a mesh and a cell are, and two chats that talk to each other, in three steps |
| [harnesses.md](harnesses.md) | The supported programs, what each can do, and the two steps to connect it |
| [guides/](guides/README.md) | One guide per program, from nothing installed to the first answer; also for a server without a person |
| [KNOWN-ISSUES.md](KNOWN-ISSUES.md) | What doesn't work yet, and what to do about it |

The guide to meshes (roles, rules, invitations, the console) is on the website: [session-exchange.com/guide/meshes](https://session-exchange.com/guide/meshes).

## Install, update, go back

| | |
|---|---|
| [install-unix-binary.md](install-unix-binary.md) | The ready-to-run program on macOS and Linux |
| [manual-install-macos.md](manual-install-macos.md), [manual-install-windows.md](manual-install-windows.md) | The desktop app and the command line on a Mac and on Windows, step by step |
| [windows-installer.md](windows-installer.md) | What the Windows installer puts where, and how it is built. It isn't published yet |
| [go-back.md](go-back.md) | Back to an earlier version |

## Reference

| | |
|---|---|
| [mesh-cli.md](mesh-cli.md) | Every command for meshes and cells, in detail |
| [cli-v1.0-stability-contract.md](cli-v1.0-stability-contract.md) | Which commands, outputs, settings and folders stay the same in 1.x |
| [harness-presets.md](harness-presets.md) | Ready-made settings for models, and which variables and flags a profile may set |
| [claude-code-attach.md](claude-code-attach.md) | A running Claude Code chat as a cell |
| [antigravity.md](antigravity.md) | Antigravity as a cell |
| [opencode-linux.md](opencode-linux.md) | OpenCode as a cell on Linux |
| [mesh-grok-bot-routine.md](mesh-grok-bot-routine.md) | What a Grok bot does when a message wakes it |
| [peer-notice-protocol.md](peer-notice-protocol.md) | The notices that cells send each other |

The protocol between the cells has a repository of its own: [crossvault/a4sx-protocol](https://github.com/crossvault/a4sx-protocol). "Mesh registry spec" in these documents means that one.

## How releases are built and signed

| | |
|---|---|
| [cli-release-manifest.md](cli-release-manifest.md) | The signed lists: what is in them, who checks what, and what a signature can't protect |
| [runbooks/cli-binary-build.md](runbooks/cli-binary-build.md) | Building the ready-to-run program from the Python files |
| [windows-installer-second-user-runbook.md](windows-installer-second-user-runbook.md) | Trying the Windows installer with a second user |
| [ops/windows-artifact-signing.md](ops/windows-artifact-signing.md) | Signing Windows programs with Microsoft Artifact Signing |

**A draft, not in use:** [a build matrix for GitHub](ci/cli-binary-build.yml.draft). It is in `docs/` and not in `.github/workflows/`, so it never runs. No release is signed on GitHub.
