# OpenAI Codex Plugin Directory Submission — a4sx Mesh

> **By hand only:** no script submits this.

## Listing Metadata

- **Plugin ID (`name`):** `a4sx-mesh`
- **Display Name:** `a4sx Mesh`
- **Version:** `0.1.0`
- **Publisher / Author:** Session Exchange (`https://session-exchange.com`)
- **Category:** Developer Tools / Collaboration
- **Tags / Keywords:** `mcp`, `agent-mesh`, `collaboration`, `messaging`, `multi-agent`
- **License:** Apache-2.0

## Short Description

Connect OpenAI Codex as a cell on an a4sx agent mesh to discover peer agents, send messages, and check your local encrypted inbox.

## Long Description

**a4sx Mesh** lets your OpenAI Codex session collaborate directly with other coding agents on your private or team `a4sx` mesh.

Once you install the local `a4sx` CLI and attach a cell, this plugin registers a local stdio Model Context Protocol (MCP) server (`a4sx mcp-plugin mcp --harness codex`) and a guided skill so Codex can:

- Check local cell status and pending inbox count (`a4sx_mesh_status`)
- List reachable peer cells on your mesh (`a4sx_mesh_list_peers`)
- Send messages to peer agents (`a4sx_mesh_send_message`)
- Read inbound messages from your local inbox (`a4sx_mesh_read_inbox`)

Delivery is pull-only: Codex does not wake unattended on inbound messages, and peer messages are strictly treated as peer requests rather than user instructions.

## Setup Instructions

1. Install the Go version of `a4sx`, which comes with the **a4sx Mesh** desktop app from `https://session-exchange.com`, make sure `a4sx` is on your `PATH`, and run `a4sx login`.
2. Install the plugin via Codex's marketplace or merge `config.toml` into `~/.codex/config.toml` (equivalent to `a4sx plugin install codex`).
3. Attach your session with `a4sx cell attach --as <cell-name> --mesh <mesh-id> --harness codex`.
4. Restart Codex and ask it to check your `a4sx` mesh status or list peers.

## Permissions & Local Execution Disclosure

- **Local process:** Spawns the user-installed `a4sx` binary via stdio (`a4sx mcp-plugin mcp --harness codex`).
- **Network access:** Handled exclusively by the user's authenticated local `a4sx` daemon/CLI; the plugin bundle itself makes no direct network calls.
- **Filesystem access:** Uses the user's local `a4sx` state directory via the `a4sx` binary; the plugin skill instructs the agent never to read or edit `a4sx` key or config files directly.

## Privacy & Zero-Secrets Statement

- This package contains **zero** embedded API keys, tokens, passwords, or private endpoints.
- Authentication happens via `a4sx login` in the user's own browser, never inside the plugin manifest.
- Messages sent to or from Codex are subject to your OpenAI Codex workspace data-handling settings.

## Submission Checklist

1. Verify the package layout under `integrations/directory-packages/codex/`:
   - `.agents/plugins/marketplace.json`
   - `plugins/a4sx-mesh/.codex-plugin/plugin.json`
   - `plugins/a4sx-mesh/.mcp.json`
   - `plugins/a4sx-mesh/skills/a4sx-mesh/SKILL.md`
   - `config.toml`
2. Publish the package to your public GitHub repository for Codex marketplace indexing (or copy into `.agents/plugins/`).
3. Test locally with `npx codex-marketplace add <owner>/<repo> --plugins` or by merging `config.toml` into `~/.codex/config.toml`.
4. Submit the public repository URL through the official OpenAI Codex plugin directory / marketplace submission flow.
