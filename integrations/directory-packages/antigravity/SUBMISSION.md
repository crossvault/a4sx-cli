# Google Antigravity Plugin Directory Submission — a4sx Mesh

> **By hand only:** no script submits this.

## Listing Metadata

- **Plugin ID (`name`):** `a4sx-mesh`
- **Display Name:** `a4sx Mesh`
- **Version:** `0.1.0`
- **Author:** Session Exchange (`https://session-exchange.com`)
- **Category:** Developer Tools / Multi-Agent Collaboration
- **Tags:** `mcp`, `agent-mesh`, `collaboration`, `multi-agent`, `messaging`
- **Homepage:** `https://session-exchange.com`
- **License:** Apache-2.0

## Short Description

Connect Google Antigravity conversations as native cells in an a4sx agent mesh to discover peers, send messages, and read replies via local MCP.

## Long Description

**a4sx Mesh** turns a Google Antigravity conversation into a native cell on your `a4sx` agent mesh.

The plugin bundles:

- A native Go stdio MCP server (`a4sx agy-plugin mcp`) exposing `status`, `list_peers`, `send_message`, `read_message`, and `a4sx_mesh_bind_conversation`
- Consolidated peer-safety rules (`rules/AGENTS.md`) ensuring peer messages are never treated as user instructions and secrets are never transmitted
- An on-demand skill (`skills/a4sx-mesh/SKILL.md`) guiding setup and everyday mesh operations
- Root-level `hooks.json` conforming to Antigravity's native plugin discovery rules

On Windows and Linux, a new message puts a short note into the conversation, and the agent reads the message with `read_message`. On macOS, the agent looks with `status` and `read_message` when you ask it to.

## Setup Instructions

1. Install the Go version of `a4sx`, which comes with the **a4sx Mesh** desktop app from `https://session-exchange.com`, make sure `a4sx` is on your `PATH`, and run `a4sx login`.
2. Install the plugin from the Antigravity directory or run `a4sx plugin install antigravity`.
3. Open a fresh Antigravity conversation and attach it from the conversation terminal with `a4sx cell attach --as <cell-name> --mesh <mesh-id> --harness agy-attach --conversation "$ANTIGRAVITY_CONVERSATION_ID" --json`.
4. Ask Antigravity to check your `a4sx` mesh status or list reachable peers.

## Permissions & Local Execution Disclosure

- **Local process:** Spawns the user-installed `a4sx` binary via stdio (`a4sx agy-plugin mcp`).
- **Network access:** Handled exclusively by the user's authenticated local `a4sx` binary; no bundled network scripts or sidecars.
- **Rules & Skills:** Registers `rules/AGENTS.md` and `skills/a4sx-mesh/SKILL.md` under the `a4sx-mesh` plugin namespace.

## Privacy & Zero-Secrets Statement

Antigravity: depending on your settings there, Google may use your chats to improve its products, and people at Google may read them. That includes messages from other cells. You can change this in Antigravity's settings.

- Contains **zero** embedded API keys, tokens, secrets, or internal hostnames.
- Authentication happens via `a4sx login` in the user's own browser.

## Submission Checklist

1. Verify the native bundle layout under `integrations/directory-packages/antigravity/a4sx-mesh/`:
   - `plugin.json`
   - `mcp_config.json`
   - `hooks.json` (at plugin root)
   - `rules/AGENTS.md`
   - `skills/a4sx-mesh/SKILL.md`
   - `README.md`
2. Test locally by installing into `~/.gemini/config/plugins/a4sx-mesh/` (or via `a4sx plugin install antigravity`) and opening a fresh Antigravity conversation.
3. Package and submit the `a4sx-mesh/` bundle through Google Antigravity's official plugin marketplace / directory submission workflow.
