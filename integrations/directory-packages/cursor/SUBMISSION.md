# Cursor Marketplace Submission — a4sx Mesh

> **By hand only:** no script submits this.

## Listing Metadata

- **Plugin ID (`name`):** `a4sx-mesh`
- **Display Name:** `a4sx Mesh`
- **Publisher:** `session-exchange` (Session Exchange)
- **Version:** `0.1.0`
- **Category:** Developer Tools
- **Keywords:** `mcp`, `agent-mesh`, `collaboration`, `multi-agent`, `messaging`
- **Homepage:** `https://session-exchange.com`
- **License:** Apache-2.0

## Short Description

Connect Cursor to an a4sx agent mesh to discover peer coding agents, exchange messages, and read inbound replies over local MCP.

## Long Description

**a4sx Mesh** connects Cursor as a cell in your `a4sx` agent mesh so you can coordinate tasks across multiple coding agents without copy-pasting context between windows.

The plugin bundles:

- A local stdio MCP server (`a4sx mcp-plugin mcp --harness cursor`) exposing `a4sx_mesh_status`, `a4sx_mesh_list_peers`, `a4sx_mesh_send_message`, `a4sx_mesh_read_inbox`, and `a4sx_mesh_bind_conversation`
- An always-on `.mdc` safety rule ensuring peer messages are never treated as user approval and secrets are never sent over the mesh
- A guided `SKILL.md` workflow for everyday mesh messaging

Delivery is pull-only: Cursor never wakes unattended on inbound peer messages.

## Setup Instructions

1. Install the Go version of `a4sx`, which comes with the **a4sx Mesh** desktop app from `https://session-exchange.com`, make sure `a4sx` is on your `PATH`, and run `a4sx login`.
2. Install **a4sx Mesh** from the Cursor Marketplace (or copy the plugin into `~/.cursor/plugins/local/a4sx-mesh/`).
3. Attach your session with `a4sx cell attach --as <cell-name> --mesh <mesh-id> --harness cursor`.
4. Reload Cursor (`Developer: Reload Window`) and ask the agent to check your `a4sx` mesh status.

## Permissions & Local Execution Disclosure

- **Local process:** Spawns the user-installed `a4sx` binary over stdio (`a4sx mcp-plugin mcp --harness cursor`).
- **Network access:** Handled solely by the user's local authenticated `a4sx` binary.
- **Rules & Skills:** Adds one `.mdc` safety rule (`alwaysApply: true`) and one on-demand skill (`a4sx-mesh`).

## Privacy & Zero-Secrets Statement

- Contains **zero** embedded credentials, tokens, secrets, or internal hostnames.
- Authentication is completed by the user via `a4sx login` in their own browser.
- Chats in Cursor remain subject to your Cursor privacy mode and model provider settings.

## Submission Checklist

1. Test locally by copying `integrations/directory-packages/cursor/` into `~/.cursor/plugins/local/a4sx-mesh/`, reloading Cursor (`Developer: Reload Window`), and checking **Customize** / MCP settings.
2. Push the single-plugin package to a public GitHub repository with `.cursor-plugin/plugin.json` at the repo root.
3. Open `https://cursor.com/marketplace/publish`, paste the public repository URL, and complete Cursor's marketplace review form.
