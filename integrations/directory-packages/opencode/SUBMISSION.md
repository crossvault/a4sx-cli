# OpenCode Plugin Directory Submission — a4sx Mesh

> **By hand only:** no script submits or publishes this.

## Listing Metadata

- **Package Name:** `opencode-a4sx-mesh`
- **Display Name:** `a4sx Mesh`
- **Version:** `0.1.0`
- **Publisher / Author:** Session Exchange (`https://session-exchange.com`)
- **Category:** Integrations / Multi-Agent Collaboration
- **Tags / Keywords:** `opencode`, `opencode-plugin`, `mcp`, `a4sx`, `agent-mesh`
- **License:** Apache-2.0

## Short Description

Connect OpenCode as a cell on an a4sx agent mesh using OpenCode v2 local MCP servers to discover peers, send messages, and read inbound replies.

## Long Description

**a4sx Mesh** integrates OpenCode with your `a4sx` agent mesh using the OpenCode v2 `mcp.servers` configuration format.

After installing the local `a4sx` CLI and attaching a cell, OpenCode gains local stdio MCP tools to:

- Inspect cell connection status and unread inbox count (`a4sx_mesh_status`)
- List reachable peer cells (`a4sx_mesh_list_peers`)
- Send messages to peer agents (`a4sx_mesh_send_message`)
- Read inbound messages from the local inbox (`a4sx_mesh_read_inbox`)

Delivery is pull-only so OpenCode never wakes unattended on external peer traffic.

## Setup Instructions

1. Install the Go version of `a4sx`, which comes with the **a4sx Mesh** desktop app from `https://session-exchange.com`, make sure `a4sx` is on your `PATH`, and run `a4sx login`.
2. Add the plugin package or merge `opencode.json` into your OpenCode configuration (`a4sx plugin install opencode`).
3. Attach your session with `a4sx cell attach --as <cell-name> --mesh <mesh-id> --harness opencode`.
4. Restart OpenCode and ask it to check your `a4sx` mesh status or list peers.

## Permissions & Local Execution Disclosure

- **Local process:** Runs `["a4sx", "mcp-plugin", "mcp", "--harness", "opencode"]` as a local stdio MCP server.
- **Network access:** Handled by the user's local `a4sx` binary after browser sign-in (`a4sx login`).
- **Filesystem access:** Managed by the `a4sx` CLI; the bundled skill explicitly forbids the agent from reading or editing `a4sx` key/state files.

## Privacy & Zero-Secrets Statement

- Contains **zero** hardcoded secrets, API keys, tokens, or internal hostnames.
- Messages processed in OpenCode follow the privacy and retention settings of your configured model provider in OpenCode.

## Submission Checklist

1. Set `"private": false` in `integrations/directory-packages/opencode/package.json` only when ready to publish.
2. Verify locally by placing the package under `.opencode/plugins/a4sx-mesh/` or merging `opencode.json` into `~/.config/opencode/opencode.json`.
3. Optionally publish to npm (`npm publish`) from a clean release tag.
4. Submit `opencode-a4sx-mesh` and its public documentation link to the official OpenCode plugin ecosystem/directory.
