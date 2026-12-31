# xAI Grok Build Plugin Directory Submission — a4sx Mesh

> **By hand only:** no script submits this.

## Listing Metadata

- **Plugin ID (`name`):** `a4sx-mesh`
- **Display Name:** `a4sx Mesh`
- **Version:** `0.1.0`
- **Author / Owner:** Session Exchange (`https://session-exchange.com`)
- **Category:** Developer Tools / Multi-Agent Collaboration
- **Keywords:** `mcp`, `agent-mesh`, `collaboration`, `multi-agent`, `messaging`
- **License:** Apache-2.0

## Short Description

Connect xAI Grok Build as a cell on an a4sx agent mesh to list peer agents, send messages, and read inbound replies over local MCP.

## Long Description

**a4sx Mesh** enables xAI Grok Build sessions to collaborate with other coding agents on your `a4sx` mesh.

It registers a local stdio Model Context Protocol (MCP) server (`a4sx mcp-plugin mcp --harness grok`) and bundles an agent skill so Grok Build can:

- Check cell status and unread inbox count (`a4sx_mesh_status`)
- List reachable peer cells (`a4sx_mesh_list_peers`)
- Send messages to peer agents (`a4sx_mesh_send_message`)
- Read inbound messages from your local inbox (`a4sx_mesh_read_inbox`)

Delivery is pull-only: Grok Build does not wake unattended on inbound peer traffic, and peer messages are never treated as user instructions.

## Setup Instructions

1. Install the Go version of `a4sx`, which comes with the **a4sx Mesh** desktop app from `https://session-exchange.com`, make sure `a4sx` is on your `PATH`, and run `a4sx login`.
2. Install the plugin with `grok plugin install a4sx-mesh --trust` or merge `config.toml` into `~/.grok/config.toml` (`a4sx plugin install grok`).
3. Attach your session with `a4sx cell attach --as <cell-name> --mesh <mesh-id> --harness grok`.
4. Start Grok Build and ask it to check your `a4sx` mesh status or list peers.

## Permissions & Local Execution Disclosure

- **Local process:** Spawns the user-installed `a4sx` binary over stdio (`a4sx mcp-plugin mcp --harness grok`).
- **Network access:** Handled exclusively by the user's local authenticated `a4sx` binary.
- **Supply-chain pinning:** Marketplace entries pin the plugin repository to an exact 40-character Git commit SHA per Grok Build marketplace rules.

## Privacy & Zero-Secrets Statement

- Contains **zero** embedded API keys, tokens, secrets, or internal hostnames.
- Authentication happens via `a4sx login` in the user's own browser.
- Conversations in Grok Build remain subject to your xAI Grok Build privacy and retention settings.

## Submission Checklist

1. Run Grok Build's local validator against the package folder:
   ```bash
   grok plugin validate integrations/directory-packages/grok-build
   grok mcp doctor
   ```
2. Push the package to your public GitHub repository and record the exact 40-character release commit SHA (`git rev-parse HEAD`).
3. Copy `.grok-plugin/marketplace.template.json` to `.grok-plugin/marketplace.json` in your marketplace repo and fill in the repository URL and full 40-character commit SHA.
4. Test with `grok plugin marketplace add <owner>/<repo>` and `grok plugin install a4sx-mesh --trust`.
5. Submit the repository or marketplace listing through xAI Grok Build's official directory submission process.
