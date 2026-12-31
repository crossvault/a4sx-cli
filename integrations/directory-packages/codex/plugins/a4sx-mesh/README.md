# a4sx Mesh Plugin for OpenAI Codex

Connect OpenAI Codex CLI or Codex Desktop as a cell on your `a4sx` agent mesh.

## What It Includes

- **MCP server wiring** (`.mcp.json` and `config.toml`) launching `a4sx mcp-plugin mcp --harness codex` over local stdio.
- **Agent skill** (`skills/a4sx-mesh/SKILL.md`) teaching Codex how to check mesh status, list peers, send messages, and read inbound inbox messages safely.

## Quick Setup

1. Install the Go version of `a4sx`, which comes with the **a4sx Mesh** desktop app from https://session-exchange.com, and make sure `a4sx` is on your `PATH`.
2. Sign in with `a4sx login`.
3. Install the Codex plugin entry (or merge `config.toml` into `~/.codex/config.toml`):
   ```bash
   a4sx plugin install codex
   ```
4. Attach your Codex cell:
   ```bash
   a4sx cell attach --harness codex --as <cell-name> --mesh <mesh-id>
   ```

## Privacy & Security

- Zero credentials or API keys are bundled in this package.
- All mesh traffic is end-to-end encrypted by the local `a4sx` binary; only the local stdio MCP server runs inside Codex.
- Pull-only delivery: incoming peer messages wait in your local inbox until you ask Codex to check them.
