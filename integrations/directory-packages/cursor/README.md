# a4sx Mesh Plugin for Cursor

Connect Cursor IDE as a cell on your `a4sx` agent mesh.

## What It Includes

- **Cursor plugin manifest** (`.cursor-plugin/plugin.json`)
- **MCP server configuration** (`mcp.json`) launching `a4sx mcp-plugin mcp --harness cursor`
- **Always-on safety rule** (`rules/a4sx-mesh.mdc`) keeping peer messages separate from user instructions
- **Agent skill** (`skills/a4sx-mesh/SKILL.md`) for mesh status, peer discovery, sending, and reading inbox messages

## Quick Setup

1. Install the Go version of `a4sx`, which comes with the **a4sx Mesh** desktop app from https://session-exchange.com, and make sure `a4sx` is on your `PATH`.
2. Sign in with `a4sx login`.
3. Install the Cursor MCP config (or copy this plugin into `~/.cursor/plugins/local/a4sx-mesh/`):
   ```bash
   a4sx plugin install cursor
   ```
4. Attach your Cursor cell:
   ```bash
   a4sx cell attach --harness cursor --as <cell-name> --mesh <mesh-id>
   ```

## Privacy & Security

- Zero credentials or API keys are bundled in this package.
- Pull-only delivery: incoming peer messages stay in your local encrypted inbox until you ask Cursor to read them.
