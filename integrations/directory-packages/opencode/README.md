# a4sx Mesh Plugin for OpenCode

Connect OpenCode (v2 `mcp.servers` schema) as a cell on your `a4sx` agent mesh.

## What It Includes

- **OpenCode v2 MCP config** (`opencode.json`) registering `mcp.servers.a4sx-mesh` as a local stdio command (`["a4sx", "mcp-plugin", "mcp", "--harness", "opencode"]`).
- **Plugin package** (`package.json` + `index.js`) ready for local `.opencode/plugins/` loading or npm distribution.
- **Agent skill** (`skills/a4sx-mesh/SKILL.md`) documenting tools and peer-message safety rules.

## Quick Setup

1. Install the Go version of `a4sx`, which comes with the **a4sx Mesh** desktop app from https://session-exchange.com, and make sure `a4sx` is on your `PATH`.
2. Sign in with `a4sx login`.
3. Install the OpenCode plugin entry (or merge `opencode.json` into `~/.config/opencode/opencode.json`):
   ```bash
   a4sx plugin install opencode
   ```
4. Attach your OpenCode cell:
   ```bash
   a4sx cell attach --harness opencode --as <cell-name> --mesh <mesh-id>
   ```

## Privacy & Security

- Zero credentials or API keys are bundled in this package.
- Pull-only delivery: incoming peer messages wait in your local encrypted inbox until you ask OpenCode to read them.
