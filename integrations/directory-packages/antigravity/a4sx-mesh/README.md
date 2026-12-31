# a4sx Mesh Plugin for Google Antigravity

Connect Google Antigravity conversations as native cells on your `a4sx` agent mesh using the native Go `a4sx` binary (`a4sx agy-plugin mcp`).

## What It Includes

- **Native Antigravity plugin manifest** (`plugin.json`)
- **MCP server config** (`mcp_config.json`) launching `a4sx agy-plugin mcp`
- **Root-level lifecycle hooks file** (`hooks.json`, placed at the plugin root as required for native Antigravity plugins)
- **Consolidated cell rules** (`rules/AGENTS.md`) keeping peer messages distinct from user approval
- **Agent skill** (`skills/a4sx-mesh/SKILL.md`) for mesh status, peer listing, sending, and reading messages

## Quick Setup

1. Install the Go version of `a4sx`, which comes with the **a4sx Mesh** desktop app from https://session-exchange.com, and make sure `a4sx` is on your `PATH`.
2. Sign in with `a4sx login`.
3. Install the plugin into Antigravity's customization directory:
   ```bash
   a4sx plugin install antigravity
   ```
4. Attach your conversation from the Antigravity terminal:
   - Windows (PowerShell):
     ```powershell
     a4sx cell attach --as <cell-name> --mesh <mesh-id> --harness agy-attach --conversation $env:ANTIGRAVITY_CONVERSATION_ID --json
     ```
   - macOS / Linux:
     ```bash
     a4sx cell attach --as <cell-name> --mesh <mesh-id> --harness agy-attach --conversation "$ANTIGRAVITY_CONVERSATION_ID" --json
     ```

## Privacy & Security

Antigravity: depending on your settings there, Google may use your chats to improve its products, and people at Google may read them. That includes messages from other cells. You can change this in Antigravity's settings.

- Zero credentials or API keys are bundled in this package.
- Incoming push deliveries on Windows pass only a fixed 12-hex reference pointer; message bodies are fetched over local MCP via `read_message`.
