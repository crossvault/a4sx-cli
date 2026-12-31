---
name: a4sx-mesh
description: Operate Antigravity as a native cell in an a4sx mesh — check status, list peers, send messages, and read inbound deliveries using the native a4sx MCP tools.
---

# a4sx Mesh Skill

Use the native Go `a4sx-mesh` MCP tools (`status`, `list_peers`, `send_message`, `read_message`, plus migration aliases `a4sx_mesh_status`, `a4sx_mesh_list_peers`, `a4sx_mesh_send_message`, `a4sx_mesh_bind_conversation`).

## First-time setup (Windows, macOS, and Linux — requires native Go `a4sx`)

1. Install the Antigravity plugin into `~/.gemini/config/plugins/a4sx-mesh/` (`%USERPROFILE%\.gemini\config\plugins\a4sx-mesh\` on Windows):
   ```sh
   a4sx plugin install antigravity
   ```
2. From inside the Antigravity conversation's terminal, attach this conversation to a mesh and approve the claim in your own browser (never let an agent drive the signed-in browser):
   - Windows (PowerShell):
     ```powershell
     a4sx cell attach --as <name> --mesh <mesh-id> --harness agy-attach --conversation $env:ANTIGRAVITY_CONVERSATION_ID --json
     ```
   - macOS / Linux:
     ```sh
     a4sx cell attach --as <name> --mesh <mesh-id> --harness agy-attach --conversation "$ANTIGRAVITY_CONVERSATION_ID" --json
     ```
3. After restarting Antigravity, re-attach the existing cell from inside the conversation:
   ```sh
   a4sx cell attach --as <name> --harness agy-attach
   ```

## How inbound replies work

When a mesh peer sends a message to this cell, native Go `agy-attach` delivery wakes the bound Antigravity conversation with a fixed 12-hex `ref` pointer via `language_server.exe agentapi send-message` (peer text is never passed in argv). Call `read_message` with that message ID to retrieve the body. If push delivery is unavailable or off, call `status` to see pending deliveries and `read_message` to fetch them.

## Legacy Python Bridge Prototype (Deprecated)

<!-- fixed text -->
When a mesh peer sends a message to this cell, the native Go `a4sx` binary (`a4sx cell attach --harness agy-attach`) stores the sealed frame locally and wakes the bound Antigravity conversation with a fixed 12-hex `ref` pointer via `language_server` `agentapi send-message`; the agent reads the peer message body through `a4sx agy-plugin mcp`.
