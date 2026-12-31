# `tools/fake_model_server` (B1 — Stand-in Model Server)

A small, zero-external-dependency Python 3 (stdlib-only) stand-in model server that binds strictly to `127.0.0.1` and speaks the official APIs of **OpenAI**, **Anthropic**, and **xAI** — in both **non-streaming JSON** and **SSE streaming** modes — with deterministic sentences and real `a4sx` MCP tool calls.

With it, the **real** `claude-code`, `codex`, `opencode`, and `grok` binaries run in an isolated throwaway home without any user sign-in, using only each program's official documented environment variables and config files. No modified binaries, no tricks.

## Supported Endpoints

| API / Dialect | Endpoint | Streaming SSE | Notes |
|---|---|---|---|
| OpenAI Chat Completions | `POST /v1/chat/completions` | Yes | Used by OpenCode & OpenAI-compat clients |
| OpenAI Responses API | `POST /v1/responses` | Yes | Used by Codex (`wire_api = "responses"`) |
| Anthropic Messages API | `POST /v1/messages` | Yes | Used by Claude Code (`ANTHROPIC_BASE_URL`) |
| Anthropic Token Count | `POST /v1/messages/count_tokens` | N/A | Returns deterministic `{"input_tokens": 32}` |
| xAI Chat & Responses | `POST /xai/v1/chat/completions`, `POST /xai/v1/responses` | Yes | Used by Grok Build (`$GROK_HOME/config.toml` `[model.fake-model]`) |
| Models List | `GET /v1/models`, `GET /xai/v1/models` | N/A | Lists stand-in models |
| Health / Stats / Reset | `GET /health`, `GET /_stats`, `POST /_reset` | N/A | Request counts, dialect breakdown, emitted tool calls |

## Deterministic `a4sx` Tool-Call Loop

When no `--script` overrides a turn, the server inspects the prompt and declared `tools` list (matching both bare names like `send_message`, `a4sx_mesh_send_message`, and MCP-prefixed names like `mcp__a4sx_mesh__send_message`):

1. Prompt contains a pointer (`msg_id=...` / `ref=...`) and `read_message` is declared -> emits a real tool call to `read_message`.
2. Prompt mentions `"new message"` / `"inbox"` / `"a4sx.peer_message"` and `read_inbox` is declared -> emits a real tool call to `read_inbox`.
3. Tool result contains a peer message from `<peer>` and `send_message` is declared -> emits a real tool call to `send_message` with `{"to": "<peer>", "text": "ACK: <body summary>"}`.
4. Tool result for `send_message` succeeds -> returns the final fixed assistant sentence `"Done."`.

When direct MCP tools are absent and deferred meta-tools (`search_tool` / `use_tool`, as in Grok Build `1.0.104`) are declared, the server runs the same loop through `search_tool` -> `use_tool({tool_name: "a4sx_mesh__read_inbox", tool_input: {}})` -> `use_tool({tool_name: "a4sx_mesh__send_message", tool_input: {...}})` -> `"Done."`.

## Standalone Server Usage

```bash
# Linux / macOS / Windows (ephemeral port on 127.0.0.1, prints {"url": ..., "port": ...})
python3 tools/fake_model_server/server.py --port 0

# With a custom JSON scenario script
python3 tools/fake_model_server/server.py --port 0 --script my_scenario.json
```

## One-Command Launcher (`run_with_cell.py`)

Starts the stand-in model server, a local mock `a4sx` cell relay, and an isolated throwaway home with official config for the chosen program:

```bash
# Dry-run (prints full JSON launch plan, verifies loopback servers, cleans up)
python3 tools/fake_model_server/run_with_cell.py --program claude-code --dry-run
python3 tools/fake_model_server/run_with_cell.py --program codex --dry-run
python3 tools/fake_model_server/run_with_cell.py --program opencode --dry-run
python3 tools/fake_model_server/run_with_cell.py --program grok --dry-run

# Live one-shot run against a real installed binary (Linux or Windows)
python3 tools/fake_model_server/run_with_cell.py --program claude-code --prompt "Check new messages"
python3 tools/fake_model_server/run_with_cell.py --program codex --prompt "Check new messages"
python3 tools/fake_model_server/run_with_cell.py --program opencode --prompt "Check new messages"
python3 tools/fake_model_server/run_with_cell.py --program grok --prompt "Check new messages"
```
