# Maker Plugin Directory Packages

Self-contained, directory-ready `a4sx-mesh` plugin packages formatted for each
maker's official plugin/extension directory specification.

> Nothing here is submitted to a directory automatically. Each folder has a `SUBMISSION.md`
> with the text for the listing and the steps to submit it by hand.

| Maker | Package Directory | Official Manifest / Config | MCP Server Command |
|---|---|---|---|
| **OpenAI Codex** | [`codex/`](codex/) | `.codex-plugin/plugin.json`, `.agents/plugins/marketplace.json`, `.mcp.json`, `config.toml` | `a4sx mcp-plugin mcp --harness codex` |
| **OpenCode** | [`opencode/`](opencode/) | `package.json`, `index.js`, `opencode.json` (`mcp.servers`) | `["a4sx", "mcp-plugin", "mcp", "--harness", "opencode"]` |
| **Cursor** | [`cursor/`](cursor/) | `.cursor-plugin/plugin.json`, `mcp.json`, `rules/a4sx-mesh.mdc` | `a4sx mcp-plugin mcp --harness cursor` |
| **xAI Grok Build** | [`grok-build/`](grok-build/) | `.grok-plugin/plugin.json`, `.grok-plugin/marketplace.template.json`, `.mcp.json`, `config.toml` | `a4sx mcp-plugin mcp --harness grok` |
| **Google Antigravity** | [`antigravity/`](antigravity/) | `a4sx-mesh/plugin.json`, `mcp_config.json`, `hooks.json`, `rules/AGENTS.md` | `a4sx agy-plugin mcp` |
