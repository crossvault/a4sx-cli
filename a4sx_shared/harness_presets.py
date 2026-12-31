"""Harness preset allow-lists shared by the server and the CLI (docs/harness-presets.md; a4sx-cli split P1b).

A preset or a launch profile's `env` is remote config reaching the local environment of a harness, so what it
may set is an ALLOW-LIST, never a deny-list (the #1684 lesson). The server checks every preset and profile
against these tables when it stores them (`collector/harness_presets.py`), and the CLI checks every value it
receives against the SAME tables again, so a compromised server still cannot set anything outside them.

The CLI is a single, self-updating file and cannot import this package, so it carries a GENERATED copy of the
block between the BEGIN and END markers below; the CLI's BEGIN marker records `a4sx_shared.SHARED_VERSION` and
the sha256 of the block. Edit the tables HERE (never in cli/amdx.py), then run `python tools/sync_shared.py`;
its `--check` fails while the copies differ in bytes or behaviour. This module holds ONLY that block (it is
public a4sx-cli code): the server's validation, the in-tree registry and the server-side resolution stay in
`collector/harness_presets.py`, and the CLI's own checks and resolution stay in cli/amdx.py.

The names are the CLI's (`HARNESS_ENV_ALLOW`, `_HENV_*`): the collector binds its own names to these objects.
"""
from __future__ import annotations

# --- BEGIN SHARED HARNESS PRESETS (source: inlined into cli/amdx.py by tools/sync_shared.py) ---
import re

#: what CLAUDE_CODE_EFFORT_LEVEL takes, and what `claude --effort` takes (2.1.x: no `auto`)
_HARNESS_EFFORT = ["low", "medium", "high", "xhigh", "max", "auto"]
_HARNESS_EFFORT_FLAG = ["low", "medium", "high", "xhigh", "max"]
#: harness -> env key -> type spec. Specs: ["int", lo, hi] | ["flag"] (the value "1") | ["bool01"] ("0" / "1") |
#: ["enum", [values]] | ["model"] (a model id). Nothing that changes the endpoint, the credentials, the shell,
#: the loader or the home directory is on it (_HARNESS_FORBIDDEN_ENV is a test oracle against it).
HARNESS_ENV_ALLOW: dict = {
    "claude-code": {
        # timeouts (milliseconds)
        "API_TIMEOUT_MS": ["int", 1000, 3600000],
        "BASH_DEFAULT_TIMEOUT_MS": ["int", 1000, 3600000],
        "BASH_MAX_TIMEOUT_MS": ["int", 1000, 3600000],
        "MCP_TIMEOUT": ["int", 1000, 600000],
        "MCP_TOOL_TIMEOUT": ["int", 1000, 3600000],
        # token / size caps
        "CLAUDE_CODE_MAX_OUTPUT_TOKENS": ["int", 1, 128000],
        "MAX_THINKING_TOKENS": ["int", 0, 128000],
        "CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS": ["int", 1000, 200000],
        "MAX_MCP_OUTPUT_TOKENS": ["int", 1000, 200000],
        "BASH_MAX_OUTPUT_LENGTH": ["int", 1000, 150000],
        "CLAUDE_CODE_MAX_CONTEXT_TOKENS": ["int", 1000, 2000000],
        "CLAUDE_CODE_AUTO_COMPACT_WINDOW": ["int", 100000, 1000000],
        "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE": ["int", 1, 100],
        "CLAUDE_CODE_MAX_RETRIES": ["int", 0, 15],
        # on/off, normalised to "0" / "1": 0 drops the per-session attribution block that leads the system
        # prompt, so a local server reuses its prompt-prefix (KV) cache across sessions and side calls
        "CLAUDE_CODE_ATTRIBUTION_HEADER": ["bool01"],
        # switches (set to "1"; leave a preset's switch off with a profile null)
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": ["flag"],
        "DISABLE_NON_ESSENTIAL_MODEL_CALLS": ["flag"],
        "DISABLE_PROMPT_CACHING": ["flag"],
        "DISABLE_PROMPT_CACHING_HAIKU": ["flag"],
        "DISABLE_PROMPT_CACHING_SONNET": ["flag"],
        "DISABLE_PROMPT_CACHING_OPUS": ["flag"],
        "DISABLE_TELEMETRY": ["flag"],
        "DISABLE_ERROR_REPORTING": ["flag"],
        "DISABLE_AUTOUPDATER": ["flag"],
        "DISABLE_COST_WARNINGS": ["flag"],
        "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS": ["flag"],
        "CLAUDE_CODE_DISABLE_ADAPTIVE_THINKING": ["flag"],
        "CLAUDE_CODE_DISABLE_THINKING": ["flag"],
        "CLAUDE_CODE_DISABLE_TERMINAL_TITLE": ["flag"],
        "CLAUDE_CODE_DISABLE_1M_CONTEXT": ["flag"],
        "CLAUDE_CODE_EFFORT_LEVEL": ["enum", _HARNESS_EFFORT],
        # model aliases (the role -> env map the launcher already sets from the local config)
        "ANTHROPIC_DEFAULT_OPUS_MODEL": ["model"],
        "ANTHROPIC_DEFAULT_SONNET_MODEL": ["model"],
        "ANTHROPIC_DEFAULT_HAIKU_MODEL": ["model"],
        "ANTHROPIC_DEFAULT_FABLE_MODEL": ["model"],
        "CLAUDE_CODE_SUBAGENT_MODEL": ["model"],
    },
    # Codex reads its tuning from config.toml, not the environment: its equivalent is the `-c key=value`
    # override in HARNESS_FLAG_ALLOW. No env key is allowed (CODEX_HOME, OPENAI_* move home or endpoint).
    "codex": {},
}
#: harness -> what a PRESET may add to the harness argv. `bare`: valueless flags; `valued`: `--flag=VALUE`
#: with a typed value; `config`: Codex `-c key=value` overrides with a typed value.
HARNESS_FLAG_ALLOW: dict = {
    "claude-code": {"bare": ["--verbose"], "valued": {"--effort": ["enum", _HARNESS_EFFORT_FLAG]}, "config": {}},
    "codex": {"bare": [], "valued": {}, "config": {
        "model_reasoning_effort": ["enum", ["minimal", "low", "medium", "high", "xhigh"]],
        "model_reasoning_summary": ["enum", ["auto", "concise", "detailed", "none"]],
        "model_verbosity": ["enum", ["low", "medium", "high"]],
        "model_context_window": ["int", 1000, 2000000],
        "model_auto_compact_token_limit": ["int", 1000, 2000000],
        "tool_output_token_limit": ["int", 100, 1000000],
        "hide_agent_reasoning": ["bool"],
        "check_for_update_on_startup": ["bool"],
    }},
}
#: Never settable, whatever an allow-list says: endpoint, credentials, shell / loader hooks, home and config
#: directories. Named in refusals and used as a test oracle against HARNESS_ENV_ALLOW; the GATE is the allow-list.
_HARNESS_FORBIDDEN_ENV = re.compile(
    r"(?i)^(?:PATH|HOME|USER|SHELL|ENV|BASH_ENV|ZDOTDIR|PROMPT_COMMAND|IFS|TMPDIR|EDITOR|VISUAL|PAGER|IS_SANDBOX"
    r"|LD_\w*|DYLD_\w*|NODE_\w*|NPM_\w*|PYTHON\w*|XDG_\w*|GIT_\w*|SSL_\w*|SSH_\w*|AWS_\w*|GOOGLE_\w*"
    r"|ANTHROPIC_BASE_URL|ANTHROPIC_API_KEY|ANTHROPIC_AUTH_TOKEN|ANTHROPIC_CUSTOM_HEADERS|ANTHROPIC_MODEL"
    r"|CLAUDE_CONFIG_DIR|CLAUDE_CODE_USE_\w*|CLAUDE_CODE_SHELL\w*|CLAUDE_CODE_CLIENT_\w*|CLAUDE_CODE_API_KEY\w*"
    r"|CODEX_\w*|OPENAI_\w*|EMIT_TOKEN_FILE"
    r"|\w*_PROXY|\w*_BASE_URL|\w*_API_KEY|\w*_KEY|\w*_TOKEN|\w*_TOKEN_FILE|\w*SECRET\w*|\w*PASSWORD\w*"
    r"|\w*CREDENTIAL\w*|\w*_HELPER\w*|\w*CERT\w*)$")
_HENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_HENV_MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/\[\]@+-]{0,127}")
_HENV_PATTERN_RE = re.compile(r"[A-Za-z0-9*][A-Za-z0-9._:/\[\]@+*-]{0,127}")
_HENV_INT_RE = re.compile(r"[0-9]{1,10}")
_HENV_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
#: what preset notes may not hold: C0, DEL, C1 (U+0080-U+009F, e.g. CSI), the bidi overrides/isolates, the
#: line/paragraph separators (U+2028/U+2029) and zero-width characters (U+200B-U+200F, U+2060, U+FEFF) (#1714)
_HENV_NOTE_BAD = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff]")
#: `*` per model / fleet_operator pattern (matching is linear anyway; keeps them readable)
_HENV_MAX_STARS = 4
#: an X-Fleet-Operator value (the fleet router's per-caller route name): an HTTP-token-ish charset, at most
#: 128 characters; a match.fleet_operator pattern adds `*`
_HENV_FLEET_OP_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~+-]{0,127}")
_HENV_FLEET_OP_PATTERN_RE = re.compile(r"[A-Za-z0-9*][A-Za-z0-9._~+*-]{0,127}")
#: specificity tiers, least specific first. `fleet_operator` (who routes the launch) sits between a provider-only
#: and a model match: an explicit model match always beats it.
_HENV_TIER = {"provider": 1, "fleet_operator": 2, "model": 3, "provider+model": 4}
#: a preset id: a lowercase slug
_HENV_ID_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
# --- END SHARED HARNESS PRESETS ---
