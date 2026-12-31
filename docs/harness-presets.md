# Harness presets and profile env

A harness behaves best with settings that depend on the model and on who serves it. Claude Code on a
local llama.cpp model needs a lower output cap, a longer request timeout and no background traffic.
The same settings would only slow down a hosted Anthropic model. `a4sx launch` therefore applies
**presets**: best-practice environment values per provider, model and harness. A launch profile can
override any of them.

## What a preset is

```json
{
  "id": "llamacpp-flash-claude-code",
  "harness": "claude-code",
  "match": {"model": ["deepseek-v4.1-flash*", "glm-5.3-flash*"], "fleet_operator": ["dev-container-glm"]},
  "env": {"CLAUDE_CODE_MAX_OUTPUT_TOKENS": "8000", "API_TIMEOUT_MS": "1200000",
          "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "CLAUDE_CODE_ATTRIBUTION_HEADER": "0"},
  "flags": [],
  "notes": "why these values"
}
```

- `match` names a `provider` id, a `model` pattern (or a list of them), or both. `*` is the only
  wildcard, and matching ignores case. With both, both must match.
- `match` may also name `fleet_operator`: a pattern (or a list of them) for the profile's
  `X-Fleet-Operator` header, the fleet router's per-caller route name. It is an **alternative**, not an
  extra condition: the preset applies when its provider/model criteria match (as above) **or** one of
  its `fleet_operator` patterns matches. A profile that routes to a model only through
  `X-Fleet-Operator` and names no model still gets the preset this way.
- A model or `fleet_operator` pattern has at most 128 characters and at most 4 `*`, and a list holds
  at most 16. A `fleet_operator` value uses letters, digits and `. _ ~ + -` only.
- Matching is linear: a plain segment search with no regex and no backtracking. A long model id
  cannot stall the collector.
- `notes` is one line with no control characters (C0, C1) and no bidi overrides. The CLI also strips
  them before printing.
- `harness` is `claude-code` or `codex`.
- `env` and `flags` must be on that harness's allow-list (below).

The defaults come with the server and are reviewed like code. It refuses to start with an invalid entry. Hosted Anthropic models get no preset.

### Seed preset

| id | match | env | why |
|---|---|---|---|
| `llamacpp-flash-claude-code` | model `deepseek-v4.1-flash*`, `glm-5.3-flash*`; or fleet_operator `dev-container-glm` | `CLAUDE_CODE_MAX_OUTPUT_TOKENS=8000`, `API_TIMEOUT_MS=1200000`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `CLAUDE_CODE_ATTRIBUTION_HEADER=0` | llama-server caps output at 8,192 tokens and has a single slot. GLM prefills about 75-85 tokens/s and generates about 9 tokens/s, so a response may take up to 20 minutes. Without the attribution block, the prompt prefix stays identical, so its KV cache is reused. |

## Resolution at launch

For each env key, from lowest to highest priority:

1. **Built-in harness defaults.** There are none today.
2. **Matching presets.** Less specific presets apply first and a more specific one wins:
   - provider-only, then fleet_operator, then model-only, then provider + model (an explicit model
     match always beats a fleet_operator match);
   - when a preset matches both through its provider/model criteria and through `fleet_operator`,
     the more specific of the two counts;
   - an exact pattern beats a glob;
   - a longer pattern beats a shorter one.
3. **The profile's `env`.** A `null` value drops the preset's key.
4. **Your shell environment.** A key you exported before the launch wins.
5. **The local config's `reasoning.models`.** These are the model-role variables.
6. **`a4sx launch --env KEY=VALUE`.**

Presets match on the following, all resolved by the CLI:

- **Model:** the launch model (`--model`, else the profile's model). Without one, the profile's
  `X-Fleet-Model` header is used, since that header picks the model on a fleet-router launch.
- **Provider:** `--provider`, else the profile's `provider` field.
- **Fleet operator:** the profile's `X-Fleet-Operator` header. A value outside the allowed characters
  matches nothing.

`a4sx launch --explain` names how each preset matched, for example
`preset llamacpp-flash-claude-code matches (matched via fleet_operator)`; `a4sx profile --effective`
lists the same as `presets_matched_via`.

Preset flags go before the profile's flags. A flag of the same name in the profile, or after `--`,
replaces the preset's.

```
a4sx launch --explain        # every value and its source: preset <id> / profile / env (shell) / local config / flag --env
a4sx profile --effective     # the same as JSON: harness_env {KEY: {value, source}}, presets_matched
a4sx launch --no-presets     # skip presets for this launch (profile env still applies)
```

## Profile env

```
a4sx profile --env API_TIMEOUT_MS=300000      # override a preset value
a4sx profile --env-null API_TIMEOUT_MS        # never take this key from a preset
a4sx profile --env-unset API_TIMEOUT_MS       # remove the override; presets apply again
a4sx profile --set provider=llamacpp          # the provider id presets match on
```

### What a library key can still change indirectly

A key with `profiles:write` may change a profile's `model`. A different model can select a different
preset, so the key indirectly changes which curated preset values the launch gets. This is accepted:
- a global admin curates every preset value;
- every value is on the allow-list;
- no value touches the endpoint, credentials or permissions.

The key cannot set or see `env` itself, and it cannot change the profile's headers, so it cannot
change the `X-Fleet-Operator` value a `fleet_operator` preset matches on.

### Model aliases and quiet switches

The model-alias keys (`ANTHROPIC_DEFAULT_*_MODEL`, `CLAUDE_CODE_SUBAGENT_MODEL`) choose which model
subagent and background calls ask for. Behind the fleet router, the model picks the upstream. A
preset or profile that sets an alias can therefore move that traffic to another upstream, which
matters for billing and data residency.

Some switches change cost or maintenance without any visible sign:
- `DISABLE_AUTOUPDATER` stops updates;
- `DISABLE_PROMPT_CACHING*` raises cost.

Treat these keys as policy when you write a preset. Check them in `a4sx launch --explain`.

### Setting profile env

Only your own account session can set `env` or `provider`, through the CLI or the website. A
library key with `profiles:write` gets `409 env_needs_signin` for `env`, and `409 needs_signin` for
`provider`. A key never sees either field. Every session write is audited as
`launch_profile.changed`. The record carries `env_keys`, the names of the keys that changed, and
never their values.

## Allow-lists (security)

Env from the server, whether from a preset or a stored profile, reaches your local launch
environment. Every check is therefore an allow-list. The tables live in `a4sx_shared/harness_presets.py`:
the collector uses them from there, and `cli/amdx.py` carries a generated copy
(`python tools/sync_shared.py`; its `--check` fails when the copy differs in bytes or behaviour). The CLI re-checks
every value it receives, so a compromised server cannot set anything outside them. A value that
fails the check is dropped with a note that names the key, never the value, and the launch goes on.

**claude-code env:**

- **Timeouts, in ms:**
  - `API_TIMEOUT_MS`, `BASH_DEFAULT_TIMEOUT_MS`, `BASH_MAX_TIMEOUT_MS` and `MCP_TOOL_TIMEOUT` take
    1,000 to 3,600,000.
  - `MCP_TIMEOUT` takes 1,000 to 600,000.
- **Token and size caps:**
  - `CLAUDE_CODE_MAX_OUTPUT_TOKENS`: 1 to 128,000.
  - `MAX_THINKING_TOKENS`: 0 to 128,000.
  - `CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS` and `MAX_MCP_OUTPUT_TOKENS`: 1,000 to 200,000 each.
  - `BASH_MAX_OUTPUT_LENGTH`: 1,000 to 150,000.
  - `CLAUDE_CODE_MAX_CONTEXT_TOKENS`: 1,000 to 2,000,000.
  - `CLAUDE_CODE_AUTO_COMPACT_WINDOW`: 100,000 to 1,000,000.
  - `CLAUDE_AUTOCOMPACT_PCT_OVERRIDE`: 1 to 100.
  - `CLAUDE_CODE_MAX_RETRIES`: 0 to 15.
- **Switches.** The value is `1`; a profile `null` turns one off.
  - `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` and `DISABLE_NON_ESSENTIAL_MODEL_CALLS`.
  - `DISABLE_PROMPT_CACHING` and its `_HAIKU`, `_SONNET` and `_OPUS` variants.
  - `DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING`, `DISABLE_AUTOUPDATER` and `DISABLE_COST_WARNINGS`.
  - `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS`, `_ADAPTIVE_THINKING`, `_THINKING`, `_TERMINAL_TITLE`
    and `_1M_CONTEXT`.
- **`CLAUDE_CODE_ATTRIBUTION_HEADER`:** `0` or `1`. `true`/`false`, `yes`/`no` and `on`/`off` are
  normalised to these.
- **`CLAUDE_CODE_EFFORT_LEVEL`:** `low`, `medium`, `high`, `xhigh`, `max` or `auto`.
- **Model aliases.** The value is a model id.
  - `ANTHROPIC_DEFAULT_OPUS_MODEL`, `_SONNET_MODEL`, `_HAIKU_MODEL` and `_FABLE_MODEL`.
  - `CLAUDE_CODE_SUBAGENT_MODEL`.

**claude-code preset flags:** `--verbose`, and `--effort=<level>` with a level of `low`, `medium`,
`high`, `xhigh` or `max`. The flag takes no `auto`; the env var `CLAUDE_CODE_EFFORT_LEVEL` does.

**codex:** no env key is allowed, because Codex reads its tuning from `config.toml`. Its preset flags
are `-c key=value` overrides of the following keys:

- `model_reasoning_effort`, `model_reasoning_summary` and `model_verbosity` (enums);
- `model_context_window`, `model_auto_compact_token_limit` and `tool_output_token_limit` (bounded
  integers);
- `hide_agent_reasoning` and `check_for_update_on_startup` (`true`/`false`).

There is no Codex launcher yet, so these are registry data only. (Note: recent Codex CLI builds mark
`-c, --config <key=value>` as deprecated in `--help` in favour of dedicated flags or `config.toml`.)

The following are never allowed, whatever the source:

- `PATH`, `HOME`, `LD_*`, `DYLD_*`, `NODE_*`, `PYTHON*`;
- `*_PROXY`, `*_BASE_URL` (including `ANTHROPIC_BASE_URL`);
- any API key, token, secret, password, credential or certificate variable;
- shell hooks (`BASH_ENV`, `ENV`, `PROMPT_COMMAND`, `CLAUDE_CODE_SHELL*`);
- config and home directories (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `XDG_*`);
- provider switches (`CLAUDE_CODE_USE_*`).

Endpoints stay in the existing `base_url` and router logic. Values are typed and bounded, at most
128 characters, with no control characters.

## Registry API

| Route | Who | What |
|---|---|---|
| `GET /library/harness-presets[?harness=&model=&provider=&fleet_operator=]` | an account session, or a library key with `profiles:read` | the active registry. Given a model, provider or fleet operator, a `resolved` block shows what applies, with `matched_via` per preset. `model` is at most 200 model-id characters, `provider` at most 64 id characters and `fleet_operator` at most 128 characters of `A-Z a-z 0-9 . _ ~ + -`; anything else is `400 bad_param`. |
| `GET /admin/harness-presets` | global admin | the registry with each entry's origin (`builtin`, `override`, `stored`) and the allow-lists |
| `PUT /admin/harness-presets/{id}` | global admin | add a preset, or override an in-tree one |
| `DELETE /admin/harness-presets/{id}` | global admin | remove a preset. For an in-tree id, this hides it until it is set again. |
| `PUT /admin/providers/{provider}/harness-presets` | global admin | the presets that come with a provider. That provider's stored presets become exactly the list `{presets: [...]}`, and each entry must name the provider in `match.provider` and may not name `fleet_operator` (that alternative would apply the preset to launches the provider does not serve). An id that is in-tree, or that belongs to another provider's preset or a global preset, is refused: this call never touches those. |

The admin routes need a pasted global-admin token or break-glass. Every change is audited as
`harness_preset.changed`, with the preset id, the acting credential and the changed env KEY names.
The data lives in `data/_global/harness-presets.jsonl`. Every line is validated again at load, so an
entry that a later, narrower allow-list refuses is never served.

A provider-onboarding flow, such as the subscription-provider action, supplies its presets through
`HarnessPresets.replace_provider(provider, presets, by)`.
