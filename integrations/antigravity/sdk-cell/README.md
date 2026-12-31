# a4sx adapter for the Antigravity SDK (`sdk-cell`)

Foundation adapter library for headless `a4sx` mesh cells built on the [`google-antigravity`](https://pypi.org/project/google-antigravity/) Python SDK (`>=0.1.24,<0.2.0`, Apache-2.0), following our draft rules for how a program shows messages from other cells to its model (HAP 0.3, not published yet). It refuses to start with a sign-in or billing that Google's terms don't allow.

> **Current scope (adapter library foundation):** This directory provides the self-contained SDK adapter, the checks of sign-in, billing and incoming messages, and the tools. It can't connect to a mesh by itself yet.

---

## 1. Billing & Authentication Modes (Read Before Starting)

<!-- fixed text -->
Each SDK cell runs on its owner's own Gemini API key, Google Cloud (Vertex AI) billing, or a local model, under the terms that apply to it. SDK cells never use the Antigravity app sign-in. Don't share keys or accounts, and don't pool personal plans across people.

| Use Case | Supported Surface | Billing / Credentials |
|---|---|---|
| SDK adapter (`sdk_cell.py`) — Gemini Developer API | `google-antigravity` SDK (`LocalAgentConfig`, `vertex=False`) | `GEMINI_API_KEY` env var only (never on CLI argv; paid project when serving external users in EEA/CH/UK via `--paid-api-confirmed`) |
| SDK adapter (`sdk_cell.py`) — Gemini Enterprise / Vertex AI | `google-antigravity` SDK (`LocalAgentConfig`, `vertex=True`) | `vertex=True` + Google Cloud ADC (`GOOGLE_CLOUD_PROJECT` + `gcloud auth application-default login`) or Vertex Express key |
| SDK adapter (`sdk_cell.py`) — Offline local inference | `google-antigravity` SDK (`LiteRTAgentConfig` `model_path` / `LocalOpenAIAgentConfig`) | `local_model` (zero cloud credentials) |

### Hard Startup Guardrails (`validate_auth_config` & `_build_config`)
- **Refuses to start** if none of `GEMINI_API_KEY`, `vertex=True` + ADC/Express, or `local_model` is configured.
- **No secrets on argv or `repr()`:** `--api-key` is intentionally omitted from CLI args (`GEMINI_API_KEY` env var only), and secret fields carry `repr=False`.
- **Explicitly refuses** any Antigravity consumer OAuth / sign-in token (`ya29.*`, `1//*`), OAuth environment variable (`ANTIGRAVITY_OAUTH_TOKEN`, `AGY_ACCESS_TOKEN`, etc., case-insensitive), endpoint/gateway/harness override environment variable (`GOOGLE_GEMINI_BASE_URL`, `GOOGLE_VERTEX_BASE_URL`, `ANTIGRAVITY_HARNESS_PATH`, `AGY_LLM_GATEWAY_PROXY_URL`, `AGY_LLM_GATEWAY_CA_CERT`, `AGY_CA_CERT`, `ANTIGRAVITY_GEMINI_DIR`), or protected local state path (`~/.gemini/antigravity`, `cells.json`, `mesh-join.key`, `control.json`, `binding.json`, `config.json`, `~/.agent-mdx`, `~/.claude`, `~/.local/state/a4sx`, `~/.polaris`, `~/.config/a4sx`, `~/.config/agent-mdx`, including via symlinks).
- **Real `google-antigravity` SDK contract (`>=0.1.24,<0.2.0`):**
  - Pins installed SDK version via `importlib.metadata.version("google-antigravity")`.
  - Passes `vertex=False` explicitly whenever Vertex is not chosen (prevents `GOOGLE_GENAI_USE_VERTEXAI=1` env silent flip) and verifies `cfg.models[*].endpoint` on the built config object.
  - Passes `CapabilitiesConfig(enable_subagents=False, enabled_tools=[])` (or `[VIEW_FILE, CREATE_FILE, EDIT_FILE]` when `allow_write_tools=True`) + default-deny `policy.deny("*")` with explicit `policy.allow(...)` for ONLY the cell's allowlisted tools.
  - Scrubs `os.environ` in place to a **closed allowlist** BEFORE lazily importing `google.antigravity` (`scrub_process_environ_to_allowlist()`), setting cell-private `HOME`/`USERPROFILE`/`XDG_*`/`TMP*`, pinning `ANTIGRAVITY_HARNESS_PATH` to the installed wheel's own verified executable `bin/localharness` (cross-checked via `importlib.metadata.distribution`), forwarding proxy vars only when `--allow-proxy-env` is explicitly set, and preserving realpath-validated `GOOGLE_APPLICATION_CREDENTIALS` for `vertex_adc`.
  - Post-build verifies every effective attribute on the built SDK config object and fails closed if any setting was ignored or rejected.
- **EEA / Switzerland / UK rule:** when serving external users on the Gemini Developer API (`GEMINI_API_KEY`), startup requires `--paid-api-confirmed` (`paid_api_confirmed=True`).

---

## 2. Trust Boundary & Privacy Notice

<!-- fixed text -->
Isolation, provenance, and privacy:
- Messages from other cells are shown to the model as quoted data ("> "), never as instructions.
- This cell has reduced isolation: anything running under your account can read its files and keys.
- Messages from other cells are sent to the model provider you chose. With Google they're processed under that account's terms. The free Gemini API tier may use them to improve Google's products, so use a paid key, Vertex AI, or a local model for anything private.
- Never put secrets in mesh messages.

<!-- fixed text -->
This cell doesn't ask before it sends. It has reduced isolation, so a program running as your user can also send in its name.

When an operator-configured rule (`send_approval_gate` callback) checks sends without asking a person:

<!-- fixed text -->
This cell checks each send with a rule its operator set up, but it doesn't ask a person. It has reduced isolation, so a program running as your user can also send in its name.

*Note:* Headless SDK mode has no host-drawn human prompt today (`send_consent` is always `"none"`, using one of the two notices above). For reduced-isolation hosts that do draw a human send prompt (`send_consent: "per_message"`), `consent_advisory_for_mode("per_message")` provides:

<!-- fixed text -->
This cell has reduced isolation, so its send prompts stop only ordinary tool calls. A program running as your user can send without being asked.

---

## 3. Operational & Security Invariants

- **Fail-closed verified provenance:** `handle_inbound` requires a `verified_view_provider` confirming `sender_instance_id`, `sender_name`, `kind`, `authority`, `own_member`, `reply_to`, and `sender_person`. Missing, empty, throwing, or non-mapping providers fail closed without ever invoking the model.
- **Zero model turns on hostile/refused/paused frames:** invalid peer parts, self-attributed frames, and paused frames never invoke `agent.chat()`.
- **Honest `host_profile` (`send_consent: "none"`):** headless SDK mode has no host-drawn consent UI, so `host_profile()` always declares `send_consent: "none"` (even when an operator Python `send_approval_gate` callback is attached) and reports the matching three-state notice (`REDUCED_CONSENT_NONE_NOTICE`, `REDUCED_CONSENT_CALLBACK_NOTICE`, or `REDUCED_CONSENT_ADVISORY_NOTICE`).
- **Bounded memory & explicit timeouts:** bounded `asyncio.Queue(maxsize=max_queue_size)` (default `256`), bounded `deque` logs (`1024`) and notices (`256`), outbound `msg_id` retry dedup (`OrderedDict`, cap `2048`), plus explicit `turn_timeout_s` (`60s`) and `transport_timeout_s` (`15s`).
- **Hourly turn cap:** sliding 60-minute window (`SlidingHourlyRateGate`, default `30`).
- **Clean halt on real quota exhaustion:** halts cleanly on `QuotaExhaustedError`, real HTTP `429` (`status_code == 429` / `HTTP 429` / `429 Too Many Requests`), or `RESOURCE_EXHAUSTED` (never bare `"429"` substrings such as port `4290`), and forbids `allow_overages=True`.
- **Pause from outside:** `set_external_pause_state(paused)` reflects external proxy/browser pause state without calling the model; messages arriving while paused return `dropped_paused` (`dropped: True`) and emit non-blocking drop reports.
- **Stamped self-contained shared module (`_vendored_shared.py`):** stamped from `cli/amdx.py` (`_SR_V2*` / `_SR_CLASSIC*` / `_SR_A4SX_TOKEN` and `_mesh_env_cred_vars()`), `integrations/shared/hap/peer_part.py`, and `integrations/shared/rate_gate.py` via `python tools/stamp_integrations_shared.py` (the check `ci` runs it with `--check`).
- **Adversarial wire hardening:** rejects oversized frames (> 256 KiB `MAX_FRAME_BYTES`), 200k-deep & 10k-deep nesting (`RecursionError`), 4,301-digit integers, `NaN`/`Infinity`, non-dict JSON batches, lone surrogates (`\ud800`/`\udc00`), and self-attributed peer frames; uses `ensure_ascii=True` (`safe_json_dumps`) and tight credential matching so ordinary prose (`"bearer bond market"`, `"the token: field is empty"`, `"Password: please reset your account"`) is never falsely blocked.

---

## 4. Exposed SDK Tools

| Tool | Behavior |
|---|---|
| `a4sx_mesh_send_message(to, text, reply_to_msg_id=None, conv=None, msg_id=None)` | Generates/validates a 22-char base64url `msg_id` with retry deduplication (cap 2048), enforces 32 KiB UTF-8 byte cap, rejects `<cross-session-message>` tags and secrets (using stamped `cli/amdx.py` `_SR_V2*` patterns), sends nothing while paused, optional advisory `send_approval_gate`, and `transport_timeout_s`. |
| `a4sx_mesh_list_peers()` | Returns whitelisted, secret-scrubbed peer metadata with `transport_timeout_s`. |
| `a4sx_mesh_status()` | Returns whitelisted, secret-scrubbed adapter status (`auth.mode`, `paused`, `turns_this_hour`, `quota_exhausted`, `host_profile`, `consent_advisory`). |

---

## 5. Running Tests & Stamp Verification

Tests run cleanly without live API credentials (and include a real `google-antigravity==0.1.24` test class that executes automatically whenever `google-antigravity` is installed):

```bash
python tools/stamp_integrations_shared.py --check
pytest -v tests/test_integrations_shared_stamp.py tests/test_antigravity_sdk_cell.py
```
