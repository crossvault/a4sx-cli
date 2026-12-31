# `a4sx` CLI v1.0 Stability Contract

**Status:** Stable (`1.0.0`)
**Applies to:** `a4sx` CLI `1.x` (Python script distribution, packaged binaries, and native Go CLI where command parity is implemented)
**Protocol compatibility:** `a4sx-mesh/0.1` (`crossvault/a4sx-protocol` `v0.12.x`)

---

## 1. Scope & Semantic Versioning (`1.x`)

Starting with `1.0.0`, the `a4sx` CLI follows Semantic Versioning (`MAJOR.MINOR.PATCH`) for its Generally Available (GA) public surface:

- **PATCH (`1.0.x`):** Bug fixes, security fixes, and documentation updates with no breaking changes.
- **MINOR (`1.x.0`):** New commands, new flags, new additive fields in `--json` responses, and new distribution targets.
- **MAJOR (`2.0.0`):** Removing a GA command or flag, changing a GA default in an incompatible way, or removing/changing the type of a field in a `v: 1` JSON response. Breaking changes are preceded by a deprecation notice in `1.x`.

### In scope for `1.x` SemVer

- GA commands, flags, exit codes, and `--json` (`"v": 1`) output schemas.
- Local configuration and state file formats under `~/.config/a4sx/` and `$XDG_STATE_HOME/a4sx` (Windows: `%USERPROFILE%\.config\a4sx` and `%LOCALAPPDATA%\a4sx`).
- Primary `A4SX_*` environment variables.
- Signed release and binary update verification (`a4sx update`, `/install.sh`, `/install.ps1`, and `/cli/*` endpoints on `https://session-exchange.com`).
- Native Go `a4sx` binary parity: any GA command implemented in the native Go binary must match the Python CLI's `--json` schema, exit codes, and config/state file formats. Commands not included in a given native build fail closed without mutating local state.

---

## 2. Command Stability Tiers

### Generally Available (`1.x` Stable)

| Area | Commands |
|---|---|
| Authentication & Account | `login`, `logout`, `tenants` (`workspaces`), `version`, `doctor`, `docs`, `completion` |
| Session Library & Marketplace | `search`, `acquire`, `push`, `list`, `fetch`, `delete`, `craft`, `tokens`, `squash` |
| Harnesses, Profiles & Router | `launch`, `profiles`, `profile`, `config`, `router-token`, `router-config`, `plugin` (`install`, `status`, `uninstall`; legacy Python CLI implements `plugin install` only) |
| Meshes (GA) | `mesh` (`create`, `list`, `show`, `join`, `leave`, `invite`, `requests`, `approve`, `members`, `peers`, `cells`, `cell`, `settings`, `policy`, `me`, `usage`, `archive`, `restore`, `transfer`; Python CLI also provides `allow`, `deny`, `flows`, `tag`, `island`, `deliveries`, `pair`, `unpair`, `group`, `permit`, `member`, `hub`) |
| Cells (GA) | `cell` (`attach`, `diagnose`, `who`, `update`; native Go CLI also provides `status`, `detach`, `wake`, `slow-down-replies`, `autostart`) |
| Installation & Maintenance | `install` (native Go), `update`, `uninstall` |

### Experimental & Internal (Outside `1.x` SemVer)

The following commands are explicitly **experimental or internal** and are **not** covered by `1.x` SemVer stability guarantees. Their flags, output shapes, and behavior may change or be removed in minor releases, and their `--help` text labels them accordingly:

- `browser` — experimental browser cell management
- `agent-host` — experimental Agent Host Protocol server
- `host` — experimental host management/test-pass surface
- `orchestrate`, `host-status` — internal tray/orchestrator commands
- Hidden plumbing commands (`__*`, `cc-plugin`, `agy-plugin`, `cd-plugin`, `mcp-plugin`, `launch-hook`)

---

## 3. JSON Output Contract (`"v": 1`)

Commands that accept `--json` adhere to the following contract:

1. **Single document on `stdout`:** Every `--json` invocation writes exactly one JSON object to `stdout`. Human-readable progress notes, prompts, and warnings go to `stderr` only.
2. **Schema version field:** Every JSON response includes `"v": 1`.
3. **Additive-only evolution within `v: 1`:** Minor releases may add new keys. Existing keys, value types, and enum values remain stable throughout `1.x`. Incompatible shape changes require `"v": 2`.
4. **Stable error envelope:** Refusals and runtime errors under `--json` emit:

   ```json
   {"v": 1, "error": {"code": "<stable_code>", "message": "<human_readable_text>"}}
   ```

   on `stdout`, emit `<prog>: <human_readable_text>` on `stderr`, and exit non-zero.
5. **Hint suppression:** Under `--json`, next-step hints, daily rename notices, update notices, and deprecation notices are never emitted to `stdout` or `stderr`.

---

## 4. Exit Codes

| Code | Meaning |
|---:|---|
| `0` | Success (including `a4sx cell attach` when returning `attached` or `approve_in_browser`). |
| `1` | Runtime error, network/server refusal, authentication failure, or failed check. |
| `2` | Usage or argument parse error, or bare `a4sx` invoked with no subcommand. |
| `3` | Action stopped by policy or awaiting human confirmation: `a4sx push --fail-on-scrub` when scrubbing matched content, or a mesh action requiring browser confirmation. |

Internal-only exit codes used by daemon/helper plumbing are not part of the public user contract.

---

## 5. Configuration, State & File Permissions

### Paths

| Purpose | POSIX (Linux / macOS) | Windows |
|---|---|---|
| Configuration & credentials | `~/.config/a4sx/` | `%USERPROFILE%\.config\a4sx\` |
| Per-machine state & cell keys | `${XDG_STATE_HOME:-~/.local/state}/a4sx/` | `%LOCALAPPDATA%\a4sx\` (never roamed) |
| Binary install (macOS `arm64`, Linux `x64`) | `${XDG_DATA_HOME:-~/.local/share}/a4sx/app/` | — |
| Script install | `~/.agent-mdx/cli/` (frozen path) | `%LOCALAPPDATA%\Programs\a4sx\` |

### Files & Guarantees

- **Config files (`~/.config/a4sx/`):**
  - `session`: stored session credential (`0600` on POSIX; private current-user + `SYSTEM` DACL on Windows).
  - `amdx.json`: base host configuration (`{"base": "..."}`, filename frozen for compatibility; `0600` / private DACL).
  - `config.json`: local CLI settings.
- **State files (`<state>/a4sx/`):**
  - `cells.json` (`"v": 1`), `cell-consent.json` (`"v": 1`), attach store (`"v": 1`), and `keys/` (`0700` directory, `0600` key files; private DACL on Windows).
- **Additive versioning:** All `v: 1` state files remain readable across `1.x`.
- **Fail-closed safety:**
  - Private files are created with restrictive permissions from creation (no world-readable window).
  - Symlinks, junctions, reparse points, and FIFOs/pipes are refused when reading or writing credential, config, and key paths.
  - Malformed, truncated, or oversized `amdx.json` / settings files fail closed with an error rather than silently falling back to the public default host.

---

## 6. Environment Variables

### Primary (`A4SX_*`)

| Variable | Purpose |
|---|---|
| `A4SX_SESSION` | Session token for the current shell (overrides stored `session`). |
| `A4SX_BASE` | Override target server URL (default: `https://session-exchange.com`). |
| `A4SX_API_KEY` | API key for non-interactive operations. |
| `A4SX_UPSTREAM_KEY` | Upstream provider key for router configuration. |
| `A4SX_CONFIG` | Override configuration directory path. |
| `A4SX_BIN_DIR`, `A4SX_CLI_DIR` | Override installer wrapper / CLI directories. |
| `A4SX_IPC_PROXY_BIN` | Override `a4sx-ipc-proxy` binary path. |
| `A4SX_DEFAULT_MODEL`, `A4SX_DEFAULT_HEADERS` | Host defaults for `a4sx launch` when omitted by profile/flags. |
| `A4SX_FLEET_ROUTER_HOSTS` | Allowed fleet-router hosts override. |
| `A4SX_HINTS` | Set to `0` to suppress next-step hints and deprecation/rename notices. |
| `A4SX_NO_BROWSER` | Set to `1` to force device-link sign-in without opening a local browser. |
| `A4SX_OPENSSL` | Path to `openssl` binary for signature verification. |
| `A4SX_CLAUDE` | Path override for Claude Code executable. |
| `A4SX_EXPERIMENTAL` | Turns on features that are still experimental. Codex, Grok and Antigravity cells are on without it; `A4SX_EXPERIMENTAL=0` turns them off, and for example `-codex` only one of them. |

### Deprecated Fallback (`AGENT_MDX_*`)

For backward compatibility with existing deployments, `AGENT_MDX_SESSION`, `AGENT_MDX_BASE`, `AGENT_MDX_API_KEY`, `AGENT_MDX_UPSTREAM_KEY`, `AGENT_MDX_BIN_DIR`, `AGENT_MDX_CLI_DIR`, and `AGENT_MDX_IPC_PROXY_BIN` remain readable when the corresponding `A4SX_*` variable is unset.

When an `AGENT_MDX_*` variable actually supplies a value, `a4sx` emits a one-line deprecation warning to `stderr`. This warning is suppressed when `--json` is passed or `A4SX_HINTS=0` is set.

### Retired & Scrubbed Variables

- `AMDX_*` and `POLARIS_*` are **never read** as CLI settings.
- Before spawning child harnesses, hooks, browsers, or helper processes, `a4sx` scrubs `A4SX_*`, `AGENT_MDX_*`, `AMDX_*`, `POLARIS_*`, and provider/harness credential prefixes (`ANTHROPIC_*`, `CLAUDE_*`, `OPENAI_*`, `CODEX_*`, `GROK_*`, `XAI_*`) from the child environment (case-insensitively on Windows).

---

## 7. Signed Releases & Self-Update Contract

Starting with `1.0.0`, **`RELEASE_SIG_REQUIRED = True`** is enforced for both manual `a4sx update` and automatic updates:

1. **Pinned keys:** Verification uses RS256 (RSA 3072) public keys pinned inside the CLI (`a4sx-cli-release-2026-12` primary, `a4sx-cli-release-2026-12-backup` backup). Unsigned manifests, untrusted keys, and test keys are refused.
2. **Domain-separated detached signatures:**
   - Script/release manifest (`a4sx-cli-release.json` + `.sig`, served at `/cli/<X.Y.Z>/release.json[.sig]`): signed over `a4sx-cli-release/v1\n` + exact manifest bytes.
   - Binary archive manifest (`a4sx-cli-binaries.json` + `.sig`, served at `/cli/<X.Y.Z>/binaries.json[.sig]`): signed over `a4sx-cli-binaries/v1\n` + exact manifest bytes, bound to the release manifest via `release_manifest_sha256`.
3. **Immutable versioned fetches & floor:** `a4sx update` resolves the target version once, fetches all files from `/cli/<X.Y.Z>/`, verifies every SHA-256 hash and byte size before writing, rejects manifests older than 180 days or more than 24 hours in the future, refuses downgrades below the installed version unless `--allow-downgrade` is passed, and never installs below the pinned `RELEASE_FLOOR`.
4. **Atomic replacement:** Failed verification leaves the existing installation untouched.

See `SECURITY.md` for full key fingerprints, verification steps, and the security boundary.

---

## 8. Distribution Matrix (`1.x`)

| Platform | Distribution | Install Command |
|---|---|---|
| macOS | Apple silicon (`macos-arm64`): ready-to-run program. Intel, or if the program can't be installed: Python 3 script. The Go version comes with the **a4sx Mesh** desktop app | `curl -fsSL https://session-exchange.com/install.sh \| sh` |
| Linux, WSL2 | x64 (`linux-x64`): ready-to-run program. arm64, or if the program can't be installed: Python 3 script | `curl -fsSL https://session-exchange.com/install.sh \| sh` |
| Windows (native PowerShell 5.1 / 7) | PowerShell installer (`a4sx.cmd`) or the Go version `a4sx.exe`, which comes with the **a4sx Mesh** desktop app | `irm https://session-exchange.com/install.ps1 \| iex` |

To force the Python script install on macOS/Linux, run `curl -fsSL https://session-exchange.com/install.sh | A4SX_INSTALL_SCRIPT=1 sh`.

---

## 9. Public Documentation & Onboarding Routes

- Installers: `https://session-exchange.com/install.sh`, `https://session-exchange.com/install.ps1`
- Meshes guide: `https://session-exchange.com/guide/meshes`
- Harness onboarding: `https://session-exchange.com/claude`, `https://session-exchange.com/opencode`
- API explorer (Swagger UI): `https://session-exchange.com/api/docs`
- OpenAPI schema: `https://session-exchange.com/openapi.json`
- Open wire protocol specification: `https://github.com/crossvault/a4sx-protocol`

---

## 10. Migrating from `amdx`

For backward compatibility with existing scripts and shell profiles, the installer continues to place `amdx` (`amdx.cmd` on Windows) alongside `a4sx`, and `/cli/amdx.py` continues to serve identical bytes to `/cli/a4sx.py`. Invoking `amdx` prints a one-line rename notice at most once per day (suppressed under `--json` or `A4SX_HINTS=0`). Legacy `~/.config/agent-mdx` directories are migrated once by non-destructive copy to `~/.config/a4sx`. New scripts and documentation should use `a4sx` and `A4SX_*` exclusively.
