# Security Policy — `a4sx` CLI

## Reporting a Vulnerability

If you discover a security vulnerability in the `a4sx` CLI, installer scripts, release verification logic, or binary distributions, please report it privately so we can investigate and ship a fix before public disclosure.

- **Email:** `christoph.heuwieser@crossvault.de`

Please include:
1. Affected `a4sx --version`, OS/architecture, and install method (binary, script, or Windows PowerShell).
2. Clear reproduction steps or a minimal proof of concept.
3. Expected vs. actual security behavior and potential impact.

Please **do not** open public GitHub issues for undisclosed vulnerabilities, and never include live session tokens (`ge_sess_*`), API keys, or private cell keys in reports.

---

## Supported Versions

| Version | Security Support |
|---|---|
| `1.0.x` (latest `1.x`) | Supported |
| `< 1.0.0` (`0.59.x` and earlier) | Unsupported — please upgrade to `1.0.0` |

---

## Release & Binary Signature Verification

### Enforced Signed Updates (`1.0.0+`)

Starting with `1.0.0`, **`a4sx update`** (both manual and automatic) operates in **signed-only mode** (`RELEASE_SIG_REQUIRED = True`). Every update must pass cryptographic signature and integrity verification before any file is replaced:

1. Fetches the target version from `/cli/version` and retrieves immutable versioned assets from `/cli/<X.Y.Z>/`.
2. Verifies the detached RS256 signature (`release.json.sig`) over `a4sx-cli-release/v1\n` + exact `release.json` bytes against a pinned release key.
3. For binary installs (`macos-arm64`, `linux-x64`), also verifies `binaries.json.sig` over `a4sx-cli-binaries/v1\n` + exact `binaries.json` bytes, confirms `release_manifest_sha256` matches the verified release manifest, and verifies the archive's SHA-256 and byte size.
4. Enforces `issued_at` bounds (at most 180 days old, at most 24 hours in the future), refuses downgrades below the running version unless `--allow-downgrade` is explicitly passed, and refuses any version below the pinned `RELEASE_FLOOR`.
5. Leaves the existing installation untouched if any check fails.

### Pinned Release Public Keys

Both release keys are RSA 3072 (`RS256`, `e = 65537`) and are pinned directly inside the CLI and `install.sh`:

| Key ID | Role | DER SubjectPublicKeyInfo SHA-256 Fingerprint |
|---|---|---|
| `a4sx-cli-release-2026-12` | Primary | `74a207c6451bbcc008b344ef9bcc569452a327e051d59da1bffdba79cf25c960` |
| `a4sx-cli-release-2026-12-backup` | Backup | `ee6837a0d3aa41101a12fc8c379c0bac1fade5ea325e14966ca3558d80708fd4` |

Test keys are never pinned in production builds and are always rejected.

### Installer Verification

- **macOS & Linux (`https://session-exchange.com/install.sh`):** Embeds the pinned release public keys and verifies both signed manifests, archive SHA-256/size, and `tar` archive entries (rejecting absolute paths, `..` traversal, special permission bits, and escaping links) using `openssl` (compatible with OpenSSL and macOS LibreSSL) before unpacking and switching `app/current` atomically.
- **Windows (`https://session-exchange.com/install.ps1`):** Verifies downloaded script SHA-256 checksums before replacing files, restricts credential and key directories to the current user and `SYSTEM` via private Windows DACLs, and refuses Microsoft Store Python shims.

---

## Security Boundary (What Signing Does and Does Not Cover)

We state the release-signing threat model explicitly:

- **Protected:** A compromised update server, CDN, asset store, misissued TLS certificate, or hostile `A4SX_BASE` cannot make `a4sx update` install unverified or tampered bytes, because none of those hold the release signing key.
- **Not protected by manifest signatures alone:**
  - A compromised CI/release signing environment or a malicious commit merged into the protected release branch could sign a malicious release. Mitigation relies on repository branch protection, code review, environment isolation, and a minimal stdlib-only signer.
  - **Replay / freeze within the 180-day window:** Inside the 180-day `issued_at` validity window, a hostile server or CDN could withhold a newer release (freeze) or serve an older signed release whose version is at or above the running CLI (replay).

---

## Local Credential & Process Isolation

- **Private files from creation:** Session tokens (`~/.config/a4sx/session`), config (`amdx.json`), and cell keys (`<state>/a4sx/keys/`) are created with mode `0600`/`0700` on POSIX and private user + `SYSTEM` DACLs on Windows.
- **Symlink & TOCTOU defense:** Credential, config, and key reads/writes refuse symlinks, Windows junctions/reparse points, and FIFOs/pipes.
- **Fail-closed configuration:** Corrupted, truncated, or oversized config files fail closed rather than silently falling back to the default host.
- **Child environment scrubbing:** Before invoking harnesses, hooks, browsers, or helper processes, `a4sx` strips `A4SX_*`, `AGENT_MDX_*`, `AMDX_*`, `POLARIS_*`, and provider credential variables (`ANTHROPIC_*`, `CLAUDE_*`, `OPENAI_*`, `CODEX_*`, `GROK_*`, `XAI_*`) from the child environment.
