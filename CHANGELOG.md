# Changelog — `a4sx` CLI

All notable changes to the `a4sx` CLI are documented in this file.
Starting with `1.0.0`, the CLI follows [Semantic Versioning](https://semver.org/) as defined in [`specs-cli-v1.0.md`](specs-cli-v1.0.md).

---

## [1.0.3] — 2026-12-24

- Fixed (cli): a4sx CLI 1.0.3 repairs several security points. Please update and start your cells again afterwards
- Fixed (cli): a4sx no longer blocks shell commands by certain words inside a Claude Code cell
- New (cli): a cell that takes messages without asking you no longer gets an extra question from a4sx before it writes outside its folder
- New (cli): a4sx no longer checks an Antigravity agent's tool calls, and removes the check it had installed; Antigravity's own permission settings decide
- New (cli): known issues and what to do about them are in the release notes of a4sx CLI 1.0.3 on GitHub

## [1.0.2] — 2026-12-22

Security: a block set with `a4sx mesh deny` didn't hold in every case, for example between two cells on the same computer in the same mesh. Version 1.0.2 fixes this. Please update. If a blocked cell moves to another computer, set the block again. To keep a cell or person out for good, use the mesh's access rules.

- Fixed (cli): a4sx keeps a block you set on your own computer, for messages in and out, in every mesh
- Fixed (cli): a4sx's own settings folder is now private to your user account
- Fixed (cli): the Linux program uses only the libraries it comes with, and a cell says why it isn't in its mesh
- Fixed (cli): a message from Claude Desktop or Antigravity is no longer sent twice when the answer is slow

## [1.0.1] — 2026-12-22

- Fixed (cli): removing a cell on Windows with `a4sx cell undeploy` now also revokes its key, and reports an error when it can't confirm that
- Fixed (cli): when several revocation lists arrive at once, an older one can no longer replace a newer one

## [1.0.0] — 2026-12-20

First Generally Available (`1.0.0`) release of the `a4sx` CLI.

### Added & Stabilized (GA)
- **CLI `1.0` stability contract (`specs-cli-v1.0.md`):** Locks the `1.x` SemVer promise across GA commands, `--json` (`"v": 1`) additive-only schemas and error envelopes, exit codes (`0`, `1`, `2`, `3`), local config/state layouts, and `A4SX_*` environment variables.
- **`mesh` and `cell` commands graduate to GA:** Core mesh lifecycle, pairing, flow/policy management, delivery inspection, and cell attach/diagnostics are now covered by `1.x` SemVer guarantees.
- **Distribution matrix:** Ships the Python 3 script distribution, signed ready-to-run PyInstaller binaries for `macos-arm64` and `linux-x64` via `https://session-exchange.com/install.sh`, and native Windows support via `https://session-exchange.com/install.ps1` (Python 3.10+). A native `windows-x64` Go binary is planned for `1.1.0`.
- **Explicit experimental boundary:** `browser`, `agent-host`, `host`, and internal `orchestrate`/`host-status` commands are clearly labeled experimental/internal in help output and remain outside `1.x` SemVer.

### Security
- **Signed-only manual self-update (`RELEASE_SIG_REQUIRED = True`):** `a4sx update` now strictly requires valid detached RS256 signatures over `a4sx-cli-release.json` (`a4sx-cli-release/v1\n`) and `a4sx-cli-binaries.json` (`a4sx-cli-binaries/v1\n`) signed by pinned release keys, bringing manual updates to full parity with auto-update. Unsigned or tampered manifests are refused without modifying the installed CLI.

### Changed & Deprecated
- **`AGENT_MDX_*` environment variable fallback:** Continues to work when the corresponding `A4SX_*` variable is unset, and now emits a one-line deprecation warning on `stderr` when used (suppressed with `--json` or `A4SX_HINTS=0`). Legacy `$AGENT_MDX_BASE` references have been removed from `login --help`.
- **`amdx` command alias:** Continues to be installed alongside `a4sx` for backward compatibility, with primary documentation now centered on `a4sx`.

### Removed
- Removed deprecated/hidden legacy flags:
  - `a4sx mesh list --island` (use `a4sx mesh flows`)
  - Bare `a4sx mesh peers` without `<mesh>`, and hidden `--island` / `--registry` flags (use `a4sx mesh flows --running`)
  - Ignored legacy `a4sx push` flags `--tag`, `--id`, and `--desc`

### Migrating from `0.59.x`
- **No action needed for standard installs:** Run `a4sx update` (or re-run the installer) to move from `0.59.x` to `1.0.0`. Existing sessions, config in `~/.config/a4sx/`, and cell state in `$XDG_STATE_HOME/a4sx` (Windows: `%LOCALAPPDATA%\a4sx`) remain compatible.
- **Self-hosted / custom `--base` users:** Because `a4sx update` is now signed-only, custom servers must serve signed official release manifests (or update via the installer script).
- **Scripts & automation:** Replace any remaining `AGENT_MDX_*` variables with `A4SX_*`, replace `amdx` invocations with `a4sx`, and update any scripts that passed the removed legacy `mesh list --island`, bare `mesh peers`, or `push --tag`/`--id`/`--desc` flags.
