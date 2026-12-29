# a4sx CLI

The command-line interface for **a4sx** — connect AI coding agents across machines into encrypted meshes, and save, craft, and resume agent sessions.

- **Guides & docs:** [Meshes Guide](https://session-exchange.com/guide/meshes) · [Connect Claude](https://session-exchange.com/claude) · [Connect OpenCode](https://session-exchange.com/opencode)
- **Wire protocol:** [crossvault/a4sx-protocol](https://github.com/crossvault/a4sx-protocol) (`a4sx-mesh/0.1`)
- **Stability contract:** [`specs-cli-v1.0.md`](specs-cli-v1.0.md)
- **Security & release verification:** [`SECURITY.md`](SECURITY.md)

---

## Latest release: 1.0.7

- On Linux and macOS: if you haven't restarted your cells since you updated to 1.0.3, restart them before you install this version. Otherwise a running cell can stop.
- This version also repairs security points. It also changes a default, see Security. Please update with `a4sx update`, and then restart all your cells. Until you do, messages between restarted cells and older ones can be refused.
- **Changed default, please read:** a cell may now change the settings in its project's `.claude` folder (permission rules, sandbox exceptions and hooks), and a4sx's own settings (`config.json` and `profiles.json`). Hooks run outside the sandbox with your rights, so they can reach keys and other cells' files. a4sx's settings apply to all cells on this computer, including which program starts and where a saved model key is sent. Until now, a4sx blocked such changes. To keep blocking them, run `a4sx config set self_guard on` right after the update, before you restart your cells. For one cell, use `a4sx mesh cell self-guard <name> on`.
- If a cell on this computer and a cell reached through the mesh have the same name, messages now keep going to the one on this computer.
- If you start from a saved session that another author made, a4sx now takes over only the conversation.
- **OpenCode on Windows:** OpenCode cells can now send messages to other cells; before, they couldn't.
- A running cell stays connected when you sign in or save a key on the same computer. Before, it could lose its mesh or stop.
- An update no longer deletes a version of a4sx that a running program still uses.
- If a message you sent has to wait or isn't delivered, Claude is now told so in a chat you've attached with `a4sx cell attach`.
- Known issues and what to do about them are in the release notes of a4sx CLI 1.0.7 on GitHub

All changes: [`CHANGELOG.md`](CHANGELOG.md)

---

## Install

### macOS & Linux

```sh
curl -fsSL https://session-exchange.com/install.sh | sh
```

- On **macOS Apple Silicon (`macos-arm64`)** and **Linux `x64`**, `install.sh` downloads and verifies a ready-to-run binary (with bundled Python 3.12 and OpenSSL 3) using embedded RS256 release keys.
- On **macOS Intel, Linux `arm64`, and WSL2** (or when `A4SX_INSTALL_SCRIPT=1` is set), `install.sh` automatically installs the stdlib Python 3 script instead.
- Do not download macOS archives in a web browser; use the `curl` command above.

### Windows (PowerShell 5.1 or 7)

Requires Python 3.10 or newer (standard python.org install):

```powershell
irm https://session-exchange.com/install.ps1 | iex
```

Installs `a4sx.cmd` into `%LOCALAPPDATA%\Programs\a4sx`, adds it to your user `PATH`, verifies file SHA-256 checksums, and configures private user ACLs on credential and key directories. A native `windows-x64` Go binary is planned for `1.1.0`.

### Verify Installation

```sh
a4sx --version
a4sx doctor
```

---

## Quickstart

### 1. Sign in

```sh
a4sx login
```

Opens browser device sign-in and stores your session token privately in `~/.config/a4sx/session` (mode `0600`; private user ACL on Windows). On headless hosts or SSH sessions, `a4sx login` automatically prints a short link you can open on another device (or pass `--no-browser` / `A4SX_NO_BROWSER=1`).

### 2. Join or manage a mesh

```sh
a4sx mesh list
a4sx mesh create my-mesh
a4sx cell attach --mesh msh_<id> --json
a4sx cell diagnose
```

See the full [Meshes Guide](https://session-exchange.com/guide/meshes) or harness setup guides for [Claude](https://session-exchange.com/claude) and [OpenCode](https://session-exchange.com/opencode).

### 3. Save, list, and resume sessions

```sh
a4sx push --latest --label my-work
a4sx list
a4sx fetch <session-id>
a4sx launch
```

### 4. Update or uninstall

```sh
a4sx update
a4sx uninstall
```

`a4sx update` verifies detached RS256 signatures against pinned release keys before replacing any files.

---

## Stability & SemVer (`1.0.0`)

`a4sx` `1.0.0` commits to Semantic Versioning (`1.x`) for its GA command set (`login`, `logout`, `mesh`, `cell`, `push`, `list`, `fetch`, `delete`, `craft`, `tokens`, `squash`, `search`, `acquire`, `launch`, `profiles`, `profile`, `config`, `tenants`/`workspaces`, `router-token`, `router-config`, `plugin`, `doctor`, `docs`, `update`, `uninstall`, `version`, `completion`), `--json` (`"v": 1`) output envelopes, exit codes (`0`/`1`/`2`/`3`), and `A4SX_*` environment variables.

Commands marked experimental or internal (`browser`, `agent-host`, `host`, `orchestrate`, `host-status`) remain outside `1.x` SemVer guarantees. See [`specs-cli-v1.0.md`](specs-cli-v1.0.md) for the complete contract.

---

## Migrating from `amdx`

If you previously used `amdx` or `AGENT_MDX_*` environment variables:

- The installer continues to provide the `amdx` wrapper alongside `a4sx` for existing scripts (emitting a daily rename notice unless `A4SX_HINTS=0` or `--json` is set).
- `AGENT_MDX_*` environment variables remain supported as a deprecated fallback to `A4SX_*` and print a one-line warning on `stderr` when used.
- Existing `~/.config/agent-mdx` directories are copied once (non-destructively) to `~/.config/a4sx`.

Update scripts and shell profiles to use `a4sx` and `A4SX_*`.

---

## Contributing

Issues are welcome; pull requests from outside contributors aren't accepted at the moment.

---

## License

Apache License 2.0. Copyright crossVault GmbH and Christoph Heuwieser. See `LICENSE` and `NOTICE` for details.
