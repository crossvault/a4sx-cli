# Unattended Linux Server Guide (Headless Cell Without a Person)

Run a **Claude Code** (`claude-code`), **Codex** (`codex`), **OpenCode** (`opencode`), or **Grok** (`grok`) cell on a rented Linux server or container **without a person at the keyboard**. One command registers the program plugin (including OpenCode v2 `mcp.servers` schema), writes hardened `0600` `systemd --user` units and a `0700` non-interactive runner, and starts the cell so it survives server restarts, full disks, and expired sign-ins while surfacing what it is waiting for from afar.

> **Today this works for OpenCode only.** For Claude Code, Codex and Grok the script writes everything, but the Go version of `a4sx`, which it needs, can't start these cells yet, so the service stops with a message that says so. You can start such a cell in a terminal with the version that `install.sh` installs, for example `a4sx launch --harness codex --new-cell`.

## 1. One-Command Setup (From Nothing to a Running Cell)

The script needs the Go version of `a4sx`; the one that `install.sh` installs doesn't work here. There is no Go version for Linux to download yet, so build it on the server. You need `git` and [Go](https://go.dev/dl/):

```bash
git clone https://github.com/crossvault/a4sx-cli
cd a4sx-cli/ipcproxy-go
go build -o "$HOME/.local/share/a4sx-go/" ./cmd/a4sx ./cmd/a4sx-ipc-proxy
cd ..
```

Make this terminal use it for the `a4sx` commands on this page:

```bash
a4sx() { "$HOME/.local/share/a4sx-go/a4sx" "$@"; }
a4sx --version
```

The script is in the folder you are in now. `--install-dir` tells it where your `a4sx` is. Another `a4sx` on the server stays as it is.

On a fresh Linux account that isn't root, paste **one command** for your program:

### Claude Code (`claude-code`)

```bash
bash tools/linux_unattended_setup.sh --program claude-code --cell <cell-name> --mesh <mesh-id> --env-file "$HOME/.config/a4sx/cell.env" --install-dir "$HOME/.local/share/a4sx-go" --json
```

### Codex (`codex`)

```bash
bash tools/linux_unattended_setup.sh --program codex --cell <cell-name> --mesh <mesh-id> --env-file "$HOME/.config/a4sx/cell.env" --install-dir "$HOME/.local/share/a4sx-go" --json
```

### OpenCode (`opencode`)

```bash
bash tools/linux_unattended_setup.sh --program opencode --cell <cell-name> --mesh <mesh-id> --env-file "$HOME/.config/a4sx/cell.env" --install-dir "$HOME/.local/share/a4sx-go" --json
```

### Grok (`grok` / `grok-build`)

```bash
bash tools/linux_unattended_setup.sh --program grok --cell <cell-name> --mesh <mesh-id> --env-file "$HOME/.config/a4sx/cell.env" --install-dir "$HOME/.local/share/a4sx-go" --json
```

All supported flags of `tools/linux_unattended_setup.sh`:

| Flag | Default / Values | Purpose |
|---|---|---|
| `--program <name>` | Required: `claude-code`, `codex`, `opencode`, `grok` (`grok-build`) | Target agent program (`claude-code` maps to harness `claude-stream`) |
| `--cell <name>` | Required (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`) | Cell name used in unit and state filenames |
| `--mesh <id>` | `standalone` | Mesh ID to join |
| `--a4sx-bin <path>` | `a4sx` in `PATH` or `<install-dir>/a4sx` | Source `a4sx` binary to install into `--install-dir` |
| `--install-dir <dir>` | `$HOME/.local/bin` | Destination directory for installed `a4sx` binaries |
| `--config-home <dir>` | `${XDG_CONFIG_HOME:-$HOME/.config}` | Root for `systemd/user` unit files |
| `--state-home <dir>` | `${XDG_STATE_HOME:-$HOME/.local/state}` | Root for `a4sx` state, runner, and status files |
| `--workdir <dir>` | `$HOME` | `WorkingDirectory` for the cell service |
| `--env-file <path>` | Optional | Absolute path loaded via `EnvironmentFile=-<path>` for tokens/model endpoints |
| `--runner-exec <path>` | `<install-dir>/a4sx` | Override executable invoked by the cell runner |
| `--auto-update` | Off | Also install `a4sx-update.service` and `a4sx-update.timer`. Leave it out for now: the Go version can't update itself yet. To update it, pull and build it again |
| `--no-watchdog` | Off | Skip installing/enabling `a4sx-watchdog.service` |
| `--no-start` | Off | Write plugin config and units without calling `systemctl --user enable --now` |
| `--json` | Off | Emit machine-readable JSON result on stdout |

### Files Created

- **Installed binary:** `<install-dir>/a4sx` (with the commands above, the one you built)
- **Program plugin config:**
  - **Claude Code:** `$XDG_STATE_HOME/a4sx/claude-code-plugin/.claude-plugin/marketplace.json`
  - **Codex:** `~/.codex/config.toml` (`${CODEX_HOME:-$HOME/.codex}/config.toml`)
  - **OpenCode:** `~/.config/opencode/opencode.json` (`${OPENCODE_CONFIG:-$XDG_CONFIG_HOME/opencode/opencode.json}`, writes v2 `mcp.servers` schema when OpenCode 2.x is installed)
  - **Grok:** `~/.grok/config.toml` (`${GROK_HOME:-$HOME/.grok}/config.toml`)
- **Hardened runner (`0700`):** `$XDG_STATE_HOME/a4sx/unattended/<cell-name>-runner.sh`
- **Remote-visible status (`0600`):** `$XDG_STATE_HOME/a4sx/unattended/<cell-name>-status.json`
- **Cell systemd unit (`0600`):** `$XDG_CONFIG_HOME/systemd/user/a4sx-cell-<cell-name>.service` (`claude-code`, `codex`, `opencode`) or `$XDG_CONFIG_HOME/systemd/user/a4sx-grok-<cell-name>.service` (`grok`)
- **Host watchdog unit (`0600`):** `$XDG_CONFIG_HOME/systemd/user/a4sx-watchdog.service`
- **Optional auto-update timer (`0600`):** `$XDG_CONFIG_HOME/systemd/user/a4sx-update.service` and `a4sx-update.timer`

## 2. Survive Server Restarts (Boot & Logout)

The generated unit runs under `systemd --user` with:

- `WantedBy=default.target`
- `Restart=on-failure`
- `RestartSec=5`
- `RestartPreventExitStatus=78`
- `StartLimitIntervalSec=120` and `StartLimitBurst=10`
- `StandardInput=null`, `UMask=0077`, `A4SX_NON_INTERACTIVE=1`, `CI=1`, `TERM=dumb`

To keep user services running after SSH logout and start them automatically on reboot, enable systemd linger once on the server (the setup script prints `linger_hint` when linger is off):

```bash
loginctl enable-linger "$USER"
systemctl --user status a4sx-cell-<cell-name>.service
```

(For `grok`, check `a4sx-grok-<cell-name>.service`.)

## 3. Survive a Full Disk (`ENOSPC`)

- Both `a4sx` (`cells.json` via atomic temp-file + `fsync` + rename) and `tools/linux_unattended_setup.sh` (`write_atomic_file` / `write_status_atomic`) write through temporary files and clean them up on error.
- When `$XDG_STATE_HOME` reaches 100% capacity (`ENOSPC`), writes fail loudly without truncating or corrupting `cells.json` or existing systemd units.
- The runner exits non-zero (not `78`), so `systemd` retries after `RestartSec=5` and recovers automatically once disk space is freed.

Recovery after freeing disk space:

```bash
df -h "$HOME"
systemctl --user restart a4sx-cell-<cell-name>.service
a4sx mesh cells --json
```

## 4. Survive an Expired Sign-In (See From Afar What It Is Waiting For)

An unattended cell never hangs on a hidden terminal prompt and never spins in a tight crash loop when its sign-in expires or the server returns HTTP `401`:

1. When credentials are missing, a stop marker exists, or the cell records an `auth_error` in `peers.json` (or exits `78`), the runner atomically updates `$XDG_STATE_HOME/a4sx/unattended/<cell-name>-status.json` and exits `78`.
2. Because the unit sets `RestartPreventExitStatus=78`, `systemd` stops restarting the service immediately instead of spinning.
3. From afar (SSH, monitoring, or diagnostics), inspect what the cell is waiting for:

```bash
cat "${XDG_STATE_HOME:-$HOME/.local/state}/a4sx/unattended/<cell-name>-status.json"
a4sx cell diagnose --cell <cell-name> --json
```

Status file fields (`<cell-name>-status.json`):

- `state`: `running`, `waiting`, `restarting`, or `stopped`
- `waiting_for`:
  - `sign-in` — missing credentials or expired/revoked sign-in (`401` / `auth_error`)
  - `manual-start` — cell stopped via `$XDG_STATE_HOME/a4sx/cc-attach/stopped-<cell-name>`
  - `service-restart` — transient non-zero exit; `systemd` is restarting it
  - `""` (empty) — cell is running or exited cleanly
- `reason`: machine-readable code (for example `missing_credentials`, `unauthorized`, `member_token_invalid`, `instance_revoked`, `auth_expired`, `stopped_marker`)
- `remediation`: exact command to unblock the cell

To refresh sign-in on a headless server and bring the cell back online:

```bash
a4sx login --no-browser
systemctl --user restart a4sx-cell-<cell-name>.service
```

## 5. Windows Server Parity (Headless Windows Hosts)

`tools/linux_unattended_setup.sh` targets Linux `systemd --user`. On Windows Server (or a headless Windows host) without a person at the keyboard, use the Go version `a4sx.exe` (it comes with the **a4sx Mesh** desktop app, at `%LOCALAPPDATA%\Programs\a4sx\native\a4sx.exe`) with the same four programs (`claude-code`, `codex`, `opencode`, `grok`):

```powershell
$a4sx = "$env:LOCALAPPDATA\Programs\a4sx\native\a4sx.exe"
& $a4sx login --no-browser
& $a4sx plugin install claude-code
# For Codex, OpenCode, or Grok (--json is also supported):
# & $a4sx plugin install <codex|opencode|grok> --json
& $a4sx cell attach --harness <claude-code|codex|opencode|grok> --as <cell-name> --mesh <mesh-id> --json
& $a4sx cell autostart on --as <cell-name> --json
```

| Capability | Linux Server (`tools/linux_unattended_setup.sh`) | Windows Server (Native `a4sx.exe`) |
|---|---|---|
| Supported programs | `claude-code`, `codex`, `opencode`, `grok` | `claude-code`, `codex`, `opencode`, `grok` |
| Plugin config install | Automatic (`a4sx plugin install <program>`) | `a4sx plugin install <program>` (`--json` supported for `codex`, `opencode`, `grok`) |
| Start at boot / login | `systemd --user` + `loginctl enable-linger "$USER"` | `a4sx cell autostart on --as <cell-name>` (Windows Task Scheduler per-user logon task) |
| Headless sign-in | `a4sx login --no-browser` | `a4sx login --no-browser` |
| Diagnostics from afar | `<cell>-status.json` + `a4sx cell diagnose --cell <name> --json` | `a4sx cell diagnose --cell <name> --json` |
