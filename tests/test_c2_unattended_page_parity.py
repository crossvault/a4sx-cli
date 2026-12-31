#!/usr/bin/env python3
"""C2 / G3: Page-vs-program parity and failure-mode tests for unattended Linux cells across all 4 programs."""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from tests._netguard import guarded_env

REPO_ROOT = Path(__file__).resolve().parents[1]
SETUP_SCRIPT = REPO_ROOT / "tools" / "linux_unattended_setup.sh"
GUIDE_PATH = REPO_ROOT / "docs" / "guides" / "unattended.md"

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux unattended server test")

PROGRAMS = [
    ("claude-code", "claude-stream", "a4sx-cell-"),
    ("codex", "codex", "a4sx-cell-"),
    ("opencode", "opencode", "a4sx-cell-"),
    ("grok", "grok", "a4sx-grok-"),
]


def _make_stub_a4sx(bin_dir: Path, launch_body: str) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    exe = bin_dir / "a4sx"
    exe.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
case "${{1:-}}" in
  install)
    dir=""
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        --dir) dir="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    mkdir -p "$dir"
    cp "$0" "$dir/a4sx"
    chmod 0755 "$dir/a4sx"
    printf '{{"ok":true,"install_dir":"%s"}}\n' "$dir"
    ;;
  plugin)
    shift
    [ "${{1:-}}" = "install" ] || exit 2
    shift
    target="${{1:-}}"
    case "$target" in
      claude-code)
        p="${{XDG_STATE_HOME:-$HOME/.local/state}}/a4sx/claude-code-plugin/.claude-plugin/marketplace.json"
        mkdir -p "$(dirname "$p")"
        printf '{{"name":"a4sx-mesh"}}\n' > "$p"
        ;;
      codex)
        p="${{CODEX_HOME:-$HOME/.codex}}/config.toml"
        mkdir -p "$(dirname "$p")"
        printf '[mcp_servers.a4sx-mesh]\ncommand = "a4sx"\n' > "$p"
        printf '{{"harness":"codex","config_path":"%s","installed":true}}\n' "$p"
        ;;
      opencode)
        p="${{OPENCODE_CONFIG:-${{XDG_CONFIG_HOME:-$HOME/.config}}/opencode/opencode.json}}"
        mkdir -p "$(dirname "$p")"
        printf '{{"mcp":{{"servers":{{"a4sx-mesh":{{"type":"local","disabled":false}}}}}}}}\n' > "$p"
        printf '{{"harness":"opencode","config_path":"%s","installed":true}}\n' "$p"
        ;;
      grok)
        p="${{GROK_HOME:-$HOME/.grok}}/config.toml"
        mkdir -p "$(dirname "$p")"
        printf '[mcp_servers.a4sx-mesh]\ncommand = "a4sx"\n' > "$p"
        printf '{{"harness":"grok","config_path":"%s","installed":true}}\n' "$p"
        ;;
      *)
        exit 2
        ;;
    esac
    ;;
  launch)
{launch_body}
    ;;
  *)
    printf 'stub %s\n' "$*"
    ;;
esac
""",
        encoding="utf-8",
    )
    os.chmod(exe, 0o755)
    return exe


def test_unattended_guide_and_setup_script_say_the_same() -> None:
    """Every flag, program one-paste line, unit name, path, exit code, and waiting_for state matches verbatim."""
    assert GUIDE_PATH.is_file(), f"Missing unattended guide: {GUIDE_PATH}"
    guide = GUIDE_PATH.read_text(encoding="utf-8")
    script = SETUP_SCRIPT.read_text(encoding="utf-8")

    # 1. Every CLI flag documented in tools/linux_unattended_setup.sh usage() must appear in docs/guides/unattended.md.
    usage_match = re.search(r"cat <<'EOF'\n(.*?)\nEOF", script, re.S)
    assert usage_match is not None
    script_flags = sorted(set(re.findall(r"--[a-z][a-z0-9-]*", usage_match.group(1))))
    script_flags = [f for f in script_flags if f != "--help"]
    for flag in script_flags:
        assert flag in guide, f"Flag {flag} from linux_unattended_setup.sh is missing from docs/guides/unattended.md"

    # 2. All 4 programs must have explicit one-paste commands and plugin config paths in docs/guides/unattended.md.
    for prog_token in (
        "--program claude-code",
        "--program codex",
        "--program opencode",
        "--program grok",
        ".claude-plugin/marketplace.json",
        ".codex/config.toml",
        "opencode/opencode.json",
        ".grok/config.toml",
        "a4sx-cell-",
        "a4sx-grok-",
        "Windows Server",
        "cell autostart on --as <cell-name> --json",
    ):
        assert prog_token in guide, f"Missing G3 multi-program token {prog_token!r} in docs/guides/unattended.md"
    assert "cell autostart on --cell" not in guide, "docs/guides/unattended.md must use --as, not --cell, for cell autostart"

    # 3. Core hardening directives, exit code, paths, and waiting_for values must appear in BOTH.
    shared_tokens = (
        "linux_unattended_setup.sh",
        "Restart=on-failure",
        "RestartSec=5",
        "RestartPreventExitStatus=78",
        "StartLimitIntervalSec=120",
        "StartLimitBurst=10",
        "StandardInput=null",
        "UMask=0077",
        "A4SX_NON_INTERACTIVE=1",
        "WantedBy=default.target",
        "a4sx-watchdog.service",
        "a4sx-update.service",
        "a4sx-update.timer",
        "loginctl enable-linger",
        "sign-in",
        "manual-start",
        "service-restart",
        "missing_credentials",
        "stopped_marker",
        "auth_expired",
        "waiting_for",
        "remediation",
        "status.json",
    )
    for tok in shared_tokens:
        assert tok in guide, f"Missing token {tok!r} in docs/guides/unattended.md"
        assert tok in script, f"Missing token {tok!r} in tools/linux_unattended_setup.sh"


@pytest.mark.parametrize("program,harness,unit_prefix", PROGRAMS)
def test_unattended_runner_surfaces_remote_status_on_expired_signin_401(
    tmp_path: Path, program: str, harness: str, unit_prefix: str
) -> None:
    """Simulated expired sign-in / 401 writes waiting_for=sign-in and exits 78 (no restart loop) for all 4 programs."""
    home = tmp_path / f"home-auth-{program}"
    launch_body = """    mkdir -p "$XDG_STATE_HOME/a4sx"
    printf '{"publish":{"auth_error":"member_token_invalid"}}\n' > "$XDG_STATE_HOME/a4sx/peers.json"
    echo "HTTP 401 member_token_invalid" >&2
    exit 1"""
    stub = _make_stub_a4sx(tmp_path / f"src-{program}", launch_body)
    clean_env = {
        "HOME": str(home),
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "USER": "testbot",
    }
    setup = subprocess.run(
        [
            "bash", str(SETUP_SCRIPT),
            "--program", program,
            "--cell", "server-bot",
            "--mesh", "msh_c2",
            "--a4sx-bin", str(stub),
            "--no-start",
            "--json",
        ],
        env=guarded_env(clean_env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert setup.returncode == 0, setup.stderr
    doc = json.loads(setup.stdout)
    assert doc["unit_name"] == f"{unit_prefix}server-bot.service"
    runner = Path(doc["runner_path"])
    status_path = Path(doc["status_path"])

    # 1. Missing credentials -> exit 78 + status JSON waiting_for="sign-in"
    r_miss = subprocess.run(
        [str(runner), "launch", "--cell", "server-bot", "--mesh", "msh_c2", "--harness", harness],
        env=guarded_env(clean_env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert r_miss.returncode == 78
    assert status_path.is_file()
    assert stat.S_IMODE(status_path.stat().st_mode) == 0o600
    st1 = json.loads(status_path.read_text(encoding="utf-8"))
    assert st1["state"] == "waiting"
    assert st1["waiting_for"] == "sign-in"
    assert st1["reason"] == "missing_credentials"
    assert "a4sx login --no-browser" in st1["remediation"]

    # 2. Token present, but server returns 401 -> peers.json auth_error -> runner exits 78 (stops loop) + status JSON
    r_401 = subprocess.run(
        [str(runner), "launch", "--cell", "server-bot", "--mesh", "msh_c2", "--harness", harness],
        env=guarded_env({**clean_env, "A4SX_AUTH_TOKEN": "expired_tok"}),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert r_401.returncode == 78
    assert "waiting for sign-in (member_token_invalid)" in r_401.stderr
    st2 = json.loads(status_path.read_text(encoding="utf-8"))
    assert st2["state"] == "waiting"
    assert st2["waiting_for"] == "sign-in"
    assert st2["reason"] == "member_token_invalid"
    assert f"systemctl --user restart {unit_prefix}server-bot.service" in st2["remediation"]


@pytest.mark.parametrize("program,harness,unit_prefix", PROGRAMS)
def test_unattended_runner_fails_loudly_without_corrupting_cells_json_when_state_unwritable(
    tmp_path: Path, program: str, harness: str, unit_prefix: str
) -> None:
    """When state dir cannot be written (e.g., ENOSPC / read-only), runner fails loudly (exit 1) and preserves cells.json."""
    home = tmp_path / f"home-disk-{program}"
    stub = _make_stub_a4sx(tmp_path / f"src-disk-{program}", "    exit 0")
    clean_env = {
        "HOME": str(home),
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "USER": "testbot",
    }
    setup = subprocess.run(
        [
            "bash", str(SETUP_SCRIPT),
            "--program", program,
            "--cell", "disk-bot",
            "--mesh", "msh_c2",
            "--a4sx-bin", str(stub),
            "--no-start",
            "--json",
        ],
        env=guarded_env(clean_env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert setup.returncode == 0, setup.stderr
    doc = json.loads(setup.stdout)
    assert doc["unit_name"] == f"{unit_prefix}disk-bot.service"
    runner = Path(doc["runner_path"])
    status_path = Path(doc["status_path"])
    cells_json = home / ".local/state/a4sx/cells.json"
    cells_original = '{"v":1,"default":null,"cells":[]}\n'
    cells_json.write_text(cells_original, encoding="utf-8")

    # Lock unattended dir read-only to simulate unwritable/full state volume deterministically without root.
    unattended_dir = status_path.parent
    os.chmod(unattended_dir, 0o500)
    try:
        r_fail = subprocess.run(
            [str(runner), "launch", "--cell", "disk-bot", "--mesh", "msh_c2", "--harness", harness],
            env=guarded_env({**clean_env, "A4SX_AUTH_TOKEN": "valid_tok"}),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert r_fail.returncode == 1
        assert "ENOSPC" in r_fail.stderr
        assert cells_json.read_text(encoding="utf-8") == cells_original
    finally:
        os.chmod(unattended_dir, 0o700)

    # Once writable again, runner recovers cleanly!
    r_ok = subprocess.run(
        [str(runner), "launch", "--cell", "disk-bot", "--mesh", "msh_c2", "--harness", harness],
        env=guarded_env({**clean_env, "A4SX_AUTH_TOKEN": "valid_tok"}),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert r_ok.returncode == 0
    assert cells_json.read_text(encoding="utf-8") == cells_original
