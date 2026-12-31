#!/usr/bin/env python3
"""Automated empty-home tests for tools/linux_unattended_setup.sh across all 4 Linux programs."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from tests._netguard import guarded_env

REPO_ROOT = Path(__file__).resolve().parents[1]
SETUP_SCRIPT = REPO_ROOT / "tools" / "linux_unattended_setup.sh"

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux systemd unattended setup test")

PROGRAMS = [
    ("claude-code", "claude-stream", "a4sx-cell-bot-cc.service", "bot-cc"),
    ("codex", "codex", "a4sx-cell-bot-codex.service", "bot-codex"),
    ("opencode", "opencode", "a4sx-cell-bot-oc.service", "bot-oc"),
    ("grok-build", "grok", "a4sx-grok-bot-grok.service", "bot-grok"),
]


def _make_fake_a4sx(bin_dir: Path) -> Path:
    """Create a self-contained stub a4sx binary for fast container-free unit tests."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    exe = bin_dir / "a4sx"
    exe.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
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
    printf '{"ok":true,"install_dir":"%s"}\\n' "$dir"
    ;;
  plugin)
    shift
    [ "${1:-}" = "install" ] || exit 2
    shift
    target="${1:-}"
    case "$target" in
      claude-code)
        p="${XDG_STATE_HOME:-$HOME/.local/state}/a4sx/claude-code-plugin/.claude-plugin/marketplace.json"
        mkdir -p "$(dirname "$p")"
        printf '{"name":"a4sx-mesh"}\\n' > "$p"
        ;;
      codex)
        p="${CODEX_HOME:-$HOME/.codex}/config.toml"
        mkdir -p "$(dirname "$p")"
        printf '[mcp_servers.a4sx]\\ncommand = "a4sx"\\n' > "$p"
        printf '{"harness":"codex","config_path":"%s","installed":true}\\n' "$p"
        ;;
      opencode)
        p="${OPENCODE_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/opencode/opencode.json}"
        mkdir -p "$(dirname "$p")"
        printf '{"mcp":{"servers":{"a4sx-mesh":{"type":"local","disabled":false}}}}\\n' > "$p"
        printf '{"harness":"opencode","config_path":"%s","installed":true}\\n' "$p"
        ;;
      grok)
        p="${GROK_HOME:-$HOME/.grok}/config.toml"
        mkdir -p "$(dirname "$p")"
        printf '[mcp_servers.a4sx-mesh]\\ncommand = "a4sx"\\n' > "$p"
        printf '{"harness":"grok","config_path":"%s","installed":true}\\n' "$p"
        ;;
      *)
        exit 2
        ;;
    esac
    ;;
  *)
    printf 'stub-a4sx %s\\n' "$*"
    ;;
esac
""",
        encoding="utf-8",
    )
    os.chmod(exe, 0o755)
    return exe


@pytest.mark.parametrize("program,want_harness,want_unit,cell_name", PROGRAMS)
def test_one_command_empty_home_all_four_programs(tmp_path: Path, program: str, want_harness: str, want_unit: str, cell_name: str) -> None:
    empty_home = tmp_path / f"home-{cell_name}"
    fake_src = _make_fake_a4sx(tmp_path / "src-bin")

    # Run with a clean minimal environment (empty home) and closed stdin.
    clean_env = {
        "HOME": str(empty_home),
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "USER": "testbot",
    }
    proc = subprocess.run(
        [
            "bash",
            str(SETUP_SCRIPT),
            "--program",
            program,
            "--cell",
            cell_name,
            "--mesh",
            "msh_old",
            "--a4sx-bin",
            str(fake_src),
            "--auto-update",
            "--no-start",
            "--json",
        ],
        env=guarded_env(clean_env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"setup failed: stdout={proc.stdout!r} stderr={proc.stderr!r}"
    doc = json.loads(proc.stdout)
    assert doc["ok"] is True
    assert doc["harness"] == want_harness
    assert doc["cell"] == cell_name
    assert doc["mesh"] == "msh_old"
    assert doc["plugin_installed"] is True
    assert doc["unit_name"] == want_unit
    assert doc["watchdog_unit"] == "a4sx-watchdog.service"
    assert doc["auto_update_timer"] == "a4sx-update.timer"
    assert doc["started"] is False
    assert Path(doc["plugin_config_path"]).is_file()

    unit_path = Path(doc["unit_path"])
    assert unit_path.is_file()
    assert stat.S_IMODE(unit_path.stat().st_mode) == 0o600
    unit_text = unit_path.read_text(encoding="utf-8")
    for expected in (
        "# Managed by a4sx",
        "Restart=on-failure",
        "RestartPreventExitStatus=78",
        "StandardInput=null",
        "UMask=0077",
        'Environment="A4SX_NON_INTERACTIVE=1"',
        'Environment="CI=1"',
        'Environment="TERM=dumb"',
        f'"--cell" "{cell_name}"',
        '"--mesh" "msh_old"',
        f'"--harness" "{want_harness}"',
    ):
        assert expected in unit_text

    # Running the generated runner with missing credentials and closed stdin must exit 78 immediately (never hang).
    runner_path = Path(doc["runner_path"])
    assert runner_path.is_file()
    assert stat.S_IMODE(runner_path.stat().st_mode) == 0o700
    r_missing = subprocess.run(
        [str(runner_path), "launch", "--cell", cell_name, "--mesh", "msh_old", "--harness", want_harness],
        env=guarded_env(clean_env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert r_missing.returncode == 78
    assert "exit 78" in r_missing.stderr

    # With a stop-mark present, even with A4SX_AUTH_TOKEN set, runner must exit 78 (stop stays stopped).
    stop_mark = empty_home / ".local/state/a4sx/cc-attach" / f"stopped-{cell_name}"
    stop_mark.parent.mkdir(parents=True, exist_ok=True)
    stop_mark.write_text("stopped\n", encoding="utf-8")
    r_stopped = subprocess.run(
        [str(runner_path), "launch", "--cell", cell_name, "--mesh", "msh_old", "--harness", want_harness],
        env=guarded_env({**clean_env, "A4SX_AUTH_TOKEN": "tok_dummy"}),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert r_stopped.returncode == 78
    assert "stopped" in r_stopped.stderr

    # Removing stop-mark with credentials present execs cleanly without blocking.
    stop_mark.unlink()
    r_ok = subprocess.run(
        [str(runner_path), "launch", "--cell", cell_name, "--mesh", "msh_old", "--harness", want_harness],
        env=guarded_env({**clean_env, "A4SX_AUTH_TOKEN": "tok_dummy"}),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert r_ok.returncode == 0
    assert f"--cell {cell_name} --mesh msh_old --harness {want_harness}" in r_ok.stdout


def test_unattended_setup_rejects_systemd_unit_injection_and_relative_paths(tmp_path: Path) -> None:
    empty_home = tmp_path / "home-inj"
    fake_src = _make_fake_a4sx(tmp_path / "src-bin")
    clean_env = {
        "HOME": str(empty_home),
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "USER": "testbot",
    }
    bad_cases = [
        (["--mesh", "msh_ok\nExecStartPre=/bin/evil"], "newline in --mesh"),
        (["--workdir", f"{empty_home}\nExecStartPre=/bin/evil"], "newline in --workdir"),
        (["--env-file", f"{empty_home}/env\nExecStartPre=/bin/evil"], "newline in --env-file"),
        (["--workdir", "relative/workdir"], "relative --workdir"),
        (["--env-file", "relative/envfile"], "relative --env-file"),
    ]
    for extra_args, label in bad_cases:
        proc = subprocess.run(
            [
                "bash",
                str(SETUP_SCRIPT),
                "--program", "codex",
                "--cell", "bot-inj",
                "--a4sx-bin", str(fake_src),
                "--no-start",
                "--json",
                *extra_args,
            ],
            env=guarded_env(clean_env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 78, f"{label}: expected exit 78, got rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}"


def test_unattended_setup_escapes_percent_refuses_symlink_dir_and_foreign_unit_and_no_watchdog(tmp_path: Path) -> None:
    empty_home = tmp_path / "home-hardened"
    fake_src = _make_fake_a4sx(tmp_path / "src-bin")
    clean_env = {
        "HOME": str(empty_home),
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "USER": "testbot",
    }

    # 1. Symlinked systemd/user dir must be refused (exit 78).
    evil_target = tmp_path / "evil-target"
    evil_target.mkdir()
    sd_parent = empty_home / ".config" / "systemd"
    sd_parent.mkdir(parents=True)
    (sd_parent / "user").symlink_to(evil_target)
    p_sym = subprocess.run(
        [
            "bash", str(SETUP_SCRIPT),
            "--program", "codex", "--cell", "bot-sym",
            "--a4sx-bin", str(fake_src), "--no-start", "--json",
        ],
        env=guarded_env(clean_env), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
    )
    assert p_sym.returncode == 78, f"expected symlink systemd/user refused, got {p_sym.returncode}: {p_sym.stderr}"
    assert list(evil_target.iterdir()) == []

    # Replace symlink with real directory for remaining checks.
    (sd_parent / "user").unlink()
    (sd_parent / "user").mkdir()

    # 2. Existing non-a4sx unit at target path must NOT be clobbered.
    foreign_unit = sd_parent / "user" / "a4sx-cell-bot-foreign.service"
    foreign_body = "[Unit]\nDescription=My personal service\n[Service]\nExecStart=/usr/bin/my-app\n"
    foreign_unit.write_text(foreign_body, encoding="utf-8")
    p_for = subprocess.run(
        [
            "bash", str(SETUP_SCRIPT),
            "--program", "codex", "--cell", "bot-foreign",
            "--a4sx-bin", str(fake_src), "--no-start", "--json",
        ],
        env=guarded_env(clean_env), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
    )
    assert p_for.returncode == 78, f"expected foreign unit refused, got {p_for.returncode}: {p_for.stderr}"
    assert foreign_unit.read_text(encoding="utf-8") == foreign_body

    # 3. Percent sign in --workdir / --env-file escaped to %% and --no-watchdog omits Wants=a4sx-watchdog.service.
    pct_work = empty_home / "work%100"
    pct_env = empty_home / "creds%u.env"
    p_ok = subprocess.run(
        [
            "bash", str(SETUP_SCRIPT),
            "--program", "codex", "--cell", "bot-nowd",
            "--workdir", str(pct_work),
            "--env-file", str(pct_env),
            "--a4sx-bin", str(fake_src),
            "--no-watchdog", "--no-start", "--json",
        ],
        env=guarded_env(clean_env), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
    )
    assert p_ok.returncode == 0, f"setup failed: {p_ok.stderr}"
    doc = json.loads(p_ok.stdout)
    unit_text = Path(doc["unit_path"]).read_text(encoding="utf-8")
    assert f"WorkingDirectory={str(pct_work).replace('%', '%%')}\n" in unit_text
    assert f"EnvironmentFile=-{str(pct_env).replace('%', '%%')}\n" in unit_text
    assert "Wants=a4sx-watchdog.service" not in unit_text
    assert "a4sx-watchdog.service" not in unit_text


@pytest.mark.parametrize("program,want_harness,want_unit,cell_name", PROGRAMS)
def test_unattended_setup_dollar_in_env_not_doubled_but_execstart_doubled(
    tmp_path: Path, program: str, want_harness: str, want_unit: str, cell_name: str
) -> None:
    base = tmp_path / f"dir$dollar-{cell_name}"
    home = base / "home$u"
    cfg_home = base / "cfg$1"
    state_home = base / "state$2"
    install_dir = base / "bin$3"
    home.mkdir(parents=True)
    fake_bin = _make_fake_a4sx(tmp_path / f"src-bin-{cell_name}")

    res = subprocess.run(
        [
            "bash",
            str(SETUP_SCRIPT),
            "--program", program,
            "--cell", cell_name,
            "--a4sx-bin", str(fake_bin),
            "--install-dir", str(install_dir),
            "--config-home", str(cfg_home),
            "--state-home", str(state_home),
            "--no-start",
            "--json",
        ],
        env=guarded_env({
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "USER": "testbot",
        }),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"stderr={res.stderr} stdout={res.stdout}"
    unit_text = (cfg_home / "systemd" / "user" / want_unit).read_text(encoding="utf-8")
    # Environment= MUST NOT double $ to $$
    assert f'Environment="HOME={home}"' in unit_text
    assert f'Environment="XDG_CONFIG_HOME={cfg_home}"' in unit_text
    assert f'Environment="XDG_STATE_HOME={state_home}"' in unit_text
    assert 'HOME=' in unit_text and '$$' not in [ln for ln in unit_text.splitlines() if ln.startswith("Environment=")][3]
    # ExecStart= MUST double $ to $$
    exec_lines = [ln for ln in unit_text.splitlines() if ln.startswith("ExecStart=")]
    assert len(exec_lines) == 1
    assert f"dir$$dollar-{cell_name}" in exec_lines[0] and "state$$2" in exec_lines[0]
    assert f'"--harness" "{want_harness}"' in exec_lines[0]


@pytest.mark.parametrize("program,_want_harness,_want_unit,cell_name", PROGRAMS)
def test_unattended_setup_symlink_default_config_exits_before_plugin_install(
    tmp_path: Path, program: str, _want_harness: str, _want_unit: str, cell_name: str
) -> None:
    home = tmp_path / f"home-{cell_name}"
    home.mkdir()
    real_target = tmp_path / f"real-config-{cell_name}"
    real_target.mkdir()
    (home / ".config").symlink_to(real_target)

    log_file = tmp_path / f"a4sx-calls-{cell_name}.log"
    fake_bin = tmp_path / f"src-bin-{cell_name}" / "a4sx"
    fake_bin.parent.mkdir(parents=True)
    fake_bin.write_text(
        f"#!/usr/bin/env bash\necho \"$*\" >> {str(log_file)!r}\nexit 0\n",
        encoding="utf-8",
    )
    fake_bin.chmod(0o755)

    res = subprocess.run(
        [
            "bash",
            str(SETUP_SCRIPT),
            "--program", program,
            "--cell", cell_name,
            "--a4sx-bin", str(fake_bin),
            "--no-start",
        ],
        env=guarded_env({
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "USER": "testbot",
        }),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 78, f"expected exit 78 on symlink ~/.config, got {res.returncode} stderr={res.stderr}"
    assert "refusing symlink directory" in res.stderr
    assert not log_file.exists(), f"fake a4sx was called before symlink check! calls={log_file.read_text()}"
    assert not (home / ".codex").exists()
    assert not (home / ".grok").exists()


def test_unattended_setup_help_mentions_auto_restart() -> None:
    res = subprocess.run(
        ["bash", str(SETUP_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0
    out = res.stdout.lower()
    assert "--no-start" in out
    assert "systemd user units" in out
    assert "automatically comes back after every restart" in out


def test_unattended_runner_clean_exit_ignores_stale_peers_auth_error(tmp_path: Path) -> None:
    """A clean exit (rc=0) must not be turned into exit 78 by a stale auth_error left in peers.json."""
    home = tmp_path / "home-stale-auth"
    fake_src = _make_fake_a4sx(tmp_path / "src-bin-stale")
    clean_env = {
        "HOME": str(home),
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "USER": "testbot",
    }
    setup = subprocess.run(
        [
            "bash",
            str(SETUP_SCRIPT),
            "--program", "codex",
            "--cell", "stale-bot",
            "--mesh", "msh_stale",
            "--a4sx-bin", str(fake_src),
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
    peers_json = home / ".local/state/a4sx/peers.json"
    peers_json.parent.mkdir(parents=True, exist_ok=True)
    peers_json.write_text('{"publish":{"auth_error":"member_token_invalid"}}\n', encoding="utf-8")

    r = subprocess.run(
        [doc["runner_path"], "launch", "--cell", "stale-bot", "--mesh", "msh_stale", "--harness", "codex"],
        env=guarded_env({**clean_env, "A4SX_AUTH_TOKEN": "refreshed_tok"}),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert r.returncode == 0, f"expected clean exit 0, got {r.returncode}: {r.stderr}"
    st = json.loads(Path(doc["status_path"]).read_text(encoding="utf-8"))
    assert st["state"] == "stopped"
    assert st["reason"] == "clean_exit"
    assert st["waiting_for"] == ""


def test_unattended_setup_reports_systemctl_enable_failure(tmp_path: Path) -> None:
    """If systemctl --user enable --now fails for the cell unit, setup must emit an actionable error."""
    home = tmp_path / "home-sd-fail"
    runtime_dir = tmp_path / "run-sd-fail"
    runtime_dir.mkdir()
    fake_src = _make_fake_a4sx(tmp_path / "src-bin-sd-fail")
    fake_bin = tmp_path / "fake-systemctl"
    fake_bin.mkdir()
    sc = fake_bin / "systemctl"
    sc.write_text(
        """#!/usr/bin/env bash
if [ "${2:-}" = "daemon-reload" ]; then exit 0; fi
if [ "${2:-}" = "enable" ] && [[ "${4:-}" == a4sx-cell-* ]]; then
  echo "Unit file invalid" >&2
  exit 1
fi
exit 0
""",
        encoding="utf-8",
    )
    os.chmod(sc, 0o755)
    env = {
        "HOME": str(home),
        "XDG_RUNTIME_DIR": str(runtime_dir),
        "PATH": f"{fake_bin}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "USER": "testbot",
    }
    res = subprocess.run(
        [
            "bash",
            str(SETUP_SCRIPT),
            "--program", "codex",
            "--cell", "sd-fail-bot",
            "--mesh", "msh_sd",
            "--a4sx-bin", str(fake_src),
            "--no-watchdog",
            "--json",
        ],
        env=guarded_env(env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 78, f"expected exit 78, got {res.returncode}: {res.stderr}"
    assert "failed to enable/start a4sx-cell-sd-fail-bot.service" in res.stderr
    assert "Unit file invalid" in res.stderr
