"""CLI 0.30.7 (#2072, owner answer `herdr-env-in-cells` = A): where a cell registers its own restore command with
herdr, Claude Code in the cell runs without HERDR_ENV, HERDR_PANE_ID and HERDR_SOCKET_PATH, so herdr's own
Claude hook (linked into the cell with the user's settings.json since #2064) exits at once and can't claim the pane.

- a4sx read them first and still registers with them (pane id, socket, binary);
- herdr's other variables (HERDR_AGENT, HERDR_BIN_PATH, HERDR_WORKSPACE_ID, HERDR_TAB_ID) stay;
- outside herdr, and in a launch that isn't a cell, the harness env is unchanged.
Every test runs with a temp HOME and a temp CLAUDE_CONFIG_DIR.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import stat
import sys

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, ns, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import CODE, _launch, _launch_ns, _redeem_ok, launcher  # noqa: F401
from tests.test_cli_mesh_cell_first import CARD, REDEEM
from tests.test_cli_cell_resume_2036 import PID, SID, _hermetic, _registry  # noqa: F401
from tests.test_cli_herdr_restore_2057 import ARGV, WANT, _herdr_lines, _settle


@pytest.fixture(autouse=True)
def _no_host_is_sandbox(monkeypatch):
    """The restore command carries the caller's IS_SANDBOX (#2467): these tests must not read the host's (a
    reduced-isolation launch exports IS_SANDBOX=1). A test that needs it sets it itself."""
    monkeypatch.delenv("IS_SANDBOX", raising=False)


FAKE = """#!{py}
import json, os, sys
with open(os.environ["HERDR_FAKE_LOG"], "a") as f:
    f.write(json.dumps({{"argv": sys.argv[1:], "socket": os.environ.get("HERDR_SOCKET_PATH"),
                        "env": os.environ.get("HERDR_ENV")}}) + "\\n")
sys.exit(0)
"""
SOCK = "/run/user/1000/herdr/herdr.sock"
KEPT = {"HERDR_AGENT": "claude", "HERDR_WORKSPACE_ID": "w1", "HERDR_TAB_ID": "w1:t1"}


@pytest.fixture
def herdr(tmp_path, monkeypatch):
    """A fake herdr (named by HERDR_BIN_PATH, as herdr does) and a full herdr pane env; returns the calls."""
    b = tmp_path / "herdrbin"
    b.mkdir()
    exe = b / "herdr"
    exe.write_text(FAKE.format(py=sys.executable))
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    log = tmp_path / "herdr.log"
    # HERDR_FAKE_*: herdr gets a helper's env plus HERDR_* only (#2950), so the fake's own settings are HERDR_*
    monkeypatch.setenv("HERDR_FAKE_LOG", str(log))
    monkeypatch.setenv("HERDR_ENV", "1")
    monkeypatch.setenv("HERDR_PANE_ID", "w1:p2")
    monkeypatch.setenv("HERDR_SOCKET_PATH", SOCK)
    monkeypatch.setenv("HERDR_BIN_PATH", str(exe))
    for k, v in KEPT.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(amdx, "HERDR_RETRY_S", 0.0)

    def calls():   # the calls that change something in herdr (not the reads `--version` and `pane get`)
        every = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
        return [c for c in every if c["argv"] != ["--version"]
                and c["argv"][:2] not in (["pane", "get"], ["pane", "current"])   # #2463: `pane current` is a read
                and c["argv"][:2] not in (["pane", "rename"], ["pane", "report-metadata"])]   # #2289: display only
    return exe, calls


def _drive_cell(launcher, tmp_path, monkeypatch, seen):
    """test_cli_cell_resume_2036._drive, keeping the env the harness and the proxy are started with."""
    reg = launcher
    cwd = os.getcwd()
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    assert str(_launch(_launch_ns(tmp_path, cell="-"))) == "stop-at-ipc-preflight"

    def supervise(hargv, env, proxy_argv, proxy_env, **kw):
        seen.update(env=dict(env), proxy_env=dict(proxy_env))
        kw["holder"]["harness_pid"] = PID
        ov, tick = env["CLAUDE_CONFIG_DIR"], kw["extra_tick"]
        proj = pathlib.Path(ov, "projects", amdx._project_dir_name(cwd))
        proj.mkdir(parents=True, exist_ok=True)
        (proj / f"{SID}.jsonl").write_text(json.dumps({"sessionId": SID}) + "\n")
        _registry(ov, SID, cwd)
        tick()
        _settle(tick)
        return 0
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_mesh_launch_parts", lambda pre, pa, sp, h: (pa, (), None))
    monkeypatch.setattr(sys, "argv", ["a4sx"] + ARGV)
    sel = dict(reg.seen["sel"], mesh_id=MESH, registry="https://r.example")
    pre = {"name": "reviewer", "island": "isl", "mesh": sel, "proxy_path": str(tmp_path / "ipc_proxy.py"),
           "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None}
    return amdx._ipc_launch(pre, ["claude"], dict(os.environ), 4242, "s3cret", "")


def test_version():
    assert amdx.__version__ == "1.1.1"


def test_the_cells_claude_code_has_no_herdr_hook_env_and_a4sx_registered_with_what_it_read(
        launcher, tmp_path, monkeypatch, capsys, herdr):
    exe, calls = herdr
    seen: dict = {}
    assert _drive_cell(launcher, tmp_path, monkeypatch, seen) == 0
    env = seen["env"]
    assert not any(k in env for k in amdx.HERDR_HOOK_ENV)
    assert {k: env.get(k) for k in KEPT} == KEPT and env["HERDR_BIN_PATH"] == str(exe)   # no more than that
    (c,) = calls()   # a4sx itself, from outside: the pane id, herdr's socket and binary it read
    assert c["argv"][:3] == ["pane", "report-agent-session", "w1:p2"] and c["argv"][12:] == WANT
    assert c["socket"] == SOCK and c["env"] == "1"
    assert all(os.environ[k] for k in amdx.HERDR_HOOK_ENV)   # a4sx's own env is never changed
    assert seen["proxy_env"]["HERDR_PANE_ID"] == "w1:p2"     # only the harness loses them
    assert _herdr_lines(capsys.readouterr().err) == []


def test_herdrs_hook_is_a_no_op_with_that_env(tmp_path, herdr):
    """herdr's own hook script exits before any report without these three."""
    # A copy of the gate in herdr 0.9.5's src/integration/assets/claude/herdr-agent-state.sh (HERDR_INTEGRATION_VERSION
    # 11, lines 20-22; the .ps1 checks HERDR_ENV and HERDR_PANE_ID only). Re-check it when herdr changes that version.
    import subprocess
    hook = tmp_path / "hook.sh"
    hook.write_text('#!/bin/sh\nset -eu\ncat >/dev/null || true\n[ "${HERDR_ENV:-}" = "1" ] || exit 0\n'
                    '[ -n "${HERDR_SOCKET_PATH:-}" ] || exit 0\n[ -n "${HERDR_PANE_ID:-}" ] || exit 0\n'
                    'echo reported\n')
    env = dict(os.environ)
    assert subprocess.run(["sh", str(hook), "session"], env=env, input="", capture_output=True,
                          text=True).stdout == "reported\n"
    amdx._herdr_hide_from_harness(env)
    assert subprocess.run(["sh", str(hook), "session"], env=env, input="", capture_output=True,
                          text=True).stdout == ""


@pytest.mark.parametrize("unset", ["pane", "env"])
def test_not_in_herdr_the_env_is_unchanged(launcher, tmp_path, monkeypatch, herdr, unset):
    _exe, calls = herdr
    if unset == "pane":
        monkeypatch.delenv("HERDR_PANE_ID")
    else:
        monkeypatch.setenv("HERDR_ENV", "0")
    seen: dict = {}
    _drive_cell(launcher, tmp_path, monkeypatch, seen)
    assert calls() == []
    herdr_vars = {k: v for k, v in os.environ.items() if k.startswith("HERDR_")}
    assert {k: v for k, v in seen["env"].items() if k.startswith("HERDR_")} == herdr_vars


def test_no_herdr_binary_no_registration_and_the_env_is_unchanged(tmp_path, monkeypatch, herdr):
    monkeypatch.setenv("HERDR_BIN_PATH", str(tmp_path / "missing"))
    monkeypatch.setattr("shutil.which", lambda *a, **k: None)
    env = dict(os.environ)
    amdx._herdr_hide_from_harness(env)
    assert env == dict(os.environ)


def test_windows_registers_nothing_so_the_env_is_unchanged(monkeypatch, herdr):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    env = dict(os.environ)
    amdx._herdr_hide_from_harness(env)
    assert env == dict(os.environ)


def test_a_launch_that_is_not_a_cell_keeps_herdrs_env(tmp_path, monkeypatch, herdr):
    """--ipc-proxy without a cell: a4sx registers nothing with herdr there, so nothing is hidden."""
    _exe, calls = herdr
    seen = {}

    def supervise(hargv, env, proxy_argv, proxy_env, **kw):
        seen["env"] = dict(env)
        return 0
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    pre = {"name": "reviewer", "island": "isl", "mesh": None, "proxy_path": str(tmp_path / "ipc_proxy.py"),
           "sandbox": False, "config_path": None, "cfg": None, "rate": {}}
    assert amdx._ipc_launch(pre, ["claude"], dict(os.environ), 4242, "s3cret", "") == 0
    assert all(seen["env"][k] == os.environ[k] for k in amdx.HERDR_HOOK_ENV)
    assert calls() == []
