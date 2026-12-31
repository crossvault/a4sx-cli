"""Tests for #4270 Linux `mesh cell stop` + systemd Restart=always / RestartPreventExitStatus=78."""
from __future__ import annotations

import json
import os
import shlex
import signal
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
import amdx  # noqa: E402


def _make_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, 0o700)
    return p


def test_linux_pid_systemd_unit_parses_cgroup_v2_and_v1(tmp_path: Path) -> None:
    cg_agy = tmp_path / "cgroup_agy"
    cg_agy.write_text(
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/a4sx-agy-builder.service\n",
        encoding="utf-8",
    )
    assert amdx._linux_pid_systemd_unit(1234, cgroup_path=str(cg_agy)) == "a4sx-agy-builder.service"

    cg_grok = tmp_path / "cgroup_grok"
    cg_grok.write_text(
        "1:name=systemd:/user.slice/user-1000.slice/user@1000.service/a4sx-grok-worker-w1-deadbeef.service\n",
        encoding="utf-8",
    )
    assert amdx._linux_pid_systemd_unit(1234, cgroup_path=str(cg_grok)) == "a4sx-grok-worker-w1-deadbeef.service"

    cg_other = tmp_path / "cgroup_other"
    cg_other.write_text(
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/gnome-terminal-server.service\n",
        encoding="utf-8",
    )
    assert amdx._linux_pid_systemd_unit(1234, cgroup_path=str(cg_other)) is None


@pytest.mark.parametrize(
    "unit_name,cell_name,iid",
    [
        ("a4sx-grok-worker-wstop-deadbeef.service", "wstop", "ins_deadbeef"),
        ("a4sx-agy-astop.service", "astop", "ins_cafebabe"),
    ],
)
def test_mesh_cell_stop_linux_writes_mark_stops_systemd_unit_and_prints_autostart_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys, unit_name: str, cell_name: str, iid: str
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_STATE_HOME", str(_make_dir(tmp_path / "state")))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(_make_dir(tmp_path / "cfg")))

    events: list[tuple] = []
    real_mark = amdx._cell_attach_stop_mark_locked

    def spy_mark(mark_iid: str, on: bool) -> None:
        events.append(("stop_mark", mark_iid, on))
        real_mark(mark_iid, on)

    alive = {"on": True}

    def fake_stop_unit(u: str, *, systemctl_fn=None) -> bool:
        events.append(("systemctl_stop", u))
        alive["on"] = False
        return True

    def fake_signal(pid: int, start: str, sig: int):
        events.append(("signal", pid, sig))
        alive["on"] = False
        return None

    monkeypatch.setattr(amdx, "_cell_attach_stop_mark_locked", spy_mark)
    monkeypatch.setattr(amdx, "_linux_unit_for_launch_pid", lambda pid, c: unit_name)
    monkeypatch.setattr(amdx, "_linux_systemctl_stop_unit", fake_stop_unit)
    monkeypatch.setattr(amdx, "_mesh_signal_one", fake_signal)
    monkeypatch.setattr(
        amdx,
        "_proc_facts",
        lambda pid: {"pid": pid, "start": "100", "mine": True} if alive["on"] else None,
    )
    monkeypatch.setattr(
        amdx,
        "_linux_cell_enabled_autostart_units",
        lambda c, **kw: [unit_name],
    )

    c = {"name": cell_name, "instance_id": iid, "mesh_id": "msh_test"}
    t = {"launcher_pid": 54321, "launcher_start": "100"}
    rc = amdx._mesh_cell_stop_signal(c, t, win=False)
    assert rc == 0

    # Stop mark MUST be written BEFORE systemctl --user stop
    assert events[0] == ("stop_mark", iid, True)
    assert events[1] == ("systemctl_stop", unit_name)
    assert amdx._cell_attach_stopped(iid) is True

    out = capsys.readouterr().out
    assert f"«{cell_name}» stopped." in out
    assert unit_name in out
    assert f"systemctl --user disable --now {unit_name}" in out
    assert "sign-in/reboot" in out


def test_mesh_cell_stop_linux_fallback_sigterm_when_systemctl_stop_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_STATE_HOME", str(_make_dir(tmp_path / "state")))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(_make_dir(tmp_path / "cfg")))

    events: list[tuple] = []
    real_mark = amdx._cell_attach_stop_mark_locked

    def spy_mark(mark_iid: str, on: bool) -> None:
        events.append(("stop_mark", mark_iid, on))
        real_mark(mark_iid, on)

    alive = {"on": True}

    def fake_signal(pid: int, start: str, sig: int):
        events.append(("signal", pid, sig))
        alive["on"] = False
        return None

    iid = "ins_aabbccdd"
    monkeypatch.setattr(amdx, "_cell_attach_stop_mark_locked", spy_mark)
    monkeypatch.setattr(amdx, "_linux_unit_for_launch_pid", lambda pid, c: "a4sx-agy-fallback.service")
    monkeypatch.setattr(amdx, "_linux_systemctl_stop_unit", lambda u: (events.append(("systemctl_stop_fail", u)), False)[1])
    monkeypatch.setattr(amdx, "_mesh_signal_one", fake_signal)
    monkeypatch.setattr(
        amdx,
        "_proc_facts",
        lambda pid: {"pid": pid, "start": "200", "mine": True} if alive["on"] else None,
    )
    monkeypatch.setattr(amdx, "_linux_cell_enabled_autostart_units", lambda c, **kw: [])

    c = {"name": "fallback", "instance_id": iid, "mesh_id": "msh_test"}
    t = {"launcher_pid": 6001, "launcher_start": "200"}
    rc = amdx._mesh_cell_stop_signal(c, t, win=False)
    assert rc == 0
    assert events == [
        ("stop_mark", iid, True),
        ("systemctl_stop_fail", "a4sx-agy-fallback.service"),
        ("signal", 6001, signal.SIGTERM),
    ]
    assert amdx._cell_attach_stopped(iid) is True
    out = capsys.readouterr().out
    assert "will not come back at the next restart" in out


def test_grok_worker_automatic_start_exits_78_and_manual_clears_stop_mark(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_STATE_HOME", str(_make_dir(tmp_path / "state")))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(_make_dir(tmp_path / "cfg")))
    ghome = _make_dir(tmp_path / "gh")
    work = _make_dir(tmp_path / "work")
    auth = tmp_path / "auth.json"
    auth.write_text("{}", encoding="utf-8")
    monkeypatch.chdir(work)
    monkeypatch.setattr(amdx, "_grok_preflight", lambda: "/usr/bin/grok")
    monkeypatch.setattr(amdx, "_grok_auth_path", lambda cfg: str(auth))
    monkeypatch.setattr(amdx, "_grok_overlay", lambda name: str(ghome))
    monkeypatch.setattr(amdx, "_grok_write_overlay", lambda *a, **kw: None)
    monkeypatch.setattr(amdx, "_grok_leader_kill", lambda *a, **kw: None)
    monkeypatch.setattr(amdx, "_grok_purge_send_grants", lambda *a, **kw: [])
    monkeypatch.setattr(amdx, "_grok_auto_send", lambda a, c, n, ask=True: False)
    monkeypatch.setattr(amdx, "_linux_pid_systemd_unit", lambda pid, **kw: None)

    launched: list = []
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, argv, env, *rest: (launched.append(pre), 0)[1])

    iid = "ins_11223344"
    amdx._cell_attach_stop_mark_locked(iid, True)
    assert amdx._cell_attach_stopped(iid) is True

    cell = {"instance_id": iid, "mesh_id": "msh_test"}
    pre = {"name": "w-auto"}

    # 1) Automatic start via --grok-worker-as-allowed -> exits 78 and leaves stop mark intact
    args_auto = types.SimpleNamespace(
        mesh_cell=cell, grok_env=[], grok_worker=True, grok_always_approve=False,
        grok_worker_as_allowed=True, grok_worker_autostart=None, grok_ask_before_send=False,
    )
    assert amdx._launch_grok(args_auto, None, dict(pre)) == amdx.GROK_WORKER_EXIT_REFUSED
    assert launched == []
    assert amdx._cell_attach_stopped(iid) is True

    # 2) Automatic start via INVOCATION_ID even without as_allowed -> exits 78 and leaves stop mark intact
    monkeypatch.setenv("INVOCATION_ID", "systemd-inv-grok-1")
    args_inv = types.SimpleNamespace(
        mesh_cell=cell, grok_env=[], grok_worker=True, grok_always_approve=False,
        grok_worker_as_allowed=False, grok_worker_autostart=None, grok_ask_before_send=False,
    )
    assert amdx._launch_grok(args_inv, None, dict(pre)) == amdx.GROK_WORKER_EXIT_REFUSED
    assert launched == []
    assert amdx._cell_attach_stopped(iid) is True

    # 3) Manual start by person (no INVOCATION_ID, no as_allowed) -> clears stop mark and launches
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    monkeypatch.delenv("A4SX_AUTOSTART_SERVICE", raising=False)
    assert amdx._launch_grok(args_inv, None, dict(pre)) == 0
    assert len(launched) == 1
    assert amdx._cell_attach_stopped(iid) is False


def test_agy_launch_automatic_start_exits_78_and_manual_clears_stop_mark(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_STATE_HOME", str(_make_dir(tmp_path / "state")))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(_make_dir(tmp_path / "cfg")))
    home = _make_dir(tmp_path / "agy_home")
    logs = _make_dir(tmp_path / "agy_logs")
    monkeypatch.setattr(amdx, "_AGY_OWN", [str(home)])
    monkeypatch.setattr(amdx, "_AGY_APPROVE", [None])
    monkeypatch.setattr(amdx, "_agy_own_home_check", lambda h: None)
    monkeypatch.setattr(amdx, "_agy_own_policy", lambda a: None)
    monkeypatch.setattr(amdx, "_agy_own_lock", lambda h, n: None)
    monkeypatch.setattr(amdx, "_agy_own_state", lambda iid: str(logs))
    monkeypatch.setattr(amdx, "_agy_own_record_path", lambda iid: str(logs / "record.json"))
    monkeypatch.setattr(amdx, "_agy_auto_send", lambda a, c, n: False)
    monkeypatch.setattr(amdx, "_linux_pid_systemd_unit", lambda pid, **kw: None)

    launched: list = []
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, argv, env, *rest: (launched.append(pre), 0)[1])

    iid = "ins_55667788"
    amdx._cell_attach_stop_mark_locked(iid, True)
    assert amdx._cell_attach_stopped(iid) is True

    args = types.SimpleNamespace(
        mesh_cell={"instance_id": iid, "mesh_id": "msh_test"},
        agy_autostart=None,
        agy_approve=None,
        agy_env=[],
        agy_turn_timeout=None,
        mesh_reduced_isolation=False,
        auto_allow_ipc_messages=False,
    )
    pre = {"name": "agy-auto"}

    # 1) Automatic start via INVOCATION_ID -> exits 78 and leaves stop mark intact
    monkeypatch.setenv("INVOCATION_ID", "systemd-inv-agy-1")
    assert amdx._launch_agy_own(args, dict(pre), "/usr/bin/agy") == amdx.AGY_EXIT_REFUSED
    assert launched == []
    assert amdx._cell_attach_stopped(iid) is True
    err = capsys.readouterr().err
    assert "was stopped by `mesh cell stop`" in err
    assert (f"run: `a4sx launch --cell agy-auto --mesh msh_test --harness agy --agy-auth own-signin "
            f"--agy-signin-home {shlex.quote(str(home))}`.") in err   # the folder it knows: the command works as shown

    # 2) Automatic start via A4SX_AUTOSTART_SERVICE=1 -> exits 78 and leaves stop mark intact
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    monkeypatch.setenv("A4SX_AUTOSTART_SERVICE", "1")
    assert amdx._launch_agy_own(args, dict(pre), "/usr/bin/agy") == amdx.AGY_EXIT_REFUSED
    assert launched == []
    assert amdx._cell_attach_stopped(iid) is True

    # 3) Manual start by person -> clears stop mark and launches
    monkeypatch.delenv("A4SX_AUTOSTART_SERVICE", raising=False)
    assert amdx._launch_agy_own(args, dict(pre), "/usr/bin/agy") == 0
    assert len(launched) == 1
    assert amdx._cell_attach_stopped(iid) is False


def test_linux_is_automatic_start_ignores_leaked_invocation_id_in_interactive_tty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("A4SX_AUTOSTART_SERVICE", raising=False)
    monkeypatch.setenv("INVOCATION_ID", "leaked-from-gnome-terminal")
    monkeypatch.setattr(amdx, "_linux_pid_systemd_unit", lambda pid, **kw: None)
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    assert amdx._linux_is_automatic_start() is False


def test_item_a_child_cell_in_parent_unit_not_stopped_or_automatic_and_env_stripped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#4308 Item A: a child cell inside a parent worker's cgroup must never stop the parent unit,
    must not treat itself as an automatic start, and must not inherit A4SX_AUTOSTART_SERVICE."""
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_STATE_HOME", str(_make_dir(tmp_path / "state")))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(_make_dir(tmp_path / "cfg")))
    monkeypatch.delenv("A4SX_AUTOSTART_SERVICE", raising=False)
    monkeypatch.setenv("INVOCATION_ID", "parent-invocation-id")

    parent_unit = "a4sx-grok-parent-aaaaaaaa.service"
    parent_pid = 1001
    child_pid = 2002
    child = {"name": "child", "instance_id": "ins_22222222", "mesh_id": "msh_test"}

    def fake_systemctl(args: list[str], *, check: bool = False):
        if args == ["show", "-p", "MainPID", "--value", parent_unit]:
            return str(parent_pid)
        return "0"

    monkeypatch.setattr(amdx, "_linux_pid_systemd_unit", lambda pid, **kw: parent_unit)

    # _linux_unit_for_launch_pid must return None for child_pid (different unit & MainPID != child_pid)
    assert amdx._linux_unit_for_launch_pid(child_pid, child, systemctl_fn=fake_systemctl) is None
    assert amdx._linux_unit_for_launch_pid(child_pid, "child", "ins_22222222", systemctl_fn=fake_systemctl) is None

    # mesh cell stop child must send SIGTERM only and NEVER stop parent_unit
    events: list[tuple] = []
    alive = {"on": True}
    real_unit_for_pid = amdx._linux_unit_for_launch_pid
    monkeypatch.setattr(
        amdx,
        "_linux_unit_for_launch_pid",
        lambda pid, c, **kw: real_unit_for_pid(pid, c, systemctl_fn=fake_systemctl),
    )
    monkeypatch.setattr(
        amdx,
        "_linux_systemctl_stop_unit",
        lambda u, **kw: (events.append(("systemctl_stop", u)), True)[1],
    )
    monkeypatch.setattr(
        amdx,
        "_mesh_signal_one",
        lambda pid, start, sig: (events.append(("signal", pid, sig)), alive.update(on=False), None)[2],
    )
    monkeypatch.setattr(
        amdx,
        "_proc_facts",
        lambda pid: {"pid": pid, "start": "300", "mine": True} if alive["on"] else None,
    )
    monkeypatch.setattr(amdx, "_linux_cell_enabled_autostart_units", lambda c, **kw: [])

    t = {"launcher_pid": child_pid, "launcher_start": "300", "harness_kind": ""}
    rc = amdx._mesh_cell_stop_signal(child, t, win=False)
    assert rc == 0
    assert events == [("signal", child_pid, signal.SIGTERM)]

    # Child inside parent's cgroup (MainPID != os.getpid()) must NOT count as automatic start
    assert amdx._linux_is_automatic_start(cell=child, systemctl_fn=fake_systemctl) is False

    # A4SX_AUTOSTART_SERVICE must be stripped from child environments
    env_in = {"PATH": "/usr/bin", "A4SX_AUTOSTART_SERVICE": "1"}
    g_env = amdx._grok_child_env(env_in, str(tmp_path / "gh"), str(tmp_path / "auth.json"), extra=("A4SX_AUTOSTART_SERVICE",))
    assert "A4SX_AUTOSTART_SERVICE" not in g_env
    scrub_env = dict(env_in)
    amdx._mesh_harness_env_scrub(scrub_env)
    assert "A4SX_AUTOSTART_SERVICE" not in scrub_env


def test_item_c_linux_cell_systemd_units_includes_instance_agy_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#4308/#4313 Item C: _linux_cell_systemd_units includes per-instance agy unit and stop note reports it ON."""
    monkeypatch.setattr(sys, "platform", "linux")
    units = amdx._linux_cell_systemd_units("myagy", "ins_11223344aabb")
    assert "a4sx-agy-myagy-11223344.service" in units
    assert "a4sx-agy-myagy.service" in units
    assert amdx._linux_cell_systemd_units({"name": "myagy", "instance_id": "ins_11223344aabb"}) == units

    udir = _make_dir(tmp_path / "systemd_user")
    unit_file = udir / "a4sx-agy-myagy-11223344.service"
    unit_file.write_text("[Unit]\nDescription=test\n", encoding="utf-8")

    def fake_sc(args: list[str], *, check: bool = False):
        if args == ["is-enabled", "a4sx-agy-myagy-11223344.service"]:
            return "enabled"
        return "disabled"

    note = amdx._linux_cell_stop_autostart_note(
        {"name": "myagy", "instance_id": "ins_11223344aabb"},
        unit_dir=str(udir),
        systemctl_fn=fake_sc,
    )
    assert "a4sx-agy-myagy-11223344.service" in note
    assert "still enabled" in note


def test_item_d_plain_claude_cell_no_stop_mark_and_manual_relaunch_clears_stale_mark(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#4308 Item D: plain Claude Code stop writes no stop mark, and manual launch clears any stale mark."""
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_STATE_HOME", str(_make_dir(tmp_path / "state")))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(_make_dir(tmp_path / "cfg")))
    monkeypatch.delenv("A4SX_AUTOSTART_SERVICE", raising=False)
    monkeypatch.delenv("INVOCATION_ID", raising=False)
    monkeypatch.setattr(amdx, "_linux_pid_systemd_unit", lambda pid, **kw: None)

    iid = "ins_cc112233"
    c = {"name": "plaincc", "instance_id": iid, "mesh_id": "msh_test"}
    alive = {"on": True}
    monkeypatch.setattr(amdx, "_linux_unit_for_launch_pid", lambda pid, cell: None)
    monkeypatch.setattr(
        amdx,
        "_mesh_signal_one",
        lambda pid, start, sig: (alive.update(on=False), None)[1],
    )
    monkeypatch.setattr(
        amdx,
        "_proc_facts",
        lambda pid: {"pid": pid, "start": "400", "mine": True} if alive["on"] else None,
    )
    monkeypatch.setattr(amdx, "_linux_cell_enabled_autostart_units", lambda cell, **kw: [])

    t = {"launcher_pid": 7777, "launcher_start": "400", "harness_kind": ""}
    rc = amdx._mesh_cell_stop_signal(c, t, win=False)
    assert rc == 0
    assert amdx._cell_attach_stopped(iid) is False

    # Even if a stale stop mark exists, a manual launch in _ipc_launch_locked clears it
    amdx._cell_attach_stop_mark_locked(iid, True)
    assert amdx._cell_attach_stopped(iid) is True

    class _StopAfterClear(Exception):
        pass

    monkeypatch.setattr(amdx, "_ipc_recheck", lambda *a, **kw: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda *a, **kw: {"aid": "a1", "short_id": "s1"})
    monkeypatch.setattr(amdx, "_ipc_overlay", lambda *a, **kw: (str(tmp_path / "ov"), str(tmp_path / "run")))
    monkeypatch.setattr(amdx, "_ipc_sender_dir", lambda *a, **kw: str(tmp_path / "snd"))
    monkeypatch.setattr(amdx, "_ipc_settings", lambda *a, **kw: str(tmp_path / "settings.json"))
    monkeypatch.setattr(amdx, "_cell_launch_line_args", lambda *a, **kw: ([], []))
    monkeypatch.setattr(amdx, "_ipc_browser_mcp", lambda *a, **kw: None)
    monkeypatch.setattr(amdx, "_local_login_env", lambda env: (dict(env), []))
    monkeypatch.setattr(amdx, "_local_login_store_value", lambda: "ok")

    captured_env: dict = {}

    def _stop_check(_exe, cenv):
        captured_env.update(cenv)
        raise _StopAfterClear()

    monkeypatch.setattr(amdx, "_local_login_overlay_check", _stop_check)

    pre = {
        "name": "plaincc",
        "island": "isl_1",
        "proxy_path": "/bin/true",
        "sandbox": True,
        "config_path": str(tmp_path / "cfg" / "config.json"),
        "cfg": {},
        "mesh": {"mesh_id": "msh_test", "cell": c},
    }
    with pytest.raises(_StopAfterClear):
        amdx._ipc_launch_locked(
            pre,
            ["claude"],
            {"PATH": "/usr/bin", "A4SX_AUTOSTART_SERVICE": "1"},
            None,
            None,
            "",
        )
    assert amdx._cell_attach_stopped(iid) is False
    assert "A4SX_AUTOSTART_SERVICE" not in captured_env


@pytest.mark.parametrize("cell_dir", [True, False])
def test_the_hint_after_stopping_a_grok_worker_is_its_own_start_line(tmp_path, monkeypatch, cell_dir):
    """With other flags, or in another folder, than it was started with, a worker is refused. Not --grok-worker-as-allowed: that
    counts as an automatic start, and those are refused while it is stopped."""
    c = {"name": "w1", "instance_id": "ins_" + "a" * 32, "mesh_id": "msh_1"}
    work = tmp_path / "my work 100%"
    work.mkdir()
    text = amdx._grok_worker_unit_text(cell_name="w1", mesh_arg="msh_1", cwd=str(work), self_cmd=["/usr/bin/python3", "/opt/a4sx.py"], always_approve=True,
                                       tasks_from_names=["lead"], reduced_isolation=True)
    unit = amdx._grok_worker_unit_name("w1", c["instance_id"])
    (tmp_path / "systemd" / "user").mkdir(parents=True)
    (tmp_path / "systemd" / "user" / unit).write_text(text if cell_dir else text.replace('"w1"', '"another"'))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    note = amdx._linux_cell_stop_autostart_note(c, systemctl_fn=lambda args, *, check=False: "enabled" if args == ["is-enabled", unit] else "disabled")
    want = (f"`cd '{work}' && /usr/bin/python3 /opt/a4sx.py launch --cell w1 --mesh msh_1 --harness grok --grok-worker --grok-always-approve --mesh-reduced-isolation --worker-tasks-from lead`"
            if cell_dir else f"`{amdx.PROG} launch --cell w1 --mesh msh_1 --harness grok --grok-worker`")
    assert f"To start it again yourself: {want} (plain" in note, note
