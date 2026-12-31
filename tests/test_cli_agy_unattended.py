"""Unit tests for unattended Antigravity (`agy acp`) cells: exit 78 on refusal, turn timeout, and systemd autostart."""
from __future__ import annotations

import os
import stat
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "cli"))
import amdx  # noqa: E402


class _FakeProc:
    def __init__(self, pid: int = 99999):
        self.pid = pid
        self._rc = None

    def poll(self):
        return self._rc


class _FakeHost:
    def __init__(self, drv, exe, env, home, sock, mcp, out=None, ask_in=None, logs=None):
        self.drv = drv
        self.exe = exe
        self.env = env
        self.home = home
        self.sock = sock
        self.mcp = mcp
        self.logs = logs
        self.proc = _FakeProc()
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.agent_version = "1.2.3"
        self.runner = False
        self.reap = False
        self.auto = False
        self.auto_off = None
        self._auto_halt_failed = False
        self._auto_killed = False
        self.turn_live = False
        self.prompts: set = set()
        self.turn_t0 = 0.0
        self.cancelled = threading.Event()
        self.stopped = threading.Event()
        self.handshake_exc: Exception | None = None

    def _runner_log(self, msg: str) -> None:
        pass

    def start(self, log_fd: int) -> None:
        pass

    def handshake(self, cwd: str) -> None:
        if self.handshake_exc is not None:
            raise self.handshake_exc

    def serve(self) -> None:
        pass

    def cancel(self) -> None:
        self.cancelled.set()
        self.proc._rc = 0

    def stop(self) -> None:
        self.stopping.set()
        self.stopped.set()


def test_agy_own_run_returns_78_on_acp_refusal(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    logs = tmp_path / "logs"
    home.mkdir()
    logs.mkdir()
    sock = str(tmp_path / "ctl.sock")

    created: list[_FakeHost] = []

    def make_host(*args, **kwargs):
        h = _FakeHost(*args, **kwargs)
        h.handshake_exc = amdx._AcpRefusal("agy didn't accept the Google sign-in (expired)")
        created.append(h)
        return h

    monkeypatch.setattr(amdx, "_AcpHost", make_host)
    monkeypatch.setattr(amdx, "_agy_subreaper", lambda: False)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)

    rc = amdx._agy_cell_run_own("/usr/bin/agy", sock, str(home), [], str(logs))
    err = capsys.readouterr().err
    assert rc == 78 == amdx.AGY_EXIT_REFUSED
    assert "expired" in err
    assert created and created[0].stopped.is_set()


def test_agy_own_run_returns_78_on_missing_consent_or_sandbox(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    logs = tmp_path / "logs"
    wd = tmp_path / "work"
    home.mkdir()
    logs.mkdir()
    wd.mkdir()
    sock = str(tmp_path / "ctl.sock")

    monkeypatch.setattr(amdx, "_agy_workdir_check", lambda w, h, full=False: str(wd))
    monkeypatch.setattr(amdx, "_agy_approve_stored_ok", lambda l, h, w: False)
    rc1 = amdx._agy_cell_run_own("/usr/bin/agy", sock, str(home), [], str(logs), workdir=str(wd))
    assert rc1 == 78 == amdx.AGY_EXIT_REFUSED

    monkeypatch.setattr(amdx, "_agy_approve_stored_ok", lambda l, h, w: True)
    monkeypatch.setattr(amdx, "_agy_local_fs_ok", lambda p, fstype=None: True)
    monkeypatch.setattr(amdx, "_agy_sandbox_probe", lambda: next(iter(amdx.AGY_APPROVE_NO_SANDBOX_WHY)))
    rc2 = amdx._agy_cell_run_own("/usr/bin/agy", sock, str(home), [], str(logs), workdir=str(wd))
    assert rc2 == 78 == amdx.AGY_EXIT_REFUSED
    assert capsys.readouterr().err


def test_agy_own_run_turn_timeout_cancels_and_exits_for_restart(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    logs = tmp_path / "logs"
    home.mkdir()
    logs.mkdir()
    sock = str(tmp_path / "ctl.sock")

    created: list[_FakeHost] = []

    def make_host(*args, **kwargs):
        h = _FakeHost(*args, **kwargs)
        h.turn_live = True
        h.prompts = {42}
        h.turn_t0 = time.monotonic() - 10.0
        created.append(h)
        return h

    monkeypatch.setattr(amdx, "_AcpHost", make_host)
    monkeypatch.setattr(amdx, "_agy_subreaper", lambda: False)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    monkeypatch.setenv(amdx.AGY_CELL_ENV_TURN_TIMEOUT, "0.2")

    rc = amdx._agy_cell_run_own("/usr/bin/agy", sock, str(home), [], str(logs))
    err = capsys.readouterr().err
    assert rc == 1
    assert created and created[0].cancelled.is_set()
    assert created[0].stopped.is_set()
    assert amdx.AGY_CELL_ENV_TURN_TIMEOUT not in created[0].env
    assert "turn timed out" in err


def test_agy_turn_timeout_default_and_flag_validation(monkeypatch):
    assert amdx.AGY_DEFAULT_TURN_TIMEOUT_S == 7200.0
    monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)
    monkeypatch.setattr(amdx, "_AGY_CELL", [True])

    with pytest.raises(SystemExit) as e1:
        amdx._agy_flag_refusals(SimpleNamespace(agy_auth="own-signin", agy_turn_timeout=5))
    assert "--agy-turn-timeout" in str(e1.value)

    with pytest.raises(SystemExit) as e2:
        amdx._agy_flag_refusals(SimpleNamespace(agy_auth="own-signin", agy_turn_timeout=90000))
    assert "--agy-turn-timeout" in str(e2.value)

    with pytest.raises(SystemExit) as e3:
        amdx._agy_flag_refusals(SimpleNamespace(agy_auth=None, agy_autostart="on"))
    assert "--agy-autostart" in str(e3.value)


def test_agy_systemd_unit_text_and_autostart_on_off(tmp_path, monkeypatch):
    xdg_cfg = tmp_path / "xdg_config"
    wd = tmp_path / "project"
    signin_home = tmp_path / "signin_home"
    wd.mkdir()
    signin_home.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_cfg))

    assert amdx._agy_unit_name("worker-01") == "a4sx-agy-worker-01.service"

    unit_text = amdx._agy_systemd_unit_text(
        cell_name="worker-01",
        mesh_arg="mesh_abc",
        cwd=str(wd),
        self_cmd=["/usr/local/bin/a4sx"],
        signin_home=str(signin_home),
        approve="all-in-workdir",
        workdir=str(wd),
        agy_env=("FOO",),
        turn_timeout=3600,
    )
    real_wd = os.path.realpath(str(wd))
    assert f"WorkingDirectory={real_wd}\n" in unit_text
    assert f'WorkingDirectory="{real_wd}"' not in unit_text
    assert "Environment=A4SX_EXPERIMENTAL=agy\n" in unit_text
    assert "StandardInput=null\n" in unit_text
    assert "UMask=0077\n" in unit_text
    assert "Restart=always\n" in unit_text
    assert "RestartPreventExitStatus=78\n" in unit_text
    assert "KillMode=control-group\n" in unit_text
    assert '"--agy-approve" "all-in-workdir"' in unit_text
    assert '"--agy-turn-timeout" "3600"' in unit_text

    calls: list[tuple[list[str], bool]] = []

    def fake_sc(args: list[str], *, check: bool) -> None:
        calls.append((list(args), check))

    unit_path = amdx._agy_autostart_set(
        True,
        cell_name="worker-01",
        mesh_arg="mesh_abc",
        cwd=str(wd),
        signin_home=str(signin_home),
        approve="all-in-workdir",
        workdir=str(wd),
        turn_timeout=3600,
        self_cmd=["/usr/local/bin/a4sx"],
        systemctl_fn=fake_sc,
    )
    assert os.path.basename(unit_path) == "a4sx-agy-worker-01.service"
    assert os.path.isfile(unit_path)
    assert stat.S_IMODE(os.stat(unit_path).st_mode) == 0o600
    assert (["daemon-reload"], True) in calls
    assert (["enable", "a4sx-agy-worker-01.service"], True) in calls

    calls.clear()
    removed_path = amdx._agy_autostart_set(
        False,
        cell_name="worker-01",
        mesh_arg="mesh_abc",
        cwd=str(wd),
        systemctl_fn=fake_sc,
    )
    assert removed_path == unit_path
    assert not os.path.exists(unit_path)
    assert (["disable", "--now", "a4sx-agy-worker-01.service"], False) in calls
    assert (["daemon-reload"], False) in calls


def test_agy_autostart_systemd_analyze_verify_failure_unlinks(tmp_path, monkeypatch):
    import shutil
    import subprocess

    xdg_cfg = tmp_path / "xdg_config"
    wd = tmp_path / "project"
    wd.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_cfg))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))

    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}" if name in ("systemd-analyze", "systemctl") else None)

    def fake_run(cmd, **kwargs):
        if "systemd-analyze" in cmd[0]:
            return SimpleNamespace(returncode=1, stdout="", stderr="a4sx-agy-bad.service: Failed to parse service")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(amdx.ConfigError, match="failed verification"):
        amdx._agy_autostart_set(
            True,
            cell_name="bad",
            mesh_arg="mesh_abc",
            cwd=str(wd),
            self_cmd=["/usr/local/bin/a4sx"],
        )
    unit_path = xdg_cfg / "systemd" / "user" / "a4sx-agy-bad.service"
    assert not unit_path.exists()


def test_agy_ipc_launch_mode_permission_bypass():
    """#4190: Antigravity cell with --agy-approve reports permission_bypass=True; without it False."""
    m_off = amdx._ipc_launch_mode(["--own"], None, False, amdx.AGY_HARNESS, pre={"agy_workdir": None})
    assert m_off["permission_bypass"] is False

    m_on_pre = amdx._ipc_launch_mode(["--own"], None, False, amdx.AGY_HARNESS, pre={"agy_workdir": "/tmp/work"})
    assert m_on_pre["permission_bypass"] is True

    m_on_flag = amdx._ipc_launch_mode(
        ["--own", amdx.AGY_APPROVE_RUN_FLAG], None, False, amdx.AGY_HARNESS, pre={}
    )
    assert m_on_flag["permission_bypass"] is True


def test_agy_autostart_same_cell_name_across_meshes_no_collision(tmp_path, monkeypatch):
    xdg_cfg = tmp_path / "xdg_config"
    wd = tmp_path / "project"
    wd.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_cfg))

    calls: list[tuple[list[str], bool]] = []

    def fake_sc(args: list[str], *, check: bool) -> None:
        calls.append((list(args), check))

    # 1. With instance_id, two cells with the same name in different meshes get distinct unit files.
    u1 = amdx._agy_autostart_set(
        True,
        cell_name="shared-cell",
        mesh_arg="mesh_one",
        instance_id="ins_11111111aaaa",
        cwd=str(wd),
        self_cmd=["/usr/local/bin/a4sx"],
        systemctl_fn=fake_sc,
    )
    u2 = amdx._agy_autostart_set(
        True,
        cell_name="shared-cell",
        mesh_arg="mesh_two",
        instance_id="ins_22222222bbbb",
        cwd=str(wd),
        self_cmd=["/usr/local/bin/a4sx"],
        systemctl_fn=fake_sc,
    )
    assert os.path.basename(u1) == "a4sx-agy-shared-cell-11111111.service"
    assert os.path.basename(u2) == "a4sx-agy-shared-cell-22222222.service"
    assert u1 != u2
    u2_body = Path(u2).read_text(encoding="utf-8")

    # Disabling cell 1 removes only cell 1's unit; cell 2 stays byte-for-byte intact.
    amdx._agy_autostart_set(
        False,
        cell_name="shared-cell",
        mesh_arg="mesh_one",
        instance_id="ins_11111111aaaa",
        cwd=str(wd),
        systemctl_fn=fake_sc,
    )
    assert not os.path.exists(u1)
    assert Path(u2).read_text(encoding="utf-8") == u2_body

    # 2. Even without instance_id (legacy unit name), another mesh cannot overwrite or remove the unit.
    legacy_u = amdx._agy_autostart_set(
        True,
        cell_name="legacy-cell",
        mesh_arg="mesh_one",
        cwd=str(wd),
        self_cmd=["/usr/local/bin/a4sx"],
        systemctl_fn=fake_sc,
    )
    legacy_body = Path(legacy_u).read_text(encoding="utf-8")
    calls.clear()

    with pytest.raises(amdx.ConfigError, match="belongs to mesh"):
        amdx._agy_autostart_set(
            True,
            cell_name="legacy-cell",
            mesh_arg="mesh_two",
            cwd=str(wd),
            self_cmd=["/usr/local/bin/a4sx"],
            systemctl_fn=fake_sc,
        )
    assert Path(legacy_u).read_text(encoding="utf-8") == legacy_body
    assert calls == []

    with pytest.raises(amdx.ConfigError, match="belongs to mesh"):
        amdx._agy_autostart_set(
            False,
            cell_name="legacy-cell",
            mesh_arg="mesh_two",
            cwd=str(wd),
            systemctl_fn=fake_sc,
        )
    assert Path(legacy_u).read_text(encoding="utf-8") == legacy_body
    assert calls == []


def test_item_b_standalone_rebind_and_instance_autostart_toggle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """#4313 Item B: standalone -> mesh rebinds unit, and per-instance _agy_autostart_set allows on=True/False across meshes."""
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg_dir))
    udir = cfg_dir / "systemd" / "user"
    udir.mkdir(parents=True, mode=0o700)

    # 1. Rebind from standalone ("" or "standalone") -> msh_new; arbitrary other mesh untouched when old_mesh_arg == ""
    standalone_unit = udir / "a4sx-agy-mover-11223344.service"
    other_unit = udir / "a4sx-agy-mover-99999999.service"
    standalone_unit.write_text(
        "[Unit]\nDescription=mover\n\n[Service]\nExecStart=/usr/bin/a4sx launch --cell mover --mesh standalone --harness agy\n",
        encoding="utf-8",
    )
    other_body = "[Unit]\nDescription=mover-other\n\n[Service]\nExecStart=/usr/bin/a4sx launch --cell mover --mesh msh_other --harness agy\n"
    other_unit.write_text(other_body, encoding="utf-8")

    sc_calls: list[list[str]] = []
    updated = amdx._systemd_rebind_cell_units_mesh(
        "mover", "", "msh_new", unit_dir=str(udir), systemctl_fn=lambda args, check=False: sc_calls.append(args)
    )
    assert updated == [str(standalone_unit)]
    assert amdx._systemd_unit_exec_mesh(standalone_unit.read_text(encoding="utf-8")) == "msh_new"
    assert other_unit.read_text(encoding="utf-8") == other_body

    # 2. _agy_autostart_set with instance_id allows on=True and on=False even when existing unit had an old mesh
    iid = "ins_11223344aabb"
    sc_toggle: list[list[str]] = []
    unit_path = amdx._agy_autostart_set(
        True,
        cell_name="mover",
        instance_id=iid,
        mesh_arg="msh_newer",
        cwd=str(tmp_path),
        self_cmd=["/usr/bin/a4sx"],
        systemctl_fn=lambda args, check=False: sc_toggle.append(args),
    )
    assert Path(unit_path).name == "a4sx-agy-mover-11223344.service"
    assert amdx._systemd_unit_exec_mesh(Path(unit_path).read_text(encoding="utf-8")) == "msh_newer"

    # Overwrite again with a different mesh while instance_id is set -> allowed
    Path(unit_path).write_text(
        "[Unit]\nDescription=old\n\n[Service]\nExecStart=/usr/bin/a4sx launch --cell mover --mesh msh_stale --harness agy\n",
        encoding="utf-8",
    )
    amdx._agy_autostart_set(
        False,
        cell_name="mover",
        instance_id=iid,
        mesh_arg="msh_newer",
        cwd=str(tmp_path),
        self_cmd=["/usr/bin/a4sx"],
        systemctl_fn=lambda args, check=False: sc_toggle.append(args),
    )
    assert not Path(unit_path).exists()

    # Legacy unit (no instance_id) still enforces cross-mesh refusal
    legacy_unit = udir / "a4sx-agy-mover.service"
    legacy_unit.write_text(
        "[Unit]\nDescription=legacy\n\n[Service]\nExecStart=/usr/bin/a4sx launch --cell mover --mesh msh_other --harness agy\n",
        encoding="utf-8",
    )
    with pytest.raises(amdx.ConfigError, match="belongs to mesh"):
        amdx._agy_autostart_set(
            False,
            cell_name="mover",
            instance_id=None,
            mesh_arg="msh_newer",
            cwd=str(tmp_path),
            self_cmd=["/usr/bin/a4sx"],
            systemctl_fn=lambda args, check=False: sc_toggle.append(args),
        )
