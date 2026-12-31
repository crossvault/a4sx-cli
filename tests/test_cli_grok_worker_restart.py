"""Tests for Grok Build worker cell Step 2: Linux restart recovery with exact same rights and conversation."""
import json
import os
import stat
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "cli"))
import amdx  # noqa: E402


def _make_dir(p: Path) -> Path:
    p.mkdir(mode=0o700, parents=True, exist_ok=True)
    return p


def test_session_prepare_records_full_rights_and_detects_every_change(tmp_path):
    ghome = _make_dir(tmp_path / "gh")
    work = _make_dir(tmp_path / "work")
    st1 = amdx._grok_worker_session_prepare(
        str(ghome), str(work), False, "w1",
        auto_send=False, grok_env=("FOO", "BAR"),
        instance_id="ins_11112222", mesh_id="msh_aaaa",
    )
    assert st1["v"] == 1
    assert st1["always_approve"] is False
    assert st1["auto_send"] is False
    assert st1["grok_env"] == ["BAR", "FOO"]
    assert st1["instance_id"] == "ins_11112222"
    assert st1["mesh_id"] == "msh_aaaa"
    assert ":" in st1["folder_id"]

    # Exact same rights + as_allowed=True succeeds and returns the exact same session_id
    st2 = amdx._grok_worker_session_prepare(
        str(ghome), str(work), False, "w1",
        auto_send=False, grok_env=("BAR", "FOO"),
        instance_id="ins_11112222", mesh_id="msh_aaaa",
        as_allowed=True,
    )
    assert st2["session_id"] == st1["session_id"]

    # 1) always_approve changed -> refused
    with pytest.raises(amdx.ConfigError, match="always_approve"):
        amdx._grok_worker_session_prepare(
            str(ghome), str(work), True, "w1",
            auto_send=False, grok_env=("FOO", "BAR"),
            instance_id="ins_11112222", mesh_id="msh_aaaa", as_allowed=True,
        )

    # 2) auto_send changed -> refused
    with pytest.raises(amdx.ConfigError, match="auto_send"):
        amdx._grok_worker_session_prepare(
            str(ghome), str(work), False, "w1",
            auto_send=True, grok_env=("FOO", "BAR"),
            instance_id="ins_11112222", mesh_id="msh_aaaa", as_allowed=True,
        )

    # 3) grok_env changed -> refused
    with pytest.raises(amdx.ConfigError, match="grok_env"):
        amdx._grok_worker_session_prepare(
            str(ghome), str(work), False, "w1",
            auto_send=False, grok_env=("FOO", "BAR", "EXTRA"),
            instance_id="ins_11112222", mesh_id="msh_aaaa", as_allowed=True,
        )

    # 4) instance_id changed -> refused
    with pytest.raises(amdx.ConfigError, match="instance_id"):
        amdx._grok_worker_session_prepare(
            str(ghome), str(work), False, "w1",
            auto_send=False, grok_env=("FOO", "BAR"),
            instance_id="ins_other", mesh_id="msh_aaaa", as_allowed=True,
        )

    # 5) mesh_id changed -> refused
    with pytest.raises(amdx.ConfigError, match="mesh_id"):
        amdx._grok_worker_session_prepare(
            str(ghome), str(work), False, "w1",
            auto_send=False, grok_env=("FOO", "BAR"),
            instance_id="ins_11112222", mesh_id="msh_other", as_allowed=True,
        )

    # 6) different cwd -> refused
    other = _make_dir(tmp_path / "other")
    with pytest.raises(amdx.ConfigError, match="cwd="):
        amdx._grok_worker_session_prepare(
            str(ghome), str(other), False, "w1",
            auto_send=False, grok_env=("FOO", "BAR"),
            instance_id="ins_11112222", mesh_id="msh_aaaa", as_allowed=True,
        )


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux inode identity check")
def test_session_prepare_detects_swapped_folder_at_same_path(tmp_path):
    ghome = _make_dir(tmp_path / "gh")
    work = _make_dir(tmp_path / "work")
    st1 = amdx._grok_worker_session_prepare(
        str(ghome), str(work), False, "w1",
        auto_send=False, grok_env=(), instance_id="ins_1", mesh_id="msh_1",
    )
    # Replace directory at the exact same path with a brand-new directory (new inode)
    work.rmdir()
    # Create a dummy file/dir first to guarantee a different inode if filesystem reuses immediately
    decoy = _make_dir(tmp_path / "decoy")
    work.mkdir(mode=0o700)
    if amdx._grok_worker_folder_id(str(work)) == st1["folder_id"]:
        # Rare inode reuse on tmpfs: keep decoy, move work to another dir
        work.rmdir()
        other_real = _make_dir(tmp_path / "work_new")
        other_real.rename(work)
    assert amdx._grok_worker_folder_id(str(work)) != st1["folder_id"]
    with pytest.raises(amdx.ConfigError, match="replaced or moved"):
        amdx._grok_worker_session_prepare(
            str(ghome), str(work), False, "w1",
            auto_send=False, grok_env=(), instance_id="ins_1", mesh_id="msh_1",
            as_allowed=True,
        )
    assert decoy.is_dir()


def test_as_allowed_fails_closed_on_missing_or_legacy_session(tmp_path):
    ghome = _make_dir(tmp_path / "gh")
    work = _make_dir(tmp_path / "work")

    # Missing session file: as_allowed=True refuses instead of creating a fresh session
    with pytest.raises(amdx.ConfigError, match="no stored session state"):
        amdx._grok_worker_session_prepare(
            str(ghome), str(work), False, "w1",
            auto_send=False, grok_env=(), instance_id="ins_1", mesh_id="msh_1",
            as_allowed=True,
        )
    assert not (ghome / amdx.GROK_WORKER_SESSION_FILE).exists()

    # Legacy Step 1 record without Step 2 fields
    legacy = {"v": 1, "session_id": "11111111-1111-1111-1111-111111111111", "cwd": os.path.realpath(str(work)),
              "always_approve": False, "started": True}
    (ghome / amdx.GROK_WORKER_SESSION_FILE).write_text(json.dumps(legacy), encoding="utf-8")

    # Automated restart fails closed on missing rights fields
    with pytest.raises(amdx.ConfigError, match="missing folder_id"):
        amdx._grok_worker_session_prepare(
            str(ghome), str(work), False, "w1",
            auto_send=False, grok_env=(), instance_id="ins_1", mesh_id="msh_1",
            as_allowed=True,
        )

    # Interactive start backfills Step 2 fields cleanly while preserving session_id & started
    upgraded = amdx._grok_worker_session_prepare(
        str(ghome), str(work), False, "w1",
        auto_send=False, grok_env=("MY_VAR",), instance_id="ins_1", mesh_id="msh_1",
        as_allowed=False,
    )
    assert upgraded["session_id"] == legacy["session_id"]
    assert upgraded["started"] is True
    assert upgraded["grok_env"] == ["MY_VAR"]
    assert upgraded["instance_id"] == "ins_1"

    # Now automated restart succeeds with exact same rights
    ok = amdx._grok_worker_session_prepare(
        str(ghome), str(work), False, "w1",
        auto_send=False, grok_env=("MY_VAR",), instance_id="ins_1", mesh_id="msh_1",
        as_allowed=True,
    )
    assert ok["session_id"] == legacy["session_id"]


def test_systemd_unit_text_escaping_and_security(tmp_path):
    work = _make_dir(tmp_path / "dir with $pec%al \"chars\"")
    unit = amdx._grok_worker_unit_text(
        cell_name="worker-1",
        mesh_arg="msh_1234",
        cwd=str(work),
        self_cmd=["/usr/bin/python3", "/opt/a4sx/amdx.py"],
        always_approve=False,
        grok_env=("Z_VAR", "A_VAR"),
    )
    assert "Environment=A4SX_EXPERIMENTAL=grok\n" in unit
    assert "StandardInput=null\n" in unit
    assert "UMask=0077\n" in unit
    assert "Restart=always\n" in unit
    assert f"RestartPreventExitStatus={amdx.GROK_WORKER_EXIT_REFUSED}\n" in unit
    assert "KillMode=control-group\n" in unit
    assert "--grok-worker-as-allowed" in unit
    assert "--grok-always-approve" not in unit
    assert '"--grok-env" "A_VAR" "--grok-env" "Z_VAR"' in unit
    # WorkingDirectory is UNQUOTED (systemd rejects quotes with "path is not absolute"), only % escaped as %%
    wd_line = [ln for ln in unit.splitlines() if ln.startswith("WorkingDirectory=")][0]
    assert not wd_line.startswith('WorkingDirectory="')
    assert "$pec%%al" in wd_line
    assert "--mesh-reduced-isolation" not in unit
    assert "--auto-allow-ipc-messages" not in unit

    # With always_approve=True
    unit_aa = amdx._grok_worker_unit_text(
        cell_name="worker-1", mesh_arg="msh_1234", cwd=str(work),
        self_cmd=["/usr/bin/a4sx"], always_approve=True,
    )
    assert '"--grok-always-approve"' in unit_aa

    # Control chars rejected
    with pytest.raises(amdx.ConfigError, match="control character"):
        amdx._grok_worker_unit_text(
            cell_name="bad\nname", mesh_arg="msh_1", cwd=str(work),
            self_cmd=["/usr/bin/a4sx"], always_approve=False,
        )


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux systemd --user unit test")
def test_autostart_set_on_and_off_and_symlink_refusal(tmp_path, monkeypatch):
    cfg_home = _make_dir(tmp_path / "cfg")
    work = _make_dir(tmp_path / "work")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg_home))

    calls = []
    def fake_sc(args, *, check):
        calls.append((list(args), check))

    unit_path = amdx._grok_worker_autostart_set(
        True, cell_name="my-worker", instance_id="ins_abcdef123456",
        mesh_arg="msh_99", cwd=str(work), always_approve=False,
        grok_env=("FOO",), self_cmd=["/usr/bin/a4sx"], systemctl_fn=fake_sc,
    )
    p = Path(unit_path)
    assert p.name == "a4sx-grok-worker-my-worker-abcdef12.service"
    assert p.exists()
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert calls == [(["daemon-reload"], True), (["enable", p.name], True)]

    # Turn off removes unit and disables
    calls.clear()
    unit_path2 = amdx._grok_worker_autostart_set(
        False, cell_name="my-worker", instance_id="ins_abcdef123456",
        mesh_arg="msh_99", cwd=str(work), always_approve=False,
        self_cmd=["/usr/bin/a4sx"], systemctl_fn=fake_sc,
    )
    assert unit_path2 == unit_path
    assert not p.exists()
    assert calls == [(["disable", "--now", p.name], False), (["daemon-reload"], False)]

    # Symlinked unit file refused
    target = tmp_path / "evil.service"
    target.write_text("x", encoding="utf-8")
    p.symlink_to(target)
    with pytest.raises(amdx.ConfigError, match="symlinked"):
        amdx._grok_worker_autostart_set(
            True, cell_name="my-worker", instance_id="ins_abcdef123456",
            mesh_arg="msh_99", cwd=str(work), always_approve=False,
            self_cmd=["/usr/bin/a4sx"], systemctl_fn=fake_sc,
        )


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux restart wiring test")
def test_launch_grok_as_allowed_respects_stopped_and_exits_78_on_mismatch(tmp_path, monkeypatch):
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

    launched = []
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, argv, env, *rest: (launched.append((pre, argv)), 0)[1])

    cell = {"instance_id": "ins_deadbeef", "mesh_id": "msh_test"}
    pre = {"name": "w-restart"}
    args = types.SimpleNamespace(
        mesh_cell=cell, grok_env=[], grok_worker=True, grok_always_approve=False,
        grok_worker_as_allowed=True, grok_worker_autostart=None, grok_ask_before_send=False,
    )

    # 1) Stopped by `mesh cell stop` -> returns 78 (EX_CONFIG / RestartPreventExitStatus) without launching
    monkeypatch.setattr(amdx, "_cell_attach_stopped", lambda iid: True)
    assert amdx._launch_grok(args, None, dict(pre)) == amdx.GROK_WORKER_EXIT_REFUSED
    assert launched == []

    # 2) Not stopped, but no stored session -> returns 78 (EX_CONFIG) without launching
    monkeypatch.setattr(amdx, "_cell_attach_stopped", lambda iid: False)
    monkeypatch.setattr(amdx, "_grok_auto_send", lambda a, c, n, ask=True: False)
    assert amdx._launch_grok(args, None, dict(pre)) == amdx.GROK_WORKER_EXIT_REFUSED
    assert launched == []

    # 3) Interactive start creates session and clears stopped mark
    cleared = []
    monkeypatch.setattr(amdx, "_cell_attach_stopped", lambda iid: True)
    monkeypatch.setattr(amdx, "_cell_attach_stop_mark_locked", lambda iid, on: cleared.append((iid, on)))
    args_manual = types.SimpleNamespace(
        mesh_cell=cell, grok_env=[], grok_worker=True, grok_always_approve=False,
        grok_worker_as_allowed=False, grok_worker_autostart=None, grok_ask_before_send=False,
    )
    assert amdx._launch_grok(args_manual, None, dict(pre)) == 0
    assert cleared == [("ins_deadbeef", False)]
    assert len(launched) == 1

    # 4) Automated restart with exact same rights succeeds
    launched.clear()
    monkeypatch.setattr(amdx, "_cell_attach_stopped", lambda iid: False)
    assert amdx._launch_grok(args, None, dict(pre)) == 0
    assert len(launched) == 1

    # 5) Automated restart with escalated rights (--grok-always-approve=True) returns 78
    launched.clear()
    args_esc = types.SimpleNamespace(
        mesh_cell=cell, grok_env=[], grok_worker=True, grok_always_approve=True,
        grok_worker_as_allowed=True, grok_worker_autostart=None, grok_ask_before_send=False,
    )
    assert amdx._launch_grok(args_esc, None, dict(pre)) == amdx.GROK_WORKER_EXIT_REFUSED
    assert launched == []
    st_err = json.loads((ghome / "worker-status.json").read_text(encoding="utf-8"))
    assert "always_approve" in st_err["last_error"]


def test_grok_auto_send_never_prompts_when_ask_false(monkeypatch):
    monkeypatch.setattr(amdx, "_grok_auto_send_read", lambda: {})
    monkeypatch.setattr(amdx, "_cell_consent_can_ask", lambda a: True)
    called = []
    monkeypatch.setattr("builtins.input", lambda *a: (called.append(True), "y")[1])
    a = types.SimpleNamespace(grok_ask_before_send=False)
    assert amdx._grok_auto_send(a, {"instance_id": "ins_1", "mesh_id": "msh_1"}, "w1", ask=False) is False
    assert called == []


def test_systemd_unit_carries_optional_flags_grok_bin_and_passes_systemd_analyze(tmp_path):
    import shutil
    import subprocess
    work = _make_dir(tmp_path / "work dir")
    fake_grok = tmp_path / "grok"
    fake_grok.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_grok.chmod(0o700)
    unit = amdx._grok_worker_unit_text(
        cell_name="grok-one", mesh_arg="msh_1", cwd=str(work),
        self_cmd=["/usr/bin/python3", "/opt/a4sx/amdx.py"],
        always_approve=True, grok_bin=str(fake_grok),
        reduced_isolation=True, auto_allow_ipc=True,
        tasks_from_names=("demo-desktop3",), turn_timeout=7200,
    )
    assert f"WorkingDirectory={os.path.realpath(str(work))}\n" in unit
    assert '"--mesh-reduced-isolation"' in unit
    assert '"--auto-allow-ipc-messages"' in unit
    assert f'"--grok-bin" "{os.path.abspath(str(fake_grok))}"' in unit
    # Symlink path is preserved (not dereferenced) so Grok updates keep working
    link_grok = tmp_path / "grok-link"
    link_grok.symlink_to(fake_grok)
    unit_link = amdx._grok_worker_unit_text(
        cell_name="grok-one", mesh_arg="msh_1", cwd=str(work),
        self_cmd=["/usr/bin/a4sx"], always_approve=False, grok_bin=str(link_grok),
    )
    assert f'"--grok-bin" "{os.path.abspath(str(link_grok))}"' in unit_link
    assert '"--worker-tasks-from" "demo-desktop3"' in unit
    sa = shutil.which("systemd-analyze")
    if sa and sys.platform.startswith("linux"):
        up = tmp_path / "a4sx-grok-worker-grok-one-12345678.service"
        up.write_text(unit, encoding="utf-8")
        res = subprocess.run([sa, "--user", "verify", str(up)], capture_output=True, text=True, timeout=15)
        err = (res.stderr or "") + (res.stdout or "")
        assert "path is not absolute" not in err.lower()
        assert "failed to parse" not in err.lower()


def test_missing_xdg_runtime_dir_gives_plain_error(tmp_path, monkeypatch):
    cfg_home = _make_dir(tmp_path / "cfg")
    work = _make_dir(tmp_path / "work")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg_home))
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    with pytest.raises(amdx.ConfigError, match="XDG_RUNTIME_DIR is not set"):
        amdx._grok_worker_autostart_set(
            True, cell_name="grok-one", instance_id="ins_12345678",
            mesh_arg="msh_1", cwd=str(work), always_approve=False,
            self_cmd=["/usr/bin/a4sx"],
        )


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux restart test")
def test_as_allowed_preflight_failure_exits_78(tmp_path, monkeypatch):
    ghome = _make_dir(tmp_path / "gh")
    work = _make_dir(tmp_path / "work")
    monkeypatch.chdir(work)
    monkeypatch.setattr(amdx, "_grok_overlay", lambda name: str(ghome))
    monkeypatch.setattr(amdx, "_grok_preflight", lambda *a: (_ for _ in ()).throw(SystemExit("a4sx: Grok Build isn't installed here")))
    args = types.SimpleNamespace(
        mesh_cell={"instance_id": "ins_1", "mesh_id": "msh_1"},
        grok_env=[], grok_worker=True, grok_always_approve=False,
        grok_worker_as_allowed=True, grok_worker_autostart=None,
        grok_ask_before_send=False, worker_tasks_from=[], grok_worker_turn_timeout=None,
        grok_bin=None, mesh_reduced_isolation=False, auto_allow_ipc_messages=False,
    )
    assert amdx._launch_grok(args, None, {"name": "grok-one"}) == amdx.GROK_WORKER_EXIT_REFUSED
    st = json.loads((ghome / "worker-status.json").read_text(encoding="utf-8"))
    assert "Grok Build" in st["last_error"]
