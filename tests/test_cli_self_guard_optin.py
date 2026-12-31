import json
import os
import types
import pytest

from cli import amdx
from tests._short_tmp import short_tmp


def _setup_env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    state = tmp_path / "state"
    cfg = tmp_path / "cfg"
    work = tmp_path / "work"
    runtime = short_tmp()
    for d in (home, state, cfg, work):
        d.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
    monkeypatch.setenv("XDG_RUNTIME_DIR", runtime)
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: runtime)
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg / "a4sx"))
    os.makedirs(amdx.CFG_DIR, mode=0o700, exist_ok=True)
    for fn in ("config.json", "profiles.json", "cells.json", "session", "apikey"):
        (cfg / "a4sx" / fn).write_text("{}", encoding="utf-8")
    ov = state / "a4sx" / "harness" / "cell01" / "claude"
    ov.mkdir(parents=True, exist_ok=True)
    other = state / "a4sx" / "harness" / "othercell" / "claude"
    other.mkdir(parents=True, exist_ok=True)
    return home, state, cfg / "a4sx", work, ov


def test_self_guard_off_vs_on_and_sibling_on(tmp_path, monkeypatch):
    home, state, cfg_dir, work, ov = _setup_env(tmp_path, monkeypatch)

    # 1. self_guard=off, cfg_files_free=True
    p = amdx._ipc_settings(
        str(ov), "cell01", "isl-123456", 0, None, sandbox=True,
        config_path=str(cfg_dir / "config.json"), cwd=str(work), mesh={"cell": {"name": "cell01"}},
        self_guard_off=True, cfg_files_free=True,
    )
    data = json.loads(open(p, encoding="utf-8").read())
    deny = data["permissions"]["deny"]
    dw = data["sandbox"]["filesystem"]["denyWrite"]

    # Free: project .claude, config.json, profiles.json
    for free in (
        str(work / ".claude" / "settings.json"),
        str(cfg_dir / "config.json"),
        str(cfg_dir / "profiles.json"),
    ):
        for form in amdx._path_forms(free):
            assert f"Edit(/{form})" not in deny
            assert form not in dw

    # Blocked: cells.json, session, apikey, keys, cell-consent, other cell, ~/.claude
    for blocked in (
        str(cfg_dir / "cells.json"),
        str(cfg_dir / "session"),
        str(cfg_dir / "apikey"),
        str(state / "a4sx" / "cell-consent.json"),
        str(home / ".claude" / "settings.json"),
    ):
        forms = amdx._path_forms(blocked)
        assert any(f"Edit(/{f})" in deny for f in forms), f"{blocked} missing from Edit deny"
        assert any(f in dw for f in forms), f"{blocked} missing from sandbox denyWrite"

    # 2. Sibling cell has self_guard=on -> cfg_files_free=False -> config.json & profiles.json denied
    cells_list = {"cells": [
        {"name": "cell01", "instance_id": "ins_1", "self_guard": False},
        {"name": "othercell", "instance_id": "ins_2", "self_guard": True},
    ], "_broken": False}
    dec = amdx._resolve_self_guard_for_launch(cells_list["cells"][0], {}, False, cells_list)
    assert dec["on"] is False
    assert dec["any_cell_on"] is True
    assert dec["cfg_files_free"] is False

    # 3. Unreadable config.json -> counts as on + notice
    dec_bad = amdx._resolve_self_guard_for_launch(cells_list["cells"][0], None, True, {"cells": [], "_broken": False})
    assert dec_bad["on"] is True
    assert dec_bad["cfg_files_free"] is False
    assert "config.json could not be read; starting with self_guard on" in amdx._self_guard_notice_text("cell01", str(work), dec_bad)

    # 4. Notice includes the review's exact sentence
    dec_off = amdx._resolve_self_guard_for_launch(cells_list["cells"][0], {}, False, {"cells": [], "_broken": False})
    notice = amdx._self_guard_notice_text("cell01", str(work), dec_off)
    assert "a4sx's settings apply to all cells on this computer, including which program starts and where a saved model key is sent." in notice


def _write_cell_diag(ov, agent: str, mesh_id: str, instance_id: str):
    doc = {
        "v": 1,
        "agent": agent,
        "launch": {"cell": agent, "mesh_id": mesh_id},
        "meshes": [{"mesh_id": mesh_id, "instance_id": instance_id, "peers": [], "deliveries": []}],
    }
    (ov / amdx.CELL_DIAG_FILE).write_text(json.dumps(doc), encoding="utf-8")


def test_self_guard_in_session_command_rules(tmp_path, monkeypatch):
    _home, _state, cfg_dir, _work, ov = _setup_env(tmp_path, monkeypatch)
    monkeypatch.setenv("A4SX_MESH_SESSION", "1")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(ov))
    monkeypatch.delenv("A4SX_AGENT_NAME", raising=False)
    monkeypatch.delenv("A4SX_CELL_NAME", raising=False)
    monkeypatch.delenv("A4SX_INSTANCE_ID", raising=False)
    monkeypatch.delenv("A4SX_SELF_GUARD", raising=False)
    _write_cell_diag(ov, "cell01", "msh_aaaaaaaa", "ins_1")
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda *_a, **_kw: [])
    monkeypatch.setattr(
        amdx,
        "_mesh_cells_list_read",
        lambda: {"cells": [{"name": "cell01", "mesh_id": "msh_aaaaaaaa", "instance_id": "ins_1"}], "_broken": False},
    )
    (cfg_dir / "config.json").write_text(json.dumps({"version": 1, "ipc": {"self_guard": False}}), encoding="utf-8")

    # self_guard=off: own cell commands allowed, other cell refused, admin-token commands refused
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="mesh", mesh_cmd="cell", cell_cmd="auto-allow", name="cell01")) is False
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="mesh", mesh_cmd="cell", cell_cmd="follow", name="cell01")) is False
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="mesh", mesh_cmd="cell", cell_cmd="local-login", name="cell01")) is False
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="mesh", mesh_cmd="cell", cell_cmd="auto-allow", name="othercell")) is True
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="mesh", mesh_cmd="allow")) is True
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="mesh", mesh_cmd="policy")) is True
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="mesh", mesh_cmd="admin-key")) is True

    # self_guard=on (marker): turning on works, turning off refused, other mutations refused
    monkeypatch.setenv("A4SX_SELF_GUARD", "1")
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="config", action="set", key="self_guard", value="on")) is False
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="config", action="set", key="self_guard", value="off")) is True
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="mesh", mesh_cmd="cell", cell_cmd="self-guard", name="cell01", state="on")) is False
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="mesh", mesh_cmd="cell", cell_cmd="self-guard", name="cell01", state="off")) is True
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="mesh", mesh_cmd="cell", cell_cmd="auto-allow", name="cell01")) is True

    # Unreadable config.json counts as on in session too
    monkeypatch.delenv("A4SX_SELF_GUARD", raising=False)
    (cfg_dir / "config.json").write_text("{broken json", encoding="utf-8")
    assert amdx._self_guard_in_session_on() is True
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="config", action="set", key="self_guard", value="off")) is True


def test_session_own_cell_matches_by_iid_only(tmp_path, monkeypatch):
    """Item 2: _session_own_cell_matches resolves own cell like `cell who` and compares exact iid —
    never matching by name or hand-set A4SX_AGENT_NAME / A4SX_CELL_NAME / A4SX_INSTANCE_ID."""
    _home, _state, cfg_dir, _work, ov = _setup_env(tmp_path, monkeypatch)
    monkeypatch.setenv("A4SX_MESH_SESSION", "1")
    monkeypatch.delenv("A4SX_SELF_GUARD", raising=False)
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda *_a, **_kw: [])
    (cfg_dir / "config.json").write_text(json.dumps({"version": 1, "ipc": {"self_guard": False}}), encoding="utf-8")

    cells = [
        {"name": "cell01", "mesh_id": "msh_aaaaaaaa", "instance_id": "ins_own_1111"},
        {"name": "cell01", "mesh_id": "msh_bbbbbbbb", "instance_id": "ins_other_2222"},
    ]
    monkeypatch.setattr(amdx, "_mesh_cells_list_read", lambda: {"cells": cells, "_broken": False})

    # 1. Hand-set env vars without cell-diag snapshot must NEVER match
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setenv("A4SX_AGENT_NAME", "cell01")
    monkeypatch.setenv("A4SX_CELL_NAME", "cell01")
    monkeypatch.setenv("A4SX_INSTANCE_ID", "ins_own_1111")
    assert amdx._session_own_cell_matches(types.SimpleNamespace(name="cell01", mesh="msh_aaaaaaaa")) is False
    assert amdx._mesh_session_blocks(
        types.SimpleNamespace(cmd="mesh", mesh_cmd="cell", cell_cmd="auto-allow", name="cell01", mesh="msh_aaaaaaaa")
    ) is True

    # 2. Real cell-diag snapshot (as `cell who` reads) for ins_own_1111 in msh_aaaaaaaa
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(ov))
    _write_cell_diag(ov, "cell01", "msh_aaaaaaaa", "ins_own_1111")

    # Same-name cell in another mesh must NOT match
    assert amdx._session_own_cell_matches(types.SimpleNamespace(name="cell01", mesh="msh_bbbbbbbb")) is False
    assert amdx._mesh_session_blocks(
        types.SimpleNamespace(cmd="mesh", mesh_cmd="cell", cell_cmd="auto-allow", name="cell01", mesh="msh_bbbbbbbb")
    ) is True

    # Ambiguous name without --mesh when two meshes share the name must NOT match
    assert amdx._session_own_cell_matches(types.SimpleNamespace(name="cell01", mesh=None)) is False

    # Exact own cell (matching iid) DOES match
    assert amdx._session_own_cell_matches(types.SimpleNamespace(name="cell01", mesh="msh_aaaaaaaa")) is True
    assert amdx._mesh_session_blocks(
        types.SimpleNamespace(cmd="mesh", mesh_cmd="cell", cell_cmd="auto-allow", name="cell01", mesh="msh_aaaaaaaa")
    ) is False


def _run_claude_launch_locked(tmp_path, monkeypatch, capsys, *, is_tty: bool, cfg=None, cfg_path=None, cfg_raw=None):
    """Exercise amdx._ipc_launch_locked for a Claude Code cell start up through _ipc_supervise."""
    home, state, cfg_dir, work, _ov = _setup_env(tmp_path, monkeypatch)
    if cfg_raw is not None:
        (cfg_path if cfg_path is not None else (cfg_dir / "config.json")).write_text(cfg_raw, encoding="utf-8")
    monkeypatch.chdir(work)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda *_a, **_kw: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda *_a, **_kw: {"aid": "aid_test", "short_id": "short123"})
    monkeypatch.setattr(amdx, "_mesh_cells_list_read", lambda: {"cells": [], "_broken": False})
    monkeypatch.setattr(amdx, "_mesh_two_files_once", lambda *_a, **_kw: None)
    monkeypatch.setattr(amdx, "_auto_allow_default_notice_once", lambda *_a, **_kw: False)

    seen_before_supervise = {}

    def fake_supervise(hargv, child_env, proxy_argv, proxy_env, **kw):
        seen_before_supervise["stderr"] = capsys.readouterr().err
        seen_before_supervise["marker_exists"] = os.path.exists(amdx._self_guard_notice_path())
        return 0

    monkeypatch.setattr(amdx, "_ipc_supervise", fake_supervise)
    monkeypatch.setattr(amdx.sys.stderr, "isatty", lambda: is_tty)

    pre = {
        "name": "cell01",
        "island": "isl-123456",
        "sandbox": True,
        "proxy_path": str(tmp_path / "ipc_proxy.py"),
        "mesh": None,
        "cfg": cfg,
        "harness": "claude-code",
        "config_path": str(cfg_path if cfg_path is not None else (cfg_dir / "config.json")),
        "rate": {},
        "auto_allow": None,
        "auto_allow_choice": (False, "default"),
    }
    rc = amdx._ipc_launch_locked(pre, ["claude"], dict(os.environ), 0, None, "")
    assert rc == 0
    return pre, seen_before_supervise, amdx._self_guard_notice_path()


def test_self_guard_notice_launch_path_tty_once_and_non_tty(tmp_path, monkeypatch, capsys):
    """Item 1: launch path prints notice BEFORE Claude Code starts on first TTY launch,
    writes self-guard-notice.json ({"v": 1}), skips on second TTY launch, and does NOT consume
    the marker on a non-TTY launch."""
    # c) Non-TTY launch first: must NOT write self-guard-notice.json
    _pre0, before0, marker = _run_claude_launch_locked(tmp_path, monkeypatch, capsys, is_tty=False, cfg={})
    assert not os.path.exists(marker)
    assert before0["marker_exists"] is False
    assert "a4sx's settings apply to all cells on this computer" not in before0["stderr"]

    # a) First TTY launch: prints notice BEFORE Claude Code starts and writes self-guard-notice.json
    _pre1, before1, marker = _run_claude_launch_locked(tmp_path, monkeypatch, capsys, is_tty=True, cfg={})
    assert "New: this cell may now change" in before1["stderr"]
    assert "a4sx's settings apply to all cells on this computer" in before1["stderr"]
    assert before1["marker_exists"] is True
    assert os.path.basename(marker) == "self-guard-notice.json"
    assert json.loads(open(marker, encoding="utf-8").read()) == {"v": 1}

    # b) Second TTY launch: must NOT print notice again
    _pre2, before2, _marker2 = _run_claude_launch_locked(tmp_path, monkeypatch, capsys, is_tty=True, cfg={})
    assert "New: this cell may now change" not in before2["stderr"]


def test_self_guard_broken_config_json_launch_behavior(tmp_path, monkeypatch, capsys):
    """Item 1d: broken config.json fails closed in cmd_launch AND forces self_guard=on + unreadable
    notice without writing self-guard-notice.json in _ipc_launch_locked."""
    _home, _state, cfg_dir, work, _ov = _setup_env(tmp_path, monkeypatch)
    bad_cfg = cfg_dir / "config.json"
    bad_cfg.write_text("{broken json", encoding="utf-8")

    # 1. cmd_launch fails closed on broken config.json before starting anything
    with pytest.raises(SystemExit) as exc:
        amdx.cmd_launch(types.SimpleNamespace(config=str(bad_cfg)))
    assert "is not valid JSON" in str(exc.value)
    assert not os.path.exists(amdx._self_guard_notice_path())

    # 2. _ipc_launch_locked with cfg=None and broken config.json on disk detects cfg_unreadable,
    #    enforces self_guard=on, prints unreadable notice, and does NOT consume self-guard-notice.json
    pre, before, marker = _run_claude_launch_locked(
        tmp_path, monkeypatch, capsys, is_tty=True, cfg=None, cfg_path=bad_cfg, cfg_raw="{broken json"
    )
    assert pre["self_guard_decision"]["cfg_unreadable"] is True
    assert pre["self_guard_decision"]["on"] is True
    assert pre["self_guard_decision"]["cfg_files_free"] is False
    assert "config.json could not be read; starting with self_guard on" in before["stderr"]
    assert not os.path.exists(marker)


def test_self_guard_config_stored_under_ipc_and_105_rollback_roundtrip(tmp_path, monkeypatch):
    """self_guard is set via `config set self_guard on|off` but stored under `ipc.self_guard`,
    so CLI 1.0.5's strict top-level-key validator accepts it and preserves it on save."""
    _home, _state, cfg_dir, _work, _ov = _setup_env(tmp_path, monkeypatch)
    cfg_path = cfg_dir / "config.json"
    cfg_path.write_text(json.dumps({"version": 1}), encoding="utf-8")

    # 1.0.6 sets `config set self_guard on`
    rc = amdx.cmd_config(types.SimpleNamespace(action="set", key="self_guard", value="on", config=str(cfg_path)))
    assert rc == 0
    saved = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert "self_guard" not in saved
    assert saved["ipc"]["self_guard"] is True

    # 1.0.5-style strict top-level-key check (exact 1.0.5 CONFIG_TOP_KEYS) accepts it
    v105_top_keys = ("version", "reasoning", "ipc", "tenant", "mesh", "harness", "update")
    assert set(saved.keys()).issubset(set(v105_top_keys))
    assert amdx._validate_config(saved)["ipc"]["self_guard"] is True

    # Simulate 1.0.5 saving another setting (e.g. update.notice = false) and preserving ipc.self_guard
    rc2 = amdx.cmd_config(types.SimpleNamespace(action="set", key="update.notice", value="false", config=str(cfg_path)))
    assert rc2 == 0
    after = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert "self_guard" not in after
    assert after["update"]["notice"] is False
    assert after["ipc"]["self_guard"] is True

    # 1.0.6 still reads self_guard == on from both raw helper and launch resolver
    val, bad = amdx._read_config_self_guard_raw(str(cfg_path))
    assert (val, bad) == (True, False)
    dec = amdx._resolve_self_guard_for_launch({"name": "cell01"}, after, False, {"cells": [], "_broken": False})
    assert dec["on"] is True
    assert dec["source"] == "config"


def test_item_e_self_guard_in_session_on_fail_closed_when_own_cell_unknown(tmp_path, monkeypatch):
    """#4311 Item E: if own cell cannot be identified, _self_guard_in_session_on fails closed when any cell has self_guard on."""
    _home, _state, cfg_dir, _work, _ov = _setup_env(tmp_path, monkeypatch)
    monkeypatch.delenv("A4SX_SELF_GUARD", raising=False)
    (cfg_dir / "config.json").write_text(json.dumps({"version": 1, "ipc": {"self_guard": False}}), encoding="utf-8")
    monkeypatch.setattr(amdx, "_session_own_cell_iid", lambda: None)

    # At least one cell has self_guard on -> fail closed (True)
    monkeypatch.setattr(
        amdx,
        "_mesh_cells_list_read",
        lambda: {
            "cells": [
                {"name": "c1", "instance_id": "ins_1", "self_guard": False},
                {"name": "c2", "instance_id": "ins_2", "self_guard": True},
            ],
            "_broken": False,
        },
    )
    assert amdx._self_guard_in_session_on() is True

    # No cell has self_guard on -> False
    monkeypatch.setattr(
        amdx,
        "_mesh_cells_list_read",
        lambda: {
            "cells": [
                {"name": "c1", "instance_id": "ins_1", "self_guard": False},
                {"name": "c2", "instance_id": "ins_2"},
            ],
            "_broken": False,
        },
    )
    assert amdx._self_guard_in_session_on() is False
