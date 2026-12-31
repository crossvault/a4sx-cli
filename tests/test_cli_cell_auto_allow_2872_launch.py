"""#2872 piece 1, the strict review of #2881 (N1, N2, N4): the launch side of `mesh cell auto-allow`, with the
launch fixtures of test_local_mode_p2_launch (their own module instance). Every value is synthetic.
"""
from __future__ import annotations

import json

import pytest

from tests.test_local_mode_p2_launch import (PROF, _ns, _pre_ns, _wire, amdx, env, pre_ok)  # noqa: F401

CELL = {"instance_id": "ins_" + "7" * 32, "name": "reviewer"}


def _layer_settings(tmp_path, **kw) -> dict:
    overlay = tmp_path / "ov"
    overlay.mkdir(exist_ok=True)
    return json.loads(open(amdx._ipc_settings(str(overlay), "alice", "isl-abc123", 1, "s", False, **kw)).read())


def test_n1_the_preflight_reads_the_cells_setting_once(pre_ok, monkeypatch):
    reads = []
    monkeypatch.setattr(amdx, "_cell_auto_allow_state", lambda cell: reads.append(cell) or True)
    pre = amdx._ipc_preflight(_pre_ns(mesh_cell=dict(CELL)), None, "off")
    assert reads == [CELL]
    assert pre["auto_allow"] == "the cell's setting `a4sx mesh cell auto-allow reviewer on`"
    assert pre["host_fd"] is None and pre["person_hold"] is False


def test_piece2_the_preflight_keeps_the_explicit_source_only(pre_ok, monkeypatch):
    """#2872 piece 2: with nothing set, the preflight's auto_allow stays None (the default is decided at the start,
    from the harness's command line), so the agent host, --hold-for-approval and human chat never refuse over it."""
    monkeypatch.setattr(amdx, "_cell_auto_allow_state", lambda cell: None)
    pre = amdx._ipc_preflight(_pre_ns(mesh_cell=dict(CELL)), None, "off")
    assert pre["auto_allow"] is None and pre["auto_allow_choice"] == (False, "default")


def test_n2_the_explicit_off_is_refused_without_the_ipc_proxy(monkeypatch, env):
    calls = _wire(monkeypatch, env, PROF)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(_ns(no_auto_allow_ipc_messages=True))
    assert str(e.value) == (f"{amdx.PROG}: --no-auto-allow-ipc-messages only applies to sessions that run through the "
                            "ipc-proxy (--ipc-proxy, --mesh or --cell): without one there are no peer messages to "
                            "hold, so nothing was started. Add one of those flags, or drop "
                            "--no-auto-allow-ipc-messages.")
    assert not calls
    with pytest.raises(SystemExit, match="only applies to sessions that run through the ipc-proxy"):
        amdx.cmd_launch(_ns(ipc_proxy="off", agent_as="alice", no_auto_allow_ipc_messages=True))


def test_n4_the_cells_on_installs_the_write_ask_hook_as_the_flag_does(pre_ok, monkeypatch, tmp_path):
    """#2057 / CLI 1.0.3: write-ask hook is off by default; when explicitly opted in via
    ipc.auto_allow_writes_outside_cwd=false, a session that takes peers' messages without asking gets the PreToolUse
    hook. The launch passes `auto_allow_messages=bool(pre["auto_allow"])` to _ipc_settings."""
    work = tmp_path / "work"
    work.mkdir()

    def hook(a, cfg=None):
        pre = amdx._ipc_preflight(a, None, "off")
        s = _layer_settings(tmp_path, cwd=str(work), auto_allow_messages=bool(pre["auto_allow"]), cfg=cfg)
        return [e["matcher"] for e in (s.get("hooks") or {}).get("PreToolUse", [])]
    opt_in = {"ipc": {"auto_allow_writes_outside_cwd": False}}
    state = {"v": None}
    monkeypatch.setattr(amdx, "_cell_auto_allow_state", lambda cell: state["v"])
    # Default (missing key): never installed even when auto-allow is on.
    assert hook(_pre_ns(mesh_cell=dict(CELL))) == []
    assert hook(_pre_ns(mesh_cell=dict(CELL), auto_allow_ipc_messages=True)) == []
    # Explicit opt-in (false): installed iff auto-allow is on.
    assert hook(_pre_ns(mesh_cell=dict(CELL)), cfg=opt_in) == []
    assert hook(_pre_ns(mesh_cell=dict(CELL), auto_allow_ipc_messages=True), cfg=opt_in) == ["Write|Edit|MultiEdit|NotebookEdit"]
    state["v"] = True
    assert hook(_pre_ns(mesh_cell=dict(CELL))) == []
    assert hook(_pre_ns(mesh_cell=dict(CELL)), cfg=opt_in) == ["Write|Edit|MultiEdit|NotebookEdit"]
    state["v"] = False
    assert hook(_pre_ns(mesh_cell=dict(CELL)), cfg=opt_in) == []
