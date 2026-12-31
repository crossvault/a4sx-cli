"""#2309 F1: the cell row's Stop failed while the cell ran in the agent host ("isn't
running on this host: no a4sx launch …"). `mesh cell stop` of a cell the agent host serves asks the host to end that
cell's session (a request file in the host's private folder, as `agent-host stop`), so VS Code is told."""
from __future__ import annotations

from tests._builders import load_python_module
import os
import pathlib
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_cell_stop_host_2309", cache=False)
IID = "ins_" + "7" * 32
CELL = {"name": "build", "mesh_id": "msh_" + "a" * 32, "mesh_name": "Team mesh", "instance_id": IID}


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    (tmp_path / "home").mkdir()
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "_mesh_cell_pick", lambda lst, name, mesh: dict(CELL))
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda **k: {"cells": [dict(CELL)], "default": None})
    return tmp_path


def _host_status(open_=("build (Team mesh)",), stop_request=2):
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {"v": 1, "pid": 4242, "token_fp": "a" * 16,
                                                                 "stop_request": stop_request, "open": list(open_)})
    return {"pid": 4242, "token_fp": "a" * 16, "stop_request": stop_request}


def test_a_cell_the_agent_host_serves_is_stopped_through_the_host(monkeypatch, capsys):
    run = _host_status()
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: run)
    calls = []

    def sleep(s):   # the host ends the session: its open list no longer names the cell
        calls.append(s)
        _host_status(open_=())
    monkeypatch.setattr(amdx.time, "sleep", sleep)
    monkeypatch.setattr(amdx, "_mesh_cell_stop_target", lambda *a: pytest.fail("not the launch path"))
    assert amdx.cmd_mesh_cell_stop(types.SimpleNamespace(name="build", mesh=None, config=None)) == 0
    out = capsys.readouterr().out
    assert "Stopping «build»: asked the agent host (pid 4242) to end its session there; VS Code is told, and the cell goes offline in its mesh." in out
    assert "«build» stopped." in out
    req = amdx._agent_host_private_read(amdx.AGENT_HOST_CELL_STOP_FILE)
    assert req["cell"] == IID and req["pid"] == 4242 and req["token_fp"] == "a" * 16


def test_a_host_from_0_59_15_can_t_stop_one_cell_said_and_nothing_written(monkeypatch):
    run = _host_status(stop_request=1)
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: run)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_stop(types.SimpleNamespace(name="build", mesh=None, config=None))
    assert "runs in the agent host (pid 4242), which an a4sx older than 0.59.12 started" in str(e.value)
    assert amdx._agent_host_private_read(amdx.AGENT_HOST_CELL_STOP_FILE) is None


def test_a_cell_the_host_doesn_t_serve_takes_the_launch_path(monkeypatch):
    run = _host_status(open_=("docs (Team mesh)",))
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: run)
    seen = []
    monkeypatch.setattr(amdx, "_mesh_cell_stop_target", lambda c, cfg: seen.append(c["name"]) or {"launcher_pid": 1})
    monkeypatch.setattr(amdx, "_mesh_cell_stop_signal", lambda c, t, win: 0)
    assert amdx.cmd_mesh_cell_stop(types.SimpleNamespace(name="build", mesh=None, config=None)) == 0
    assert seen == ["build"]
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: None)   # no host at all
    assert amdx.cmd_mesh_cell_stop(types.SimpleNamespace(name="build", mesh=None, config=None)) == 0


def test_the_host_ends_exactly_the_named_cell_of_its_own_start(monkeypatch):
    stopped = []
    cell = types.SimpleNamespace(ended=None, stop=lambda why: stopped.append(why))
    host = types.SimpleNamespace(by_iid={IID: cell})
    monkeypatch.setattr(amdx._ah_threading, "Thread", lambda target, args, daemon, name: types.SimpleNamespace(
        start=lambda: target(*args)))
    amdx._agent_host_private_write(amdx.AGENT_HOST_CELL_STOP_FILE, {"pid": 4242, "token_fp": "b" * 16, "cell": IID})
    amdx._agent_host_cell_stops(host, 4242, "a" * 16)
    assert stopped == [] and amdx._agent_host_private_read(amdx.AGENT_HOST_CELL_STOP_FILE), "another start's: left"
    amdx._agent_host_private_write(amdx.AGENT_HOST_CELL_STOP_FILE, {"pid": 4242, "token_fp": "a" * 16, "cell": IID})
    amdx._agent_host_cell_stops(host, 4242, "a" * 16)
    assert stopped == ["stopped with `a4sx mesh cell stop` on this computer"]
    assert amdx._agent_host_private_read(amdx.AGENT_HOST_CELL_STOP_FILE) is None
    amdx._agent_host_private_write(amdx.AGENT_HOST_CELL_STOP_FILE, {"pid": 4242, "token_fp": "a" * 16, "cell": "x; rm"})
    amdx._agent_host_cell_stops(host, 4242, "a" * 16)
    assert len(stopped) == 1, "only a well-formed instance id"


def test_a_slow_host_is_said(monkeypatch):
    run = _host_status()
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: run)
    monkeypatch.setattr(amdx, "MESH_CELL_HOST_STOP_WAIT_S", 0.2)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    assert amdx.cmd_mesh_cell_stop(types.SimpleNamespace(name="build", mesh=None, config=None)) == 1


def test_by_instance_id_when_the_host_lists_them(monkeypatch):
    """Review: names of meshes aren't unique; a 0.59.12 host lists its cells' instance ids."""
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {"v": 1, "pid": 4242, "token_fp": "a" * 16, "stop_request": 2,
                                                                 "open": ["build (Team mesh)"], "open_iids": ["ins_" + "8" * 32]})
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: {"pid": 4242, "token_fp": "a" * 16, "stop_request": 2})
    assert amdx._mesh_cell_in_agent_host(dict(CELL)) is None, "the same name and mesh name, another cell"
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {"v": 1, "pid": 4242, "token_fp": "a" * 16, "stop_request": 2,
                                                                 "open": [], "open_iids": [IID]})
    assert amdx._mesh_cell_in_agent_host(dict(CELL)) is not None


def test_an_earlier_cell_request_is_replaced_and_one_the_host_never_read_goes_with_it(monkeypatch):
    run = _host_status()
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: run)
    amdx._agent_host_private_write(amdx.AGENT_HOST_CELL_STOP_FILE, {"pid": 1, "token_fp": "c" * 16, "cell": IID})
    monkeypatch.setattr(amdx, "MESH_CELL_HOST_STOP_WAIT_S", 0.1)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    amdx.cmd_mesh_cell_stop(types.SimpleNamespace(name="build", mesh=None, config=None))
    assert amdx._agent_host_private_read(amdx.AGENT_HOST_CELL_STOP_FILE)["pid"] == 4242
    amdx._agent_host_cell_request_drop(4242, "a" * 16)
    assert amdx._agent_host_private_read(amdx.AGENT_HOST_CELL_STOP_FILE) is None


def test_status_json_names_what_the_running_host_can_be_asked(monkeypatch, capsys):
    """Front ends gate on this, not on version numbers: 2 = host stop and cell stop, 1 = host stop, 0 = neither."""
    import json
    for sr, want in ((2, 2), (1, 1), (None, 0)):
        st = {"v": 1, "pid": 4242, "token_fp": "a" * 16, "addr": "127.0.0.1", "port": 8765, "open": []}
        if sr is not None:
            st["stop_request"] = sr
        amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, st)
        monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: {"pid": 4242})
        monkeypatch.setattr(amdx, "_agent_host_cells", lambda: [])
        amdx.cmd_agent_host_status(types.SimpleNamespace(json=True))
        assert json.loads(capsys.readouterr().out)["stop_request"] == want
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: None)
    amdx.cmd_agent_host_status(types.SimpleNamespace(json=True))
    assert json.loads(capsys.readouterr().out)["stop_request"] is None, "no host runs"
