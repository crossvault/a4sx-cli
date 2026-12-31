"""`a4sx cell diagnose`: "messages flow" only while a proxy of the cell surely runs (its pid AND start time), one advice
where its proxies ended, none from an ended chat's proxy beside a running launch, and none about the cell itself.

The mesh state it reads (peers.json) is a file: it stays as it was when its proxy ends."""
from __future__ import annotations

import json
import os
import pathlib
import time
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
MESH, MESH_2 = "msh_" + "1" * 32, "msh_" + "2" * 32
IID, IID_2, OTHER = "ins_" + "a" * 32, "ins_" + "b" * 32, "ins_" + "c" * 32
FLOW, STOPPED, AGAIN = "messages flow", "ipc-proxy stopped (exit 2)", "Start this cell again."


@pytest.fixture(scope="module")
def amdx():
    return load_python_module(ROOT / "cli" / "amdx.py", "amdx_diag_running", cache=False)


@pytest.fixture
def cell(tmp_path, monkeypatch, amdx):
    """«roff» in one mesh, its own list fresh; its attached proxy's log ends with a good line. No proxy runs."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    for k in ("A4SX_HARNESS", "A4SX_MESH_SESSION", "CLAUDECODE"):
        monkeypatch.delenv(k, raising=False)
    cells = [{"name": "roff", "instance_id": IID, "mesh_id": MESH}]
    now = int(time.time())
    view = {"instance_id": IID, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "policy_mode": "grants",
            "rules": "ok", "list_fresh": True, "list_at": now - 60, "registered": True, "publish": {"published": True},
            "peers": []}
    docs = [(MESH, view, None)]
    running: list = []
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"default": None, "cells": cells})
    monkeypatch.setattr(amdx, "_cell_diag_key_docs", lambda name: docs)
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda config=None: running)
    d = pathlib.Path(amdx._cell_attach_proxy_dir(IID))
    d.mkdir(parents=True)
    (d / amdx.CELL_ATTACH_PROXY_LOG).write_text("2026-12-24T06:00:00Z a4sx-proxy-start\nmesh: connected to sender\n")
    os.makedirs(amdx._ipc_state_dir("roff"), exist_ok=True)

    def state(pid=None, start=None, raw=None):
        p = pathlib.Path(amdx._cca_dir()) / "cells"
        amdx._ipc_secure_dir(str(p), amdx._state_home())
        amdx.pf_write_private(str(p / (IID + ".json")), raw if raw is not None else json.dumps(
            {"instance_id": IID, "port": 45123, "token": "a" * 64, "pid": pid, "proc_start": start}).encode())

    def report(launch=None, peer=None, own=None):
        doc = amdx._cell_diag_collect("roff", launch, **({} if own is None else {"own": own}))
        return doc, "\n".join(amdx._cell_diag_report(json.loads(json.dumps(doc)), peer, False))
    return types.SimpleNamespace(state=state, report=report, running=running, view=view, docs=docs, cells=cells)


def _me(amdx):
    return os.getpid(), str(amdx._mesh_proc_start(os.getpid()))


def test_no_proxy_runs_beside_a_stopped_launch(cell):
    """The seen case: the launch's proxy stopped, the ended chat's is gone too. One advice, and nothing flows."""
    (doc, text) = cell.report({"cell": "roff", "mesh_id": MESH, "proxy_exit": 2})
    assert doc["meshes"][0]["proxy_running"] is False
    assert FLOW not in text and text.count(STOPPED) == 1
    assert AGAIN not in text and "connected to sender" not in text


def test_a_proxy_known_by_pid_and_start_flows(cell, amdx):
    cell.state(*_me(amdx))
    doc, text = cell.report()
    assert doc["meshes"][0]["proxy_running"] is True and "proxy_down" not in doc
    assert FLOW in text and "nothing to fix found here." in text


def test_another_process_with_the_pid_is_not_the_proxy(cell, amdx):
    pid, start = _me(amdx)
    cell.state(pid, start + "1")
    doc, text = cell.report()
    assert FLOW not in text and AGAIN in text and doc["proxy_down"]


@pytest.mark.parametrize("raw", [b"{", b"[]", b'{"pid": "1"}'])
def test_a_state_file_that_cant_be_read_says_neither(cell, raw):
    cell.state(raw=raw)
    doc, text = cell.report()
    assert FLOW not in text and AGAIN not in text and "proxy_down" not in doc and "stopped" not in text


def test_a_start_time_that_cant_be_read_says_neither(cell, amdx, monkeypatch):
    cell.state(*_me(amdx))
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: None)
    monkeypatch.setattr(amdx, "_mesh_proc_start", lambda pid: None)
    monkeypatch.setattr(amdx, "_agent_host_pid_alive", lambda pid, start=None: True)
    doc, text = cell.report()
    assert FLOW not in text and AGAIN not in text and "proxy_down" not in doc and "stopped" not in text


def test_a_running_launch_beside_an_ended_chats_proxy(cell):
    """The other way round: messages flow through the launch's proxy; the ended chat's is no reason to start again."""
    cell.running.append({"instance_id": IID})
    doc, text = cell.report()
    assert FLOW in text and AGAIN not in text and "proxy_down" not in doc


def test_the_launchers_own_word_on_its_proxy(cell):
    launch = {"cell": "roff", "mesh_id": MESH}
    doc, text = cell.report(launch, own=True)
    assert FLOW in text and AGAIN not in text and "proxy_down" not in doc
    doc, text = cell.report(launch, own=False)
    assert FLOW not in text


def test_the_launchers_tick_says_whether_its_proxy_runs(cell, amdx, tmp_path):
    proxy = types.SimpleNamespace(returncode=None, poll=lambda: proxy.returncode)
    tick = amdx._cell_diag_tick(str(tmp_path), "roff", {"cell": "roff", "mesh_id": MESH}, {"proxy": proxy})
    clock = [1000.0]
    real, amdx.time = amdx.time, types.SimpleNamespace(**{**vars(amdx.time), "monotonic": lambda: clock[0]})
    try:
        tick()
        first = json.loads((tmp_path / amdx.CELL_DIAG_FILE).read_text())
        proxy.returncode = 2
        clock[0] += amdx.CELL_DIAG_EVERY_S + 1
        tick()
    finally:
        amdx.time = real
    then = json.loads((tmp_path / amdx.CELL_DIAG_FILE).read_text())
    assert first["meshes"][0]["proxy_running"] is True and "proxy_exit" not in first["launch"]
    assert then["meshes"][0]["proxy_running"] is False and then["launch"]["proxy_exit"] == 2


def test_only_the_mesh_whose_proxy_runs_flows(cell):
    cell.cells.append({"name": "roff", "instance_id": IID_2, "mesh_id": MESH_2})
    cell.docs.append((MESH_2, {**cell.view, "instance_id": IID_2}, None))
    cell.running.append({"instance_id": IID_2})
    doc, text = cell.report()
    assert [m["proxy_running"] for m in doc["meshes"]] == [False, True]
    assert text.count("  " + FLOW) == 1 and text.index("  " + FLOW) > text.index(MESH_2)


def test_earlier_errors_never_say_that_messages_flow_without_a_proxy(cell, amdx):
    doc, _ = cell.report()
    doc["errors"] = [{"t": 5, "ev": "publish_failed", "code": "rate_limited"}]
    text = "\n".join(amdx._cell_diag_report(doc, None, False))
    assert FLOW not in text and "last proxy errors (codes only):" in text


@pytest.mark.parametrize("extra,flows", [({}, True), ({"launch": {"proxy_exit": 2}}, False),
                                         ({"proxy_down": {"reason": "x", "log": "/l"}}, False)])
def test_an_older_launchers_snapshot(cell, amdx, extra, flows):
    """It has no `proxy_running`: its own exit code, or an ended proxy, is all there is to go by."""
    doc, _ = cell.report()
    del doc["meshes"][0]["proxy_running"]
    doc.pop("proxy_down", None)
    doc.update(extra)
    assert (FLOW in "\n".join(amdx._cell_diag_report(doc, None, True))) is flows


@pytest.mark.parametrize("peer", ["roff", IID])
def test_the_cells_own_name_is_its_own_report(cell, peer):
    cell.running.append({"instance_id": IID})
    text = cell.report(peer=peer)[1]
    plain = cell.report()[1]
    cut = lambda t: [x for x in t.splitlines() if not x.startswith("cell «")]   # noqa: E731 — its `as of` time
    assert cut(text) == cut(plain) and "no link" not in text


@pytest.mark.parametrize("where", ["peers", "rows"])
def test_another_cell_with_the_same_name_is_that_cell(cell, where):
    cell.running.append({"instance_id": IID})
    if where == "peers":
        cell.view["peers"] = [{"instance_id": OTHER, "name": "roff", "path": "relay"}]
    else:
        cell.docs[0] = (MESH, cell.view, {"rows": [{"at": 5, "dir": "out", "peer": "roff", "peer_id": OTHER,
                                                    "msg_id": "01JA0000.abcd", "status": "inbox"}]})
    text = cell.report(peer="roff")[1]
    assert ("peers (1 with a link or messages):" if where == "peers" else "last deliveries with «roff»:") in text


def test_an_unknown_name_still_gets_the_advice(cell):
    cell.running.append({"instance_id": IID})
    assert "no link and no messages with «rolf»" in cell.report(peer="rolf")[1]
