"""0.59.188, a user's Mac run on the test build.

(A) an unknown mesh state is never "up": a /v1/status without `mesh` (an older proxy) or none at all gives no
    "running", no N2, and the MCP status says R2;
(B) a newer `cell attach` replaces this cell's proxy when it is another build's or runs under another python (its
    argv: the python, the proxy file's sha, --mesh-client-version); an older one without them counts as older; the
    same build and python is kept; another cell's proxy (or another user's) is never touched.
"""
from __future__ import annotations

import os
import sys
import threading

import pytest

from tests.test_cc_attach_cli import cca, _attach, IID, _store_cell, MESH  # noqa: F401
from tests.test_cli_mesh_registry import amdx, host, reg  # noqa: F401

OTHER = "ins_" + "9" * 32
_REAL_START = amdx._cell_attach_start_proxy   # read at import, before the cca fixture stubs it
PID, START = 31337, "777"


# ---- (A) ------------------------------------------------------------------------------------------------------------
def test_an_old_style_status_is_not_running_and_not_n2(cca, capsys, monkeypatch):
    _store_cell("reviewer", iid=IID)
    cca.live[IID] = {"pid": os.getpid(), "port": 1, "token": "f" * 64, "instance_id": IID}
    monkeypatch.setattr(amdx, "_cca_http", lambda st, m, path, body=None, host=None, timeout=5.0, info=None:
                        (200, {"watching": True, "bound": True}))   # no `mesh`: an older proxy
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["proxy"] == "starting"
    assert doc["next"] == amdx.CCA_TEXT_NEXT_WATCH.format(cmd=amdx._cca_commands()["watch"])


def test_the_mcp_status_of_an_old_style_proxy_is_r2(monkeypatch):
    b = {"cell": "erin", "instance_id": IID, "mesh_id": MESH, "mesh_name": "team"}
    monkeypatch.setattr(amdx, "_cca_host", lambda: (1, "1"))
    monkeypatch.setattr(amdx, "_cca_binding", lambda h: b)
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"port": 1, "token": "f" * 64})
    monkeypatch.setattr(amdx, "_cca_http", lambda st, m, path, body=None, host=None, timeout=5.0, info=None:
                        (200, {"peers": []}) if path.startswith("/v1/peers") else (200, {"watching": True}))
    assert amdx._cca_tool("status", {}) == (amdx.CCA_TEXT_ZERO_UNREGISTERED.format(mesh="team"), False)
    assert amdx._cca_tool("list_peers", {}) == (amdx.CCA_TEXT_ZERO_UNREGISTERED.format(mesh="team"), False)


# ---- (B) ------------------------------------------------------------------------------------------------------------
def _proxy_argv(iid, py=None, proxy_file=None, version=None):
    argv = [py or sys.executable, proxy_file or "/old/ipc_proxy-a9e6057b.py", "run", "--agent", "reviewer",
            "--harness-kind", amdx.CELL_ATTACH_HARNESS, "--mesh-cell", iid]
    return argv + (["--mesh-client-version", version] if version else [])


@pytest.fixture
def running(cca, monkeypatch, tmp_path):
    """One live proxy of the cell (pid PID) whose argv the test sets; signals are recorded, never sent."""
    _store_cell("reviewer", iid=IID)
    facts = {"argv": None, "mine": True}
    real = amdx._proc_facts
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: ({"argv": facts["argv"], "ppid": 1, "start": START,
                                                           "mine": facts["mine"]} if pid == PID else real(pid)))
    sent = []

    def signal_one(pid, start, sig):
        sent.append((pid, start))
        cca.live.pop(IID, None)   # it ends
        return None
    monkeypatch.setattr(amdx, "_mesh_signal_one", signal_one)
    cca.live[IID] = {"pid": PID, "proc_start": START, "port": 1, "token": "f" * 64, "instance_id": IID}
    good = tmp_path / "ipc_proxy.py"
    good.write_bytes(b"x")
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", amdx._sha256_file(str(good)))
    monkeypatch.setattr(amdx, "_cca_http", lambda st, m, path, body=None, host=None, timeout=5.0, info=None:
                        (200, {"mesh": "up", "watching": False}))
    # the real start (its replacement step), with the spawn, the argv and the wait stubbed
    monkeypatch.setattr(amdx, "_cell_attach_proxy_argv", lambda e: (["x"], ()))
    monkeypatch.setattr(amdx, "_cca_spawn_detached", lambda argv, **k: cca.started.append({"instance_id": IID}) or 4242)
    monkeypatch.setattr(amdx, "_cell_attach_wait_start", lambda iid, pid: None)
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", _REAL_START)
    return type("R", (), {"facts": facts, "sent": sent, "good": str(good)})


@pytest.mark.parametrize("how", ["no_version", "old_version", "other_python", "other_build"])
def test_an_older_or_foreign_proxy_of_this_cell_is_replaced(running, cca, capsys, how):
    argv = {"no_version": _proxy_argv(IID, proxy_file=running.good),
            "old_version": _proxy_argv(IID, proxy_file=running.good, version="0.59.185"),
            "other_python": _proxy_argv(IID, py="/usr/bin/python3.9-clt", proxy_file=running.good,
                                        version=amdx.__version__),
            "other_build": _proxy_argv(IID, version=amdx.__version__)}[how]
    running.facts["argv"] = argv
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert running.sent == [(PID, START)]                                 # exactly that proxy, verified by its start
    assert [e["instance_id"] for e in cca.started] == [IID]               # ours started instead
    assert rc == 0 and doc["proxy"] == "starting"


def test_the_same_build_and_python_is_kept(running, cca, capsys):
    running.facts["argv"] = _proxy_argv(IID, proxy_file=running.good, version=amdx.__version__)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert running.sent == [] and cca.started == [] and doc["proxy"] == "running"


# ---- re-review B: the proxy's own identity (its state file), never argv[0] when it has one ---------------------------
def _ident(running, **kw):
    st = dict({"pid": PID, "proc_start": START, "port": 1, "token": "f" * 64, "instance_id": IID,
               "python": sys.executable, "proxy_sha": amdx.IPC_PROXY_SHA, "client_version": amdx.__version__}, **kw)
    return st


def test_a_framework_python_with_the_same_identity_is_kept(running, cca, capsys):
    """macOS framework Python: argv[0] is …/Python.app/Contents/MacOS/Python, its sys.executable is ours: kept."""
    running.facts["argv"] = _proxy_argv(IID, py="/opt/homebrew/Frameworks/Python.framework/Versions/3.12/Resources/"
                                                "Python.app/Contents/MacOS/Python", proxy_file="/x/ipc_proxy.py")
    cca.live[IID] = _ident(running)
    assert amdx._cell_attach_proxy_foreign(cca.live[IID], IID) is False
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert running.sent == [] and cca.started == [] and doc["proxy"] == "running"


@pytest.mark.parametrize("field,value", [("python", "/usr/bin/python3.9"), ("proxy_sha", "0" * 64),
                                         ("client_version", "0.59.185"), ("client_version", None)])
def test_a_different_identity_is_replaced(running, cca, capsys, field, value):
    running.facts["argv"] = _proxy_argv(IID, proxy_file=running.good, version=amdx.__version__)   # argv looks fine
    cca.live[IID] = _ident(running, **{field: value})
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert running.sent == [(PID, START)] and [e["instance_id"] for e in cca.started] == [IID]


@pytest.mark.parametrize("who", ["another_cell", "another_user", "another_start"])
def test_another_cells_or_users_proxy_is_never_touched(running, cca, monkeypatch, who):
    running.facts["argv"] = _proxy_argv(OTHER if who == "another_cell" else IID)   # older-looking, all of them
    if who == "another_user":
        running.facts["mine"] = False
    st = dict(cca.live[IID], proc_start="other" if who == "another_start" else START)
    assert amdx._cell_attach_proxy_foreign(st, IID) is False
    assert running.sent == []


# ---- CLI 1.0.8: the replaced proxy drains a waiting message for up to 5 s before it ends -----------------------------
def _slow_stop(cca, monkeypatch, after):
    timers = []

    def signal_one(pid, start, sig):
        t = threading.Timer(after, lambda: cca.live.pop(IID, None))
        t.daemon = True
        timers.append(t)
        t.start()
    monkeypatch.setattr(amdx, "_mesh_signal_one", signal_one)
    return timers


def test_a_proxy_that_drains_its_message_is_waited_for_and_then_replaced(running, cca, monkeypatch, capsys):
    running.facts["argv"] = _proxy_argv(IID, version="0.59.185")
    _slow_stop(cca, monkeypatch, 5.5)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert [e["instance_id"] for e in cca.started] == [IID]   # ours runs, the cell isn't left offline
    assert rc == 0 and doc["proxy"] == "starting"


def test_a_proxy_that_is_still_stopping_is_never_reported_as_running(running, cca, monkeypatch):
    running.facts["argv"] = _proxy_argv(IID, version="0.59.185")
    monkeypatch.setattr(amdx, "CELL_ATTACH_STOP_WAIT_S", 0.3, raising=False)
    monkeypatch.setattr(amdx, "CELL_ATTACH_START_WAIT_S", 0.3)
    timers = _slow_stop(cca, monkeypatch, 30)
    try:
        assert amdx._cell_attach_start_proxy({"instance_id": IID, "name": "reviewer"}) is None
    finally:
        timers[0].cancel()
    assert cca.started == [] and "is still running after" in amdx._CELL_ATTACH_LAST["why"]
    assert amdx._CELL_ATTACH_LAST["log"].endswith("proxy.log")
