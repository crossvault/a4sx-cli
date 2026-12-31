"""0.59.188, a user's Windows desktop run: two proxies of one attached cell started
within seconds (the poller's and the watch's); the second's Dedup compaction in Proxy.__init__ ran before the registry
name lock (taken only in run()) and its os.replace of dedup.log failed (WinError 5: the first held the file open).

- the proxy takes the attached cell's run lock FIRST (main_run, before Proxy()); a second one exits 0 and touches
  nothing; a4sx's start wait takes that exit as "another one runs" and keeps waiting for the state file;
- a4sx starts one proxy of a cell at a time (A/p/<…>/start.lock): a start under way answers "busy", never a spawn;
- a failed proxy start never removes the stored, approved cell; the answer says how to retry (`--as`), and `--as`
  starts the SAME instance again;
- "running" only once the live proxy answers and its cell is registered (mesh "up"); the MCP status says the same.
"""
from __future__ import annotations

import inspect
import json
import os
import pathlib
import threading
import types

import pytest

from tests._builders import load_python_module
from tests.test_cc_attach_cli import cca, _attach, _attach_dir, _poll, MESH, IID, IID_NEW, _store_cell  # noqa: F401
from tests.test_cli_mesh_registry import amdx, host, reg  # noqa: F401
from tests.test_cli_mesh_cell_claim import _claim_server, _approved, KEY  # noqa: F401

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_cca_race", cache=False)
_REAL_START = amdx._cell_attach_start_proxy   # read at import, before the cca fixture stubs it


# ---- the proxy: the run lock before any state ------------------------------------------------------------------------
def test_main_run_takes_the_run_lock_before_the_proxy_touches_its_state():
    src = inspect.getsource(ipc.main_run)
    assert src.index("attach_single_instance(") < src.index("p = Proxy(conf)")
    assert "Dedup(self.state)" in inspect.getsource(ipc.Proxy.__init__)   # the state work the lock now precedes


def test_a_second_proxy_of_the_same_cell_exits_0_and_touches_nothing(tmp_path, capsys):
    d = tmp_path / "attach"
    d.mkdir(mode=0o700)
    iid = "ins_" + "a" * 32
    ipc.attach_single_instance(str(d), iid)          # the first proxy: holds it
    held = list(ipc.ATTACH_RUN_LOCKS)
    try:
        state = tmp_path / "state"
        state.mkdir()
        (state / "dedup.log").write_text("x\n")
        before = sorted(p.name for p in state.iterdir())
        with pytest.raises(SystemExit) as e:
            ipc.attach_single_instance(str(d), iid)  # the second (a separate open: flock excludes it as another proc)
        assert e.value.code == ipc.ATTACH_ALREADY_EXIT == amdx.CELL_ATTACH_ALREADY_EXIT == 17   # its own code
        assert "another ipc-proxy of this cell is starting or running" in capsys.readouterr().err
        assert sorted(p.name for p in state.iterdir()) == before and (state / "dedup.log").read_text() == "x\n"
        ipc.attach_single_instance(str(d), "ins_" + "b" * 32)   # another cell: its own lock
    finally:
        for fd in ipc.ATTACH_RUN_LOCKS:
            os.close(fd)
        ipc.ATTACH_RUN_LOCKS.clear()
    assert held


# ---- a4sx: one start at a time; a second proxy's exit 0 is not a failure ---------------------------------------------
def test_a_start_under_way_is_never_a_second_spawn(cca, monkeypatch):
    spawned = []
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)
    monkeypatch.setattr(amdx, "_cell_attach_proxy_argv", lambda e: (["x"], ()))
    monkeypatch.setattr(amdx, "_cca_spawn_detached", lambda argv, **k: spawned.append(argv) or os.getpid())
    monkeypatch.setattr(amdx, "_cell_attach_wait_start", lambda iid, pid: None)
    d = amdx._cell_attach_proxy_dir(IID)
    amdx._ipc_secure_dir(d, amdx._state_home())
    fd = amdx.pf_open_regular(os.path.join(d, amdx.CELL_ATTACH_START_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    amdx.pf_lock(fd, blocking=False)                 # another start (the poller's) holds it
    try:
        got = _REAL_START({"instance_id": IID, "name": "reviewer", "mesh_id": MESH})
        assert got == {"pid": None, "busy": True} and spawned == []
    finally:
        os.close(fd)
    got = _REAL_START({"instance_id": IID, "name": "reviewer", "mesh_id": MESH})
    assert got == {"pid": os.getpid()} and len(spawned) == 1   # free again: one spawn
    assert amdx._CELL_ATTACH_START_FDS == []                    # released after its wait


def test_the_start_wait_takes_exit_0_as_another_proxy_and_waits_for_its_state(monkeypatch):
    import subprocess
    import sys
    seen = []

    def state(iid):
        seen.append(1)
        return {"pid": 1} if len(seen) > 3 else None   # the other proxy's state file appears a bit later
    monkeypatch.setattr(amdx, "_cca_proxy_state", state)
    q = subprocess.Popen([sys.executable, "-c", f"import sys; sys.exit({amdx.CELL_ATTACH_ALREADY_EXIT})"])
    assert amdx._cell_attach_wait_start(IID, q.pid) is None and len(seen) > 3
    r = subprocess.Popen([sys.executable, "-c", "import sys; sys.exit(3)"])
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)
    assert amdx._cell_attach_wait_start(IID, r.pid) == 3


# ---- never lose the approved cell; retry with --as --------------------------------------------------------------------
def test_a_failed_start_after_approval_keeps_the_cell_and_says_how_to_retry(cca, capsys, monkeypatch):
    _claim_server(cca.reg, (200, _approved()))
    rc, doc, *_ = _attach(capsys, mesh=MESH)
    fails = []

    def no_start(entry):   # the proxy dies at its start (the Windows dedup crash)
        fails.append(entry["instance_id"])
        amdx._CELL_ATTACH_LAST.update(why="PermissionError: [WinError 5] Access is denied", log="proxy.log")
        return None
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", no_start)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 0
    key = cca.reg.home / "state" / "a4sx" / "keys" / "cells" / MESH / "work-station.key"
    assert key.read_text().strip() == KEY                                         # kept
    assert [c["instance_id"] for c in amdx._mesh_cells_list(write=False)["cells"]] == [IID_NEW]
    cells = (cca.reg.home / "state" / "a4sx" / "cells.json").read_bytes()
    listed, kb = amdx._mesh_cells_list(write=False), key.read_bytes()
    rc, doc, *_ = _attach(capsys)                                                 # the next look: failed start, kept
    # review S4: after every failed-start answer the stored cell is untouched: the list (rebuilt from the keys), the
    # list file and the key file
    assert amdx._mesh_cells_list(write=False) == listed and key.read_bytes() == kb
    assert (cca.reg.home / "state" / "a4sx" / "cells.json").read_bytes() == cells
    assert rc == 0 and doc["state"] == "attached" and doc["proxy"] == "starting"
    retry = amdx.CELL_ATTACH_TEXT_RETRY.format(cell="work-station", prog=amdx.PROG)
    assert doc["say"][-1] == retry and "cell attach --as work-station --json" in retry
    assert key.exists() and fails == [IID_NEW, IID_NEW]
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda e: fails.append(e["instance_id"]) or {"pid": 7})
    rc, doc, *_ = _attach(capsys, agent_as="work-station")                        # the retry: the SAME instance
    assert rc == 0 and fails[-1] == IID_NEW and doc["cell"] == "work-station" and retry not in doc["say"]


# ---- "running" only once registered ----------------------------------------------------------------------------------
@pytest.mark.parametrize("mesh,proxy", [("up", "running"), ("connecting", "starting"), (None, "starting")])
def test_running_only_once_the_cell_is_registered(cca, capsys, monkeypatch, mesh, proxy):
    _store_cell("reviewer", iid=IID)
    cca.live[IID] = {"pid": os.getpid(), "port": 1, "token": "f" * 64}
    ans = (200, {"mesh": mesh, "watching": True}) if mesh else None

    def http(st, m, path, body=None, host=None, timeout=5.0, info=None):
        if ans is None:
            raise OSError("refused")
        return ans
    monkeypatch.setattr(amdx, "_cca_http", http)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["state"] == "attached" and doc["proxy"] == proxy


def test_the_endpoint_says_connecting_until_mesh_mode_is_up():
    started = threading.Event()
    m = types.SimpleNamespace(stopped=False, started=started)
    st = lambda: ipc.AttachEndpoint.mesh_state(types.SimpleNamespace(proxy=types.SimpleNamespace(  # noqa: E731
        conf={"mesh": {"mesh_id": "m"}}, mesh=m)))
    assert st() == ("connecting", None)
    started.set()
    assert st() == ("up", None)


def test_the_mcp_status_says_the_same(monkeypatch):
    b = {"cell": "erin", "instance_id": IID, "mesh_id": MESH, "mesh_name": "team"}
    monkeypatch.setattr(amdx, "_cca_host", lambda: (1, "1"))
    monkeypatch.setattr(amdx, "_cca_binding", lambda h: b)
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"port": 1, "token": "f" * 64})
    answers = {}
    monkeypatch.setattr(amdx, "_cca_http", lambda st, m, path, body=None, host=None, timeout=5.0, info=None:
                        (200, {"peers": ["bob"]}) if path.startswith("/v1/peers") else (200, answers))
    answers.update(mesh="connecting")   # not registered yet
    assert amdx._cca_tool("status", {}) == (amdx.CCA_TEXT_ZERO_UNREGISTERED.format(mesh="team"), False)
    answers.update(mesh="stopped", mesh_why="LibreSSL")
    assert amdx._cca_tool("status", {}) == (amdx.CCA_TEXT_MESH_STOPPED.format(cell="erin", why="LibreSSL"), True)
    answers.update(mesh="up")
    assert amdx._cca_tool("status", {})[0] == amdx.CCA_TEXT_M_STATUS_BOUND.format(cell="erin", mesh="team", n=1)
    json.dumps(answers)
