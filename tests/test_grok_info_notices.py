"""Grok cells and #2309 (c)'s quiet notices: Grok has no UserPromptSubmit hook, so nothing read the
info-*.json spool. Now the cell's mesh tool hands them over with its next result, and the notices about the mesh's
safety (it stopped, the rules changed or can't be read, every peer denied, a stale revocation list, the cell moved)
take a turn of their own in a Grok cell. A turn-notice is either a turn or in the spool, never both; the limit stays
one per key per 10 minutes, per cell (each cell has its own proxy)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import types

import pytest

from tests.test_cli_launch_notices_2080 import _stub_proxy, amdx, ipc


def _proxy(tmp_path, grok=True, delivers=True, uncertain=False, spool=True):
    """A Grok cell's proxy (or a Claude cell's), its notice threads joined by _settle()."""
    p, _ = _stub_proxy()
    got = []
    d = tmp_path / "sn"
    d.mkdir(mode=0o700, parents=True)
    p.sender_dir = str(d) if spool else None
    p.mesh_noticed = {}
    p.conf = {"harness": "grok"} if grok else {}
    p.threads = []

    def deliver(label, sock, mode, text, nid, info=None, **kw):
        got.append((label, text))
        if uncertain and info is not None:
            info["uncertain"] = True   # as _deliver_grok on GrokUncertain: it may be in the session
        return delivers
    p.deliver = deliver
    p.lock = __import__("threading").Lock()
    p.mesh_local_notice = types.MethodType(ipc.Proxy.mesh_local_notice, p)
    p._grok_notice_worker = types.MethodType(ipc.Proxy._grok_notice_worker, p)
    p.grok_notice_turn = lambda *a: p.threads.append(ipc.Proxy.grok_notice_turn(p, *a))
    return p, got, d


def _settle(p):
    import time as _t
    end = _t.monotonic() + 10   # a broken worker fails the test instead of hanging the run
    for q in p.threads:
        while q is not None and q.unfinished_tasks and _t.monotonic() < end:
            _t.sleep(0.01)
        assert q is None or not q.unfinished_tasks, "a notice was never taken"


def _spool(d):
    return sorted(n for n in os.listdir(d) if n.startswith("info-") and n.endswith(".json"))


@pytest.mark.parametrize("key", ["mesh-stopped", "rules_unavailable", "revocation_stale", "mesh-cell-moved",
                                 "policy:0123456789abcdef", "closed-preset:fedcba9876543210"])
def test_a_safety_notice_is_a_turn_in_a_grok_cell_and_not_also_in_the_spool(tmp_path, key):
    p, got, d = _proxy(tmp_path)
    p.mesh_local_notice(key, "Mesh mode stopped: «x» was started on another computer.")
    _settle(p)
    assert len(got) == 1 and got[0][1].startswith("[a4sx ipc-proxy notice] Mesh mode stopped")
    assert _spool(d) == []


def test_not_taken_as_a_turn_it_goes_to_the_spool_once(tmp_path):
    p, got, d = _proxy(tmp_path, delivers=False)          # e.g. before Grok's first turn
    p.mesh_local_notice("mesh-stopped", "Mesh mode stopped.")
    _settle(p)
    assert len(got) == 1 and len(_spool(d)) == 1
    p.mesh_local_notice("mesh-stopped", "Mesh mode stopped.")   # within 10 minutes: nothing more, anywhere
    _settle(p)
    assert len(got) == 1 and len(_spool(d)) == 1


def test_other_notices_stay_quiet_in_a_grok_cell_and_a_claude_cell_is_unchanged(tmp_path):
    p, got, d = _proxy(tmp_path)
    p.mesh_local_notice("mesh-client-update", "a newer a4sx is out.")
    assert got == [] and len(_spool(d)) == 1
    c, cgot, cd = _proxy(tmp_path / "c", grok=False)
    c.mesh_local_notice("mesh-stopped", "Mesh mode stopped.")
    assert cgot == [] and len(_spool(cd)) == 1               # Claude Code's hook reads it with the next turn


def test_a_flows_notice_is_a_turn_in_a_grok_cell_and_spooled_once_if_not_taken(tmp_path):
    p, got, d = _proxy(tmp_path)
    p.flows = types.SimpleNamespace(state="invalid", shut=lambda: None)
    p.flows_bad_noticed = None
    ipc.Proxy._flows_state_notice(p)
    _settle(p)
    assert len(got) == 1 and "every peer is denied" in got[0][1] and _spool(d) == []
    q, qgot, qd = _proxy(tmp_path / "q", delivers=False)
    q.flows = types.SimpleNamespace(state="invalid", shut=lambda: None)
    q.flows_bad_noticed = None
    ipc.Proxy._flows_state_notice(q)
    _settle(q)
    assert len(qgot) == 1 and len(_spool(qd)) == 1


def test_the_tool_takes_the_spool_oldest_first_once_and_only_a4sxs_texts(tmp_path):
    d = tmp_path / "sn"
    d.mkdir(mode=0o700)
    for i, t in enumerate(("[a4sx ipc-proxy notice] first", "not ours", "[a4sx ipc-proxy notice] second\x1b[2J",
                           "[a4sx ipc-proxy notice] third")):
        (d / f"info-{i:020d}-aaaaaa.json").write_text(json.dumps({"v": 1, "text": t}))
    (d / "msgid0001.json").write_text(json.dumps({"v": 1, "text": "[a4sx ipc-proxy notice] a send's, not info"}))
    assert amdx._grok_mesh_take_info(str(d)) == ["[a4sx ipc-proxy notice] first", "[a4sx ipc-proxy notice] third"]
    assert amdx._grok_mesh_take_info(str(d)) == [] and sorted(os.listdir(d)) == ["msgid0001.json"]


def test_more_than_the_bound_waits_for_the_next_call(tmp_path):
    d = tmp_path / "sn"
    d.mkdir(mode=0o700)
    for i in range(6):
        (d / f"info-{i:020d}-aaaaaa.json").write_text(json.dumps({"v": 1, "text": "[a4sx ipc-proxy notice] " + "x" * 1900}))
    first = amdx._grok_mesh_take_info(str(d))
    assert len(first) == 4 and len(amdx._grok_mesh_take_info(str(d))) == 2


def test_the_mcp_server_adds_them_to_a_tool_result(tmp_path, monkeypatch):
    """Through the real server: list_peers comes back with the quiet notice after the peer list."""
    from tests.test_cli_grok_g2_mesh_tools import _short
    cfg, run, notes = _short("gic"), _short("gir"), _short("gin")
    os.makedirs(os.path.join(cfg, "sessions"))
    for x in (cfg, run, notes):
        os.chmod(x, 0o700)
    with open(os.path.join(notes, f"info-{1:020d}-aaaaaa.json"), "w") as f:
        json.dump({"v": 1, "text": "[a4sx ipc-proxy notice] the mesh's rules changed: «bob» can't message you now."}, f)
    env = {**os.environ, "A4SX_MESH_CFG": cfg, "A4SX_MESH_RUN": run, "A4SX_MESH_CELL": "grok-m1",
           "A4SX_MESH_NOTICES": notes}
    reqs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_peers", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_peers", "arguments": {}}}]
    p = subprocess.run([sys.executable, "-I", os.path.realpath(amdx.__file__), "grok-mesh-mcp"],
                       input="\n".join(json.dumps(r) for r in reqs) + "\n", capture_output=True, text=True,
                       timeout=60, env=env)
    out = {m["id"]: m for m in map(json.loads, p.stdout.splitlines())}
    t2 = out[2]["result"]["content"][0]["text"]
    assert t2.endswith("[a4sx ipc-proxy notice] the mesh's rules changed: «bob» can't message you now.")
    assert "rules changed" not in out[3]["result"]["content"][0]["text"]   # taken once


def test_a_notice_grok_may_have_taken_is_never_spooled_too(tmp_path):
    """#2533 review B1: GrokUncertain (the prompt may be in the session): no second copy in the spool."""
    p, got, d = _proxy(tmp_path, delivers=False, uncertain=True)
    p.mesh_local_notice("mesh-stopped", "Mesh mode stopped.")
    _settle(p)
    assert len(got) == 1 and _spool(d) == [] and ("grok_notice_uncertain", {"key": "mesh-stopped",
                                                                          "nid": p.events[-1][1]["nid"]}) in p.events


def test_the_caller_never_waits_for_the_grok_turn(tmp_path):
    """#2533 review B2: the action a safety notice announces (stop mesh mode, close links) runs at once."""
    import threading
    import time as _t
    gate = threading.Event()
    p, got, d = _proxy(tmp_path)
    slow = p.deliver
    p.deliver = lambda *a, **kw: gate.wait(10) and slow(*a, **kw)
    t0 = _t.monotonic()
    p.mesh_local_notice("mesh-cell-moved", "this cell now runs on another computer.")
    assert _t.monotonic() - t0 < 1 and got == []   # returned before the delivery happened
    gate.set()
    _settle(p)
    assert len(got) == 1


def test_without_a_spool_a_notice_grok_didnt_take_is_logged(tmp_path):
    p, got, d = _proxy(tmp_path, delivers=False, spool=False)
    p.mesh_local_notice("rules_unavailable", "the mesh's rules can't be read right now.")
    _settle(p)
    assert any(k == "grok_notice_lost" for k, _ in p.events)


def test_launch_notices_stay_quiet_in_a_grok_cell(tmp_path):
    p, got, d = _proxy(tmp_path)
    ipc.Proxy._launcher_notice(p, "mesh-up", "this cell is on the mesh now.")
    assert got == [] and len(_spool(d)) == 1


def test_two_safety_notices_reach_grok_in_the_order_they_came(tmp_path):
    """#2533 review 2: "«bob» can't message you now", then "may now": never the other way round."""
    import threading
    import time as _t
    gate = threading.Event()
    p, got, d = _proxy(tmp_path)
    slow = p.deliver
    first = []

    blocked = threading.Event()

    def deliver(*a, **kw):
        if not first:   # the first one is slow: the second must still come after it
            first.append(1)
            blocked.set()
            gate.wait(10)
        return slow(*a, **kw)
    p.deliver = deliver
    p.mesh_local_notice("policy:aaaaaaaaaaaaaaaa", "the rules changed: «bob» can't message you now.")
    assert blocked.wait(10)   # the first delivery is under way and held
    p.mesh_local_notice("policy:bbbbbbbbbbbbbbbb", "the rules changed: «bob» may message you now.")
    _t.sleep(0.2)
    assert len(got) == 0      # the second waits behind it (one thread per notice would have delivered it by now)
    gate.set()
    _settle(p)
    assert ["can't" in got[0][1], "may" in got[1][1]] == [True, True]


def test_no_worker_thread_means_the_spool_not_a_silent_loss(tmp_path, monkeypatch):
    """#2533 review 3: a worker that can't start never leaves a queue nobody takes."""
    import threading
    p, got, d = _proxy(tmp_path)
    monkeypatch.setattr(threading.Thread, "start", lambda self: (_ for _ in ()).throw(RuntimeError("can't start")))
    p.mesh_local_notice("mesh-stopped", "Mesh mode stopped.")
    assert got == [] and len(_spool(d)) == 1 and getattr(p, "_grok_notice_q", None) is None
