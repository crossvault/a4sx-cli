"""12-03: a registry restart answers 503 `warming` for a while. Measured on the 0.773.0 / 0.775.0 restarts, every cell
proxy retried the mint once a second, plus the revocation and peer polls and relay dials (25 in 23 s): a retry storm on
a cold server. Now every registry call of a proxy goes through ONE shared gate (MeshWarmGate): Retry-After (seconds or an
HTTP date, 1..300 s) on any 503, else full-jitter backoff capped at 30 s, one probe at a time, reset on any other
answer. `a4sx cell diagnose` reads the proxy's registry state and never says "messages flow" meanwhile. And a new link
replays only the receipts the peer may not have (#2170 follow-up), not the launch's whole history."""
from __future__ import annotations

import collections
import email.utils
import json
import os
import pathlib
import random
import sys
import threading
import time
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import MESH, clean_store, ipc, nodes, reg, wait_for  # noqa: E402,F401

from tests.test_cli_launch_notices_2080 import amdx  # noqa: E402


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


# ---- Retry-After parsing ---------------------------------------------------------------------------------------------
def test_retry_after_seconds_and_http_date_are_parsed_and_clamped():
    ra = ipc.mesh_retry_after
    assert ra("7") == 7.0 and ra(" 12 ") == 12.0 and ra(4) == 4.0 and ra(2.5) == 2.5
    assert ra("0") == 1.0 and ra(0) == 1.0                               # below 1 s: 1 s
    assert ra("-3") is None and ra(-3) is None                           # a negative is no delay-seconds, either way
    assert ra("100000") == 300.0 and ra(10 ** 9) == 300.0                # above 300 s: 300 s
    now = 1_800_000_000.0
    date = email.utils.formatdate(now + 42, usegmt=True)                  # "Fri, 15 Jan 2027 08:00:42 GMT"
    assert ra(date, now=now) == pytest.approx(42.0, abs=1)
    assert ra(email.utils.formatdate(now - 600, usegmt=True), now=now) == 1.0           # in the past: 1 s
    assert ra(email.utils.formatdate(now + 86400, usegmt=True), now=now) == 300.0       # a day: 300 s
    for bad in (None, True, "", "soon", "Fri, 99 Foo 2026", "x" * 100, float("nan")):
        assert ra(bad) is None, bad


# ---- the gate itself (a fake clock) ------------------------------------------------------------------------------------
def test_the_gate_honours_retry_after_with_jitter_and_lets_one_probe_through():
    clk = Clock()
    g = ipc.MeshWarmGate(1.0, 30.0, clock=clk, rand=lambda lo, hi: lo)   # the factor's low end: exactly the server's
    assert g.admit() and not g.active()
    assert g.note(503, "warming", 7.0) and g.remaining() == pytest.approx(7.0)
    assert not g.admit() and g.waiting()
    clk.t += 6.9
    assert not g.admit()
    clk.t += 0.2
    assert g.admit()                       # the one probe
    assert not g.admit() and g.waiting()   # the others wait for its answer
    g.note(503, "warming", 500.0)          # clamped to 300 s
    assert g.remaining() == pytest.approx(300.0)
    clk.t += 300.0
    assert g.admit()
    g.note(503, "warming", 0.1)            # clamped up to 1 s
    assert g.remaining() == pytest.approx(1.0)
    hi = ipc.MeshWarmGate(1.0, 30.0, clock=clk, rand=lambda lo, hi_: hi_)   # the factor's high end: 1.5 x
    hi.note(503, "warming", 10.0)
    assert hi.remaining() == pytest.approx(15.0)
    hi.ok()
    hi.note(503, "warming", 250.0)         # stretched, still at most 300 s
    assert hi.remaining() == pytest.approx(300.0)
    spread = {round(ipc.MeshWarmGate(clock=clk, rand=random.Random(i).uniform).warming(5.0), 2) for i in range(20)}
    assert len(spread) > 10 and all(5.0 <= w <= 7.5 for w in spread)   # cells don't come back in lockstep


def test_without_retry_after_it_backs_off_with_full_jitter_up_to_30s_and_resets_on_success():
    clk, bounds = Clock(), []
    g = ipc.MeshWarmGate(1.0, 30.0, clock=clk, rand=lambda lo, hi: bounds.append((lo, hi)) or hi)
    for _ in range(8):
        g.note(503, None, envelope=False)   # a maintenance page: no JSON, no Retry-After
        clk.t += g.remaining()
    assert bounds == [(0.0, 1.0), (0.0, 2.0), (0.0, 4.0), (0.0, 8.0), (0.0, 16.0), (0.0, 30.0), (0.0, 30.0),
                      (0.0, 30.0)]
    g.note(200, None)                      # an answer: it is up, every call goes again, the backoff starts over
    assert not g.active() and g.admit() and g.remaining() == 0.0
    g.note(503, "warming")
    assert bounds[-1] == (0.0, 1.0)
    g.note(401, "auth_invalid")            # a JSON refusal: past the warming gate, so it is up
    assert not g.active()
    g.note(503, "warming")
    g.note(0, None)                        # no answer at all: says nothing about warming, frees the probe
    assert g.active() and g.last == "unreachable"
    g.note(0, None)                        # two in a row (fix/ipc-reconnect-pacing): "unreachable" from here on (the
    # JWKS loses its warming exemption); the warming wait still stands
    assert not g.active() and g.unreachable_closed() and g.waiting()


def test_answers_in_flight_when_it_closes_count_one_step():
    clk, bounds = Clock(), []
    g = ipc.MeshWarmGate(1.0, 30.0, clock=clk, rand=lambda lo, hi: bounds.append(hi) or hi)
    for _ in range(5):                     # five loops' calls were on their way when the restart began
        g.note(503, "warming")
    assert g.fails == 1 and set(bounds) == {1.0}


def test_only_warming_closes_the_gate_never_one_calls_own_503():
    clk = Clock()
    g = ipc.MeshWarmGate(1.0, 30.0, clock=clk)
    # the relay's 503 limit_check_unavailable (one peer's tier can't be read): that call's own error
    assert not g.note(503, "limit_check_unavailable", 60.0) and not g.active() and g.admit()
    g.note(503, "warming", 5.0)
    assert g.active()
    clk.t += 10
    assert g.admit()                       # the probe
    assert not g.note(503, "limit_check_unavailable", 60.0)
    assert g.active() and g.admit()        # neither closed for 60 s nor reset: the next call probes
    for st in (502, 504):                  # nginx while the registry process is down or hung: closed, never opened
        g2 = ipc.MeshWarmGate(1.0, 30.0, clock=clk)
        assert g2.note(st, None, envelope=False) and g2.active() and g2.last == "down"
    g.note(403, None, envelope=False)      # a relay denial without a body (no denial-response extension): no news
    assert g.active()


def test_no_tight_loop_over_a_simulated_window():
    """Five loops (mint 1 s, revocations, peers, rendezvous 5 s floors, the relay listen 1 s) against a registry that
    answers 503 for 10 simulated minutes: without a Retry-After the shared gate lets through a probe after each
    jittered wait (ending at 30 s each); with the collector's usual Retry-After 5 about one call per 6 s (5 x
    1..1.5). Before: about 1,560 calls (each loop at its own floor)."""
    for ra, least, most in ((None, 25, 60), (5.0, 80, 125)):
        clk = Clock()
        g = ipc.MeshWarmGate(1.0, 30.0, clock=clk, rand=random.Random(1).uniform)
        floors = [1.0, 5.0, 5.0, 5.0, 1.0]
        nxt = [clk.t] * len(floors)
        calls = 0
        end = clk.t + 600
        while clk.t < end:
            for i, f in enumerate(floors):
                if clk.t < nxt[i]:
                    continue
                if g.admit():
                    calls += 1
                    g.note(503, "warming", ra)
                nxt[i] = clk.t + max(f, g.remaining())
            clk.t += 0.05
        assert least <= calls <= most, (ra, calls)


# ---- a real proxy against the fake registry -----------------------------------------------------------------------------
def _calls_since(reg, n):
    return [c for c in reg.calls[n:] if c[1] != "/.well-known/a4sx-mesh-jwks.json"]


def _registered(nodes):
    """A registered proxy with a member token and no loops running (nothing else answers into its gate)."""
    m = nodes("alice", start=False)
    m.register()
    m.mint()
    return m


def test_a_warming_registry_with_retry_after_is_asked_at_its_pace_and_every_loop_waits(nodes, reg):
    m = nodes("alice")
    reg.warming, reg.warming_retry_after = True, "1"
    m.token_at = float("-inf")                          # a mint is due: the old code asked every second
    assert wait_for(lambda: m.warm.active(), timeout=10), m.host.events
    n, t0 = len(reg.calls), time.monotonic()
    time.sleep(1.5)
    got, spent = _calls_since(reg, n), time.monotonic() - t0
    # one probe per 1..1.5 s at most (+1 for a long-poll that was already on its way); five loops at their floors
    # (the mint every second, three polls and the relay) asked about 10 times in 3 s before
    assert len(got) <= int(spent) + 2, got
    ev = m.host.ev("registry_warming")
    assert ev and ev[-1].get("retry_after") == 1
    t_open = time.monotonic()
    reg.warming = False
    assert wait_for(lambda: not m.warm.active(), timeout=8), m.host.events[-10:]   # one answer opens it for all
    assert wait_for(lambda: m.token_at > t_open, timeout=8), m.host.events[-10:]     # and the due mint goes out


def test_an_http_date_retry_after_and_a_maintenance_page_close_the_gate(nodes, reg):
    m = _registered(nodes)
    reg.warming = True
    reg.warming_retry_after = email.utils.formatdate(time.time() + 20, usegmt=True)
    with pytest.raises(ipc.MeshError) as ei:
        m._call("GET", f"/meshes/{MESH}/revocations?wait=0")
    assert ei.value.code == "warming" and ei.value.status == 503
    assert 17 <= m.warm.remaining() <= 31 and 18 <= ei.value.details["retry_after_s"] <= 21
    with pytest.raises(ipc.MeshError) as ei:              # held back: nothing is sent
        n = len(reg.calls)
        m._call("GET", f"/meshes/{MESH}/peers?wait=0")
    assert getattr(ei.value, "gated", False) and _calls_since(reg, n) == []
    n = len(reg.calls)
    assert m.jwks.fetch() and len(reg.calls) == n + 1     # the JWKS still goes out (the registry serves it warming)
    m.warm.ok()
    reg.warming_body, reg.warming_retry_after = b"<html>maintenance</html>", "10"   # nginx: not JSON
    with pytest.raises(ipc.MeshError) as ei:
        m._call("GET", f"/meshes/{MESH}/revocations?wait=0")
    assert ei.value.code == "http_503" and 9 <= m.warm.remaining() <= 15
    reg.warming, reg.warming_body, reg.warming_retry_after = False, None, None
    m.warm.ok()
    m._call("GET", f"/meshes/{MESH}/revocations?wait=0")    # success: the gate stays open
    assert not m.warm.active() and m._registry_view() == {"registry": "ok", "registry_at": None}


def test_502_and_504_close_the_gate_and_a_429_keeps_its_own_retry_after(nodes, reg):
    m = _registered(nodes)
    real = m.reg.request
    for st in (502, 504):
        m.warm.ok()
        m.reg.request = lambda *a, st=st, **kw: (st, None)
        with pytest.raises(ipc.MeshError) as ei:
            m._call("GET", f"/meshes/{MESH}/peers?wait=0")
        assert ei.value.code == f"http_{st}" and m.warm.active() and m._registry_view()["registry"] == "down"
    m.warm.ok()
    m.reg.request = lambda *a, **kw: (429, {"error": {"code": "rate_limited", "message": "x",
                                                      "details": {"retry_after_s": 1200}}})
    with pytest.raises(ipc.MeshError) as ei:
        m._call("PUT", f"/meshes/{MESH}/peers/self", body={})
    assert ei.value.details["retry_after_s"] == 1200 and not m.warm.active()   # a 429 is that call's own pace
    m.reg.request = real


def test_a_non_warming_503_is_that_calls_own_error_and_holds_nothing(nodes, reg, monkeypatch):
    """Review B1: the relay's 503 limit_check_unavailable (retry_after_s 60) for one peer never holds the mint, the
    polls, the publish, the listen or other dials, and the diagnose doesn't say the server is starting."""
    m = _registered(nodes)
    m.relay_claim = lambda: {"v": 1, "port": 1}
    tried = []

    def connect(reg_, path, hdr, timeout, port=None):
        tried.append(path)
        e = ipc.MeshError("limit_check_unavailable", "x")
        e.status, e.details, e.retry_after, e.envelope = 503, {"retry_after_s": 60}, 60.0, True
        raise e
    monkeypatch.setattr(ipc, "mesh_ws_connect", connect)
    with pytest.raises(ipc.MeshError) as ei:
        m._relay_ws("op=dial&to=ins_" + "b" * 32)
    assert ei.value.code == "limit_check_unavailable" and not m.warm.active() and not m.warm.waiting()
    with pytest.raises(ipc.MeshError):
        m._relay_ws("op=dial&to=ins_" + "c" * 32)
    assert len(tried) == 2                                   # the next dial goes out
    n = len(reg.calls)
    m._call("GET", f"/meshes/{MESH}/revocations?wait=0")    # and so does the next registry call
    assert len(_calls_since(reg, n)) == 1
    assert m._registry_view()["registry"] != "warming"


def test_the_relay_dial_honours_retry_after_and_shares_the_gate_but_an_accept_goes_out(nodes, reg, monkeypatch):
    m = _registered(nodes)
    m.relay_claim = lambda: {"v": 1, "port": 1}
    tried = []

    def connect(reg_, path, hdr, timeout, port=None):
        tried.append(path)
        e = ipc.MeshError("http_503", "maintenance")
        e.status, e.details, e.retry_after, e.envelope = 503, {}, ipc.mesh_retry_after("10"), False
        raise e
    monkeypatch.setattr(ipc, "mesh_ws_connect", connect)
    with pytest.raises(ipc.MeshError):
        m._relay_ws("op=dial&to=ins_" + "b" * 32)
    assert len(tried) == 1 and 9 <= m.warm.remaining() <= 15
    for _ in range(5):                                      # every later dial waits, and so do the HTTP calls
        with pytest.raises(ipc.MeshError) as ei:
            m._relay_ws("op=dial&to=ins_" + "b" * 32)
        assert ei.value.gated
    with pytest.raises(ipc.MeshError) as ei:
        m._call("GET", f"/meshes/{MESH}/peers?wait=0")
    assert ei.value.gated and len(tried) == 1
    # review S3: an offer that came over the live listen is accepted whatever the gate says
    with pytest.raises(ipc.MeshError) as ei:
        m._relay_ws("op=accept&link=x", gated=False)
    assert not getattr(ei.value, "gated", False) and len(tried) == 2 and tried[-1].endswith("op=accept&link=x")
    m.echo_port = 1                                         # review N8: the punch's echo probe waits too
    assert m.echo(None) is None


def test_a_bootstrap_into_a_warming_registry_waits_says_so_and_registers_when_ready(nodes, reg):
    reg.warming, reg.warming_retry_after = True, "1"
    m = nodes("alice", start=False)
    m.start()
    peers = os.path.join(m.ident.dir, "peers.json")
    assert wait_for(lambda: os.path.exists(peers) and json.load(open(peers)).get("registry") == "warming", timeout=10)
    doc = json.load(open(peers))
    assert doc["registered"] is False and abs(doc["registry_at"] - time.time()) < 10
    n, t0 = len(reg.calls), time.monotonic()
    time.sleep(1.2)
    assert len(_calls_since(reg, n)) <= int(time.monotonic() - t0) + 1, reg.calls[n:]   # one try per 1..1.5 s
    reg.warming = False
    assert m.started.wait(10), m.host.events
    assert wait_for(lambda: json.load(open(peers)).get("registry") == "ok"
                    and json.load(open(peers)).get("registered") is True, timeout=10)
    m.asleep = True                                         # asleep: nothing is asked, nothing is said about it
    assert m._registry_view() == {"registry": None, "registry_at": None}
    m.asleep = False


# ---- `a4sx cell diagnose` -----------------------------------------------------------------------------------------------
def _doc(**mesh):
    return {"v": 1, "agent": "a", "cli": amdx.__version__, "launch": {"cell": "a"},
            "meshes": [{"mesh_id": "msh_" + "1" * 32, "instance_id": "ins_" + "2" * 32, "peers": [],
                        "deliveries": [], **mesh}]}


def test_the_diagnose_says_the_server_is_starting_never_that_messages_flow():
    rep = lambda **kw: "\n".join(amdx._cell_diag_report(_doc(**kw), None, True))  # noqa: E731
    now = int(time.time())
    new = rep(list_fresh=True, list_at=1, registry="warming", registry_at=now, registered=False,
              publish={"published": False, "error": None})
    assert "messages flow" not in new and amdx.CELL_TEXT_DIAG_WARMING_NEW in new and "not registered" not in new
    assert amdx.CELL_TEXT_DIAG_WARMING_NEW == ("the server is starting up; this cell will register when it's ready "
                                               "(messages wait)")
    up = rep(list_fresh=True, list_at=1, registry="warming", registry_at=now, registered=True)
    assert "messages flow" not in up and amdx.CELL_TEXT_DIAG_WARMING in up
    assert amdx.CELL_TEXT_DIAG_WARMING == "the server is starting up; this cell will reconnect to it when it's ready"
    unreg = rep(list_fresh=True, list_at=1, registry="ok", registered=False, publish={"published": False})
    assert "messages flow" not in unreg and unreg.count("not registered") == 1
    assert "not registered with the server yet (messages wait)" in unreg
    stale = rep(list_fresh=False, list_at=1, registry="warming", registry_at=now, registered=True)
    assert "paused: no fresh list" in stale and amdx.CELL_TEXT_DIAG_WARMING in stale
    ok = rep(list_fresh=True, list_at=1, registry="ok", registered=True)
    assert "messages flow" in ok and "starting up" not in ok
    older = rep(list_fresh=True, list_at=1)                  # an older proxy's peers.json: as before
    assert "messages flow" in older
    # review S4: an old warming answer (the network went away since, or the cell sleeps) is not "starting up"
    old = rep(list_fresh=True, list_at=1, registry="warming", registry_at=now - 3600, registered=False)
    assert "starting up" not in old and amdx.CELL_TEXT_DIAG_UNREGISTERED in old
    asleep = rep(list_fresh=True, list_at=1, registry=None, registered=True)
    assert "starting up" not in asleep
    # review S4: mesh mode ended: only "off the mesh", never "not registered yet" or "starting up" beside it
    stopped = rep(list_fresh=False, registry="warming", registry_at=now, registered=False,
                  publish={"published": False, "error": "client_update_required",
                           "mesh_stopped": "client_update_required"})
    assert "starting up" not in stopped and amdx.CELL_TEXT_DIAG_UNREGISTERED not in stopped
    assert stopped.count("not registered") == 1
    named = rep(list_fresh=True, registry="ok", registered=False, publish={"published": False, "error": "mesh_inactive"})
    assert amdx.CELL_TEXT_DIAG_UNREGISTERED not in named and "not registered: mesh_inactive" in named


def test_the_diagnose_collects_the_proxys_registry_state(tmp_path, monkeypatch):
    pv = {"v": 1, "mesh_id": MESH, "instance_id": "ins_" + "2" * 32, "peers": [], "list_fresh": True, "list_at": 5,
          "registry": "warming", "registry_at": int(time.time()), "registered": False}
    monkeypatch.setattr(amdx, "_cell_diag_key_docs", lambda name: [(MESH, pv, None)])
    doc = amdx._cell_diag_collect("a", {"cell": "a"}, {"errors": []})
    m = doc["meshes"][0]
    assert m["registry"] == "warming" and m["registered"] is False and m["registry_at"] == pv["registry_at"]
    text = "\n".join(amdx._cell_diag_report(doc, None, True))
    assert "messages flow" not in text and amdx.CELL_TEXT_DIAG_WARMING_NEW in text


# ---- #2170 follow-up: the receipt replay on a new link ------------------------------------------------------------------
def _link(peer):
    """A real MeshLink's queue (send, send_t, the ping numbering), without a socket."""
    lk = ipc.MeshLink.__new__(ipc.MeshLink)
    lk.peer, lk.alive, lk.entry, lk.mesh_link, lk.path, lk.active_at = peer, True, None, True, "direct", 0.0
    lk.q, lk.q_lock, lk.buffered, lk.over_since, lk.over_noticed = collections.deque(), threading.Lock(), 0, None, False
    lk.mesh = types.SimpleNamespace(out_reserve=lambda n: True, relay_recent={})
    lk.proxy = types.SimpleNamespace(event=lambda *a, **k: None)
    lk.qseq, lk.pings, lk.pings_lost, lk.acked_seq = 0, collections.deque(), False, None
    lk._wake = lambda: None
    return lk


def _rcpts(lk):
    out = []
    for data in lk.q:
        fr = json.loads(data[4:])
        if fr.get("t") == "msg" and fr["m"].get("op") == "rcpt":
            out.append(fr["m"]["msg_id"])
    return out


def _pong(lk):
    lk.send_t({"t": "ping"})
    lk.pong_acked()


def test_a_new_link_replays_only_the_receipts_the_peer_may_not_have(tmp_path):
    from tests.test_ipc_proxy_delivery_2130 import _stub
    p, _said = _stub(tmp_path)
    peer = "ins_" + "a" * 32
    old = _link(peer)
    for i in range(50):                                     # a long launch: 50 messages confirmed on the old link
        ent = {"mid": f"M{i}", "link": old, "name": "alice", "t": time.monotonic(), "said": set()}
        p.native_in[f"n{i}"] = ent
        p.send_rcpt(ent, "inbox")
    _pong(old)                                              # a ping after all 50: its pong proves they arrived
    late = {"mid": "M50", "link": old, "name": "alice", "t": time.monotonic(), "said": set()}
    p.native_in["n50"] = late
    p.send_rcpt(late, "inbox")                              # said after the last answered ping: maybe lost
    old.alive = False
    new1 = _link(peer)
    assert p.replay_rcpts(new1) == 1 and _rcpts(new1) == ["M50"]
    new2 = _link(peer)                                      # the next reconnect: still only what may be missing
    assert p.replay_rcpts(new2) == 1
    _pong(new2)
    new3 = _link(peer)                                      # answered on new2: nothing left to replay
    assert p.replay_rcpts(new3) == 0


def test_a_ping_queued_while_a_receipt_is_on_its_way_never_counts_for_it(tmp_path, monkeypatch):
    """Review B2: the ping goes into the queue AFTER send_rcpt began but BEFORE the receipt itself (link_tick's or a
    resume probe's ping on another thread): its pong proves nothing about the receipt, which is replayed."""
    from tests.test_ipc_proxy_delivery_2130 import _stub
    p, _said = _stub(tmp_path)
    peer = "ins_" + "a" * 32
    old = _link(peer)
    real = ipc.mesh_frame_bytes

    def frame_bytes(fr):
        if fr.get("t") == "msg" and fr["m"].get("op") == "rcpt" and not old.pings:
            old.send_t({"t": "ping"})                         # the other thread's ping wins the queue
        return real(fr)
    monkeypatch.setattr(ipc, "mesh_frame_bytes", frame_bytes)
    ent = {"mid": "M1", "link": old, "name": "alice", "t": time.monotonic(), "said": set()}
    p.native_in["n1"] = ent
    p.send_rcpt(ent, "inbox")
    old.pong_acked()                                        # the ping queued before the receipt is answered
    assert not ipc.rcpt_acked(ent)
    old.alive = False
    new1 = _link(peer)
    assert p.replay_rcpts(new1) == 1 and _rcpts(new1) == ["M1"]
    # the replay too: a ping that gets in ahead of the replayed receipt doesn't count for it
    new2 = _link(peer)

    def frame_bytes2(fr):
        if fr.get("t") == "msg" and not new2.pings:
            new2.send_t({"t": "ping"})
        return real(fr)
    monkeypatch.setattr(ipc, "mesh_frame_bytes", frame_bytes2)
    new1.alive = False
    assert p.replay_rcpts(new2) == 1
    new2.pong_acked()
    assert not ipc.rcpt_acked(ent)


def test_pongs_match_pings_in_order_and_too_many_unanswered_turn_acks_off():
    lk = _link("ins_" + "a" * 32)
    lk.send_t({"t": "ping"})
    first = lk.qseq
    lk.send_t({"t": "ping"})
    lk.pong_acked()
    assert lk.acked_seq == first                            # the first pong answers the first ping
    for _ in range(ipc.MESH_PINGS_TRACKED + 1):
        lk.send_t({"t": "ping"})
    assert lk.pings_lost
    lk.pong_acked()
    assert lk.acked_seq == first                            # no longer matched: never claims a later ack
    assert ipc.rcpt_acked({"sent_on": None, "sent_seq": 1}) is False
    assert ipc.rcpt_acked({"sent_on": object(), "sent_seq": 1}) is False   # a via session: replayed as before
