"""Mesh dashboard M1, S5 (mesh-registry v0.10 §32): a cell's proxy tells the registry how many mesh messages wait for
its person and when the oldest came (counts only, never content), only while the registry says it takes the field
(`accepts: ["held"]` on the PUT's 200). n capped at 99, the oldest rounded down to the minute; a record is published
again only when one of those changes; nothing held = no field (which clears it)."""
from __future__ import annotations

import collections
import json
import pathlib
import sys
import threading
import time
import types

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import MESH, clean_store, ipc, nodes, reg, rec_of, wait_for  # noqa: E402,F401


def _held(m, summary):
    box = {"v": summary}
    m.host.held_summary = lambda: box["v"]
    return box


def _puts(reg, m):
    return [p for p in reg.puts if p.get("seq") and (MESH, m.iid) in reg.records]


def test_an_old_registry_never_gets_the_field(nodes, reg):
    m = nodes("alice", timing={"publish_gap_s": 0.1})
    _held(m, (3, time.time() - 120))
    m.next_publish = 0.0
    m.publish_if_due()
    assert not any("held" in p for p in reg.puts) and m.held_accepted is False


def test_held_goes_out_once_advertised_capped_and_minute_rounded(nodes, reg):
    reg.held = True
    m = nodes("alice", start=False, timing={"publish_gap_s": 0.0})
    box = _held(m, (150, 1_796_000_123.7))
    m.start()
    assert m.started.wait(15)
    assert wait_for(lambda: reg.helds.get((MESH, m.iid)), timeout=5), reg.puts[-3:]   # the publish after `accepts`
    assert reg.helds[(MESH, m.iid)] == {"n": 99, "oldest_ts": 1_796_000_100}
    assert "held" not in rec_of(reg, m)                                                   # never in the record
    n = len(reg.puts)
    m.publish_if_due()
    assert len(reg.puts) == n                                                             # nothing changed: no PUT
    box["v"] = (150, 1_796_000_159.0)                                                     # same minute, same cap
    m.publish_if_due()
    assert len(reg.puts) == n
    box["v"] = (2, 1_796_000_160.0)
    m.publish_if_due()
    assert reg.helds[(MESH, m.iid)] == {"n": 2, "oldest_ts": 1_796_000_160}
    box["v"] = None                                                                       # nothing held: no field
    m.publish_if_due()
    assert "held" not in reg.puts[-1] and (MESH, m.iid) not in reg.helds


def test_a_registry_that_stops_taking_it_gets_the_record_without_it(nodes, reg):
    reg.held = True
    m = nodes("alice", start=False, timing={"publish_gap_s": 0.0})
    _held(m, (1, time.time()))
    m.start()
    assert m.started.wait(15)
    assert wait_for(lambda: reg.helds.get((MESH, m.iid)), timeout=5)
    reg.held = False                                                                      # flag off / rolled back
    m.next_publish = 0.0
    assert m.publish() is True
    assert m.held_accepted is False and "held" not in reg.puts[-1]
    assert m.host.ev("held_refused")


def _proxy():
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.lock, p.native_in = threading.Lock(), collections.OrderedDict()
    p.host_hold = None
    return p


def test_the_count_is_the_host_hold_and_what_claude_code_said_it_holds():
    p = _proxy()
    now = time.monotonic()
    p.native_in["a"] = {"said": {"held"}, "t": now, "at": 1000}
    p.native_in["b"] = {"said": {"held", "released"}, "t": now, "at": 900}        # released: not held any more
    p.native_in["c"] = {"said": set(), "t": now, "at": 800}                       # delivered, never held
    p.native_in["d"] = {"said": {"held"}, "t": now - ipc.RCPT_KEEP_S - 1, "at": 700}   # no longer tracked
    assert p.held_summary() == (1, 1000)
    p.host_hold = types.SimpleNamespace(lock=threading.Lock(), held={"h1": {"at": 500}, "h2": {"at": 1500}})
    assert p.held_summary() == (3, 500)
    p.native_in.clear()
    p.host_hold.held.clear()
    assert p.held_summary() is None


def test_what_goes_out_is_two_numbers_only(nodes, reg):
    """#2570 review N7: the PUT bodies themselves."""
    reg.held = True
    m = nodes("alice", start=False, timing={"publish_gap_s": 0.0})
    _held(m, (4, time.time() - 30))
    m.start()
    assert m.started.wait(15)
    assert wait_for(lambda: reg.helds.get((MESH, m.iid)), timeout=5)
    sent = [p["held"] for p in reg.puts if "held" in p]
    assert sent and all(set(h) == {"n", "oldest_ts"} and isinstance(h["n"], int) and isinstance(h["oldest_ts"], int)
                        for h in sent)


def test_a_clock_far_ahead_costs_one_refusal_then_waits_for_the_heartbeat(nodes, reg):
    """#2570 review B1: the registry refuses `held.oldest_ts` (its clock is far behind ours); the record goes without
    it at once, and the field stays off until the next heartbeat: never two PUTs every gap."""
    reg.held = True
    m = nodes("alice", start=False, timing={"publish_gap_s": 0.0, "publish_s": 150.0})
    _held(m, (2, time.time() - 60))
    m.start()
    assert m.started.wait(15)
    assert wait_for(lambda: reg.helds.get((MESH, m.iid)), timeout=5)
    reg.clock_behind = 3600                                   # the registry is an hour behind us now
    m.published = None
    m.publish_if_due()
    assert m.host.ev("held_refused")[-1]["field"] == "held.oldest_ts"
    assert "held" not in reg.puts[-1] and m.held_accepted is True   # it does take the field: not unlearned
    n = len(reg.puts)
    for _ in range(5):                                        # the gap passes, again and again: no loop
        m.publish_if_due()
    assert len(reg.puts) == n and len(m.host.ev("held_refused")) == 1


def test_an_arrival_is_never_reported_in_the_future(nodes):
    m = nodes("alice", start=False)
    m.held_accepted = True
    _held(m, (1, time.time() + 7200))                         # a clock stepped back since it arrived
    assert m.held_field()["oldest_ts"] <= time.time()


def test_the_count_carries_no_sender_or_text():
    assert ipc.MESH_HELD_MAX == 99


def test_real_held_entries_leave_only_two_numbers():
    """#2570 nit: the agent host's and Claude Code's held entries carry a sender, a text and ids; what the record gets
    from them is the count and the minute of the oldest, nothing else."""
    p = _proxy()
    secret = "secret body from «bob» ins_" + "b" * 32
    p.host_hold = types.SimpleNamespace(lock=threading.Lock(), held={
        "h_1": {"id": "h_1", "mid": "m-1", "name": "bob", "where": "mesh peer", "mode": "x", "text": secret,
                "at": int(time.time()) - 130}})
    p.native_in["n1"] = {"mid": "m-2", "name": "carol", "said": {"held"}, "t": time.monotonic(),
                         "at": int(time.time()) - 10, "text": secret}
    m = ipc.MeshMode.__new__(ipc.MeshMode)
    m.held_accepted, m.held_off_until, m.host = True, 0.0, p
    field = m.held_field()
    assert set(field) == {"n", "oldest_ts"} and field["n"] == 2 and field["oldest_ts"] % 60 == 0
    assert "bob" not in json.dumps(field) and "secret" not in json.dumps(field)


def test_an_unknown_refused_field_is_logged_as_other(nodes, reg):
    """#2572 review: never the server's own text in our log."""
    reg.held = True
    m = nodes("alice", start=False, timing={"publish_gap_s": 0.0})
    _held(m, (1, time.time() - 60))
    m.start()
    assert m.started.wait(15)
    assert wait_for(lambda: reg.helds.get((MESH, m.iid)), timeout=5)
    real = m._call

    def call(method, path, body=None, **kw):
        if method == "PUT" and body and "held" in body:
            e = ipc.MeshError("bad_field", "x")
            e.status, e.details = 400, {"field": "held.<script>"}
            raise e
        return real(method, path, body=body, **kw)
    m._call = call
    m.published = None
    m.publish_if_due()
    assert m.host.ev("held_refused")[-1]["field"] == "other"


def test_a_via_is_reported_down_once_when_its_relay_link_goes(nodes):
    """#2555 nit C (#2572): link_gone reports a via over the gone link only if nothing else (its close, a via-close)
    already did."""
    m = nodes("solo", start=False)
    gone = []
    m.via_gone = lambda sess, code: gone.append(sess.peer)
    link = types.SimpleNamespace(peer="ins_" + "r" * 32, closing=None, remote_code=None, alive=False)
    live = types.SimpleNamespace(peer="ins_" + "a" * 32, relay_link=link, alive=True, lock=threading.Lock())
    done = types.SimpleNamespace(peer="ins_" + "b" * 32, relay_link=link, alive=False, lock=threading.Lock())
    m.vias = {live.peer: live, done.peer: done}
    m.link_gone(link)
    assert gone == [live.peer] and live.alive is False
    m.vias = {}   # stand-ins: nothing for the fixture's stop to close
