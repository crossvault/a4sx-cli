"""#2130 Phase 3: the backlog for offline cells, in the sending proxy (decisions on #2132).

The 11-17/18 scenario with two real proxies on a real mesh link: the receiver restarts several times while the sender
keeps sending. Every message is either delivered (also after a restart) or dropped with a notice: zero silent losses.
Plus the queue's own rules: order, the time limit, a full queue (drop_newest / drop_oldest).
"""
from __future__ import annotations


import json
import threading
import time



from tests.test_ipc_proxy_delivery_2130 import MESH, Cell, FakeLink, _stub, ipc, wait_for  # noqa: F401
from tests.test_ipc_proxy_delivery_2130 import clean_store, reg, short_tmp  # noqa: F401  (fixtures)

QUEUE = {"v": 1, "ttl_s": 900, "offline": "queue", "queue_max": 20, "overflow": "drop_newest"}


def _grants(reg, a, b, rev):  # noqa: F811
    ai, bi = a.p.mesh.iid, b.p.mesh.iid
    reg.set_grants(MESH, {"mode": "grants", "policy_rev": rev, "cells": {ai: {"attended": True, "peers": {bi[4:]: 63}},
                                                                         bi: {"attended": True, "peers": {ai[4:]: 63}}}})


_RESTARTS = [0]


def _boot_bob(short_tmp, reg, keys, alice_aid):  # noqa: F811
    """bob (the same cell: the same mesh key) started again, in its own dirs: a stopped proxy of an earlier start
    lives on in this process (its threads have no stop) and must not share a sessions dir or a log with it."""
    _RESTARTS[0] += 1
    d = short_tmp / f"start{_RESTARTS[0]}"
    d.mkdir()
    b = Cell(d, "bob", alice_aid)
    b.boot(reg, keys)
    return b


def test_the_receiver_restarts_while_the_sender_keeps_sending_and_nothing_is_lost_silently(short_tmp, reg):  # noqa: F811
    keys = str(short_tmp / "keys")
    ids = {n: ipc.MeshIdentity(ipc.mesh_key_dir(keys, n, MESH)) for n in ("alice", "bob")}
    reg.set_delivery(MESH, dict(QUEUE))
    a = Cell(short_tmp, "alice", ids["bob"].aid)
    a.boot(reg, keys)
    b = _boot_bob(short_tmp, reg, keys, ids["alice"].aid)
    cells = [a, b]
    try:
        assert wait_for(lambda: a.p.by_name.get("bob") and b.p.by_name.get("alice"), timeout=20)
        _grants(reg, a, b, 2)
        assert wait_for(lambda: a.p.mesh.rules_now() and (a.p.mirrors.get("bob") or {}).get("sock"), timeout=20)
        got, sent = [], []
        for round_ in range(3):
            body = f"live-{round_}"
            a.send("bob", body)
            sent.append(body)
            assert wait_for(lambda: b.got(body), timeout=20), body
            got += [e["line"] for e in b.lines() if "line" in e]
            b.stop()                                              # the receiver goes away (restart)
            assert wait_for(lambda: "bob" not in a.p.by_name, timeout=20)
            a.p.sync_mirrors()
            for i in range(2):                                    # the sender keeps sending meanwhile
                body = f"queued-{round_}-{i}"
                a.send("bob", body)
                sent.append(body)
                assert wait_for(lambda: len(a.p.queues.get("bob") or []) == i + 1, timeout=10)   # one at a time
            assert wait_for(lambda: len(a.p.queues.get("bob") or []) == 2, timeout=10)
            b = _boot_bob(short_tmp, reg, keys, ids["alice"].aid)  # back: the backlog goes, in order
            cells.append(b)
            assert wait_for(lambda: b.got(f"queued-{round_}-1"), timeout=30), a.events("queued")
            lines = [e["line"] for e in b.lines() if "line" in e]
            order = [n for n in (f"queued-{round_}-0", f"queued-{round_}-1") if any(n in ln for ln in lines)]
            assert order == [f"queued-{round_}-0", f"queued-{round_}-1"]
            i0 = lines.index(next(ln for ln in lines if f"queued-{round_}-0" in ln))
            i1 = lines.index(next(ln for ln in lines if f"queued-{round_}-1" in ln))
            if i0 > i1:
                import sys as _s
                for k, e in enumerate(b.lines()):
                    ln = e.get("line") or ""
                    if "queued-" in ln:
                        fr = json.loads(ln)
                        print("CCLOG", k, round(e.get("t", 0) % 1000, 4), e.get("pp"), fr.get("msg_id"),
                              fr.get("from"),
                              [w for w in fr["message"]["content"].split() if w.startswith("queued-")], file=_s.stderr)
                for c in (a, b):
                    evs = [(e["ev"], e.get("msg_id", "")[:12] if isinstance(e.get("msg_id"), str) else "", round(e.get("t", 0) % 1000, 4),
                            e.get("reason") or e.get("by") or "") for e in
                           c.events("sent") + c.events("dequeued") + c.events("drain_requeued") + c.events("drop") + c.events("link_up") + c.events("link_down") + c.events("outcome")
                           + c.events("queued") + c.events("delivered") + c.events("nack_rx")]
                    print("ORDER", c.p.agent, sorted(evs, key=lambda x: x[2]), file=_s.stderr)
            assert i0 < i1
        got += [e["line"] for e in b.lines() if "line" in e]
        told = [n for n in a.notices() if "your message waits" in n or "not delivered" in n.lower()]
        delivered = [s for s in sent if any(s in ln for ln in got)]
        lost = [s for s in sent if s not in delivered]
        assert lost == [], (lost, told)                           # zero silent losses (here: zero losses at all)
        assert len([n for n in a.notices() if "«bob» isn't connected to this cell right now" in n]) == 6
        assert not a.p.queues.get("bob")
    finally:
        for c in cells:
            try:
                c.stop()
            except Exception:
                pass


# ---- the queue's rules (unit) ----------------------------------------------------------------------------------------
class _Mesh:
    def __init__(self, **d):
        self.d = {"ttl_s": 900, "offline": "queue", "queue_max": 20, "overflow": "drop_newest", **d}
        self.mesh_id = MESH

    def delivery(self, local=True):
        return dict(self.d)

    def mesh_label(self):
        return "lab"


def _qstub(tmp_path, **d):
    p, said = _stub(tmp_path)
    p.mesh = _Mesh(**d)
    p.harness_present = True   # signed on: its session is there
    return p, said


def test_a_full_queue_refuses_the_newest_or_drops_the_oldest(tmp_path):
    p, said = _qstub(tmp_path, queue_max=20)
    for i in range(21):
        assert p.queue_offline("bob", "I" + "b" * 43, f"m{i}", f"M{i}")
    assert [q["mid"] for q in p.queues["bob"]] == [f"M{i}" for i in range(20)]
    # #2240: the notice OF the refused message (by its marker), not whatever notice came last
    tag = f"[a4sx msg {ipc.marker('M20')}]"
    told = [t for _n, t in said if tag in t]
    assert len(told) == 1 and "not sent: 20 messages for «bob» are already waiting" in told[0]   # and only that
    assert [r for r in p.deliveries if r["msg_id"] == "M20" and r.get("reason") == "queue_full"]
    p2, said2 = _qstub(tmp_path / "x", queue_max=20, overflow="drop_oldest")
    for i in range(21):
        p2.queue_offline("bob", "I" + "b" * 43, f"m{i}", f"M{i}")
    assert [q["mid"] for q in p2.queues["bob"]][0] == "M1" and len(p2.queues["bob"]) == 20
    tag0 = f"[a4sx msg {ipc.marker('M0')}]"
    assert [t for _n, t in said2 if tag0 in t and "your oldest queued message was not delivered" in t]
    assert [r for r in p2.deliveries if r["msg_id"] == "M0" and r.get("reason") == "queue_overflow"]


def test_a_queued_message_past_the_time_limit_is_dropped_and_told(tmp_path):
    p, said = _qstub(tmp_path, ttl_s=30)
    p.queue_offline("bob", "I" + "b" * 43, "hello", "M1")
    assert "until" in said[-1][1] and "If this cell stops first, the message is lost" in said[-1][1]
    p.queues["bob"][0]["exp"] = time.time() * 1000 - 1
    p.queue_tick()
    assert "didn't come back within mesh «lab»'s delivery time limit (30 s)" in said[-1][1]
    assert not p.queues.get("bob") and [r for r in p.deliveries if r.get("reason") == "queue_ttl"]


def test_the_default_keeps_a_message_for_the_time_limit_and_only_an_unknown_cell_is_dropped(tmp_path):
    p, said = _qstub(tmp_path, offline="drop", queue_max=200)    # no queue setting: the built-in buffer of 20
    for i in range(21):
        assert p.queue_offline("bob", "I" + "b" * 43, "x", f"M{i}")
    assert len(p.queues["bob"]) == 20 and "not sent: 20 messages" in said[-1][1]
    assert "«bob» isn't connected to this cell right now" in said[0][1]
    assert not p.queue_offline("carol", None, "x", "M99")          # never seen online: dropped (the caller tells)


def test_the_claim_is_read_only_within_the_owners_range():
    m = ipc.MeshMode.__new__(ipc.MeshMode)
    m.mesh_id, m.lists, m.ident = MESH, {}, None
    for claim, want in (({"v": 1, "ttl_s": 60, "offline": "queue", "queue_max": 50, "overflow": "drop_oldest"},
                         ("queue", 50, "drop_oldest")),
                        ({"v": 1, "ttl_s": 60, "offline": "queue", "queue_max": 500}, ("drop", 20, "drop_newest")),
                        ({"v": 1, "ttl_s": 60, "offline": "queue", "queue_max": 30, "overflow": "x"},
                         ("queue", 30, "drop_newest"))):
        m.lists[MESH] = {"exp": time.time() + 60, "mesh_status": "active", "delivery": claim}
        d = m.delivery(local=False)
        assert (d["offline"], d["queue_max"], d["overflow"]) == want, claim




def test_a_held_message_whose_receiver_restarts_is_told_at_once(tmp_path):
    """The receiver's Claude Code held it, then the receiver's cell restarted (a new launch): Claude Code's receipt
    can only go to the mirror process that delivered it, which is gone, so the sender hears it now, not in an hour."""
    import json as _json
    p, said = _stub(tmp_path)
    link = FakeLink("ins_" + "b" * 32)
    link.entry = {"aid": "I" + "b" * 43, "name": "bob"}
    p.home_ok = lambda *a: True
    p.track_sent("H1", "bob", link, True)
    p.dstate["H1"].update(launch="L1", aid="I" + "b" * 43, slot="s1")
    p.on_frame(link, {"v": 1, "op": "rcpt", "msg_id": "H1", "status": "held"})
    ann = {"kind": "announce", "aid": "I" + "b" * 43, "name": "bob", "slot": "s1", "launch": "L2", "epoch": 1,
           "seq": 5, "ttl": 600, "origin_proxy": link.peer, "caps": ["rcpt"]}
    p.on_frame(link, {"v": 1, "op": "announce", "ann": _json.dumps(ann), "sig": "",
                      "hop": {"ttl": 16, "count": 1, "path": [link.peer]}})
    assert "bob's cell restarted while the message was held there" in said[-1][1] and "H1" not in p.dstate
    assert [r for r in p.deliveries if r.get("reason") == "held_restarted"]


def test_a_queued_message_never_goes_to_another_cell_that_took_the_name(tmp_path):
    p, said = _qstub(tmp_path)
    p.queue_offline("bob", "I" + "b" * 43, "for the old bob", "M1")
    sent = []
    p._send_out = lambda *a, **k: sent.append(a)
    p.cell_aid = lambda name: "I" + "e" * 43                       # another cell announced the name meanwhile
    p.drain_queue("bob")
    assert sent == [] and "is now a different cell" in said[-1][1] and not p.queues.get("bob")
    assert p.queue_bytes == 0


def test_a_new_send_waits_behind_the_queue_and_the_bytes_are_bounded(tmp_path, monkeypatch):
    p, said = _qstub(tmp_path)
    p.queue_offline("bob", "I" + "b" * 43, "first", "M1")
    p.by_name["bob"] = "I" + "b" * 43
    p.draining.add("bob")                                         # a drain is running: the new one goes behind
    p.cell_aid = lambda name: "I" + "b" * 43
    p.grants_mesh = lambda aid: None
    p.may_send = lambda *a, **k: True                             # the sender-side checks run first, as for any send
    assert p._send_out("bob", "second", "M2") is None
    assert [q["mid"] for q in p.queues["bob"]] == ["M1", "M2"] and "goes right after them, in order" in said[-1][1]
    monkeypatch.setattr(ipc, "DELIVERY_QUEUE_BYTES_MAX", p.queue_bytes + 3)
    assert p.queue_offline("carol", "I" + "c" * 43, "too big for the rest", "M3")
    assert "already keeps as much for offline cells as it can hold" in said[-1][1] and "carol" not in p.queues


def test_a_message_too_large_for_the_mesh_is_never_queued(tmp_path):
    p, said = _qstub(tmp_path)
    big = "中" * 50_000                                      # ~300 KB once ASCII-escaped
    assert ipc.frame_too_large(big) and not ipc.frame_too_large("hello")
    assert p.queue_offline("bob", "I" + "b" * 43, big, "M1")
    assert not p.queues.get("bob") and "too large for one mesh message" in said[-1][1]
    assert [r for r in p.deliveries if r.get("reason") == "too_large"]


def test_a_late_inbox_is_tracked_again_for_its_later_hold(tmp_path):
    p, said = _stub(tmp_path)
    frames = []
    p.deliver = lambda *a, ctl=None, **k: frames.append(ctl) or True
    bob = FakeLink("ins_" + "b" * 32)
    p.native_out["L1"] = "0f6c1d2e-1111-4222-8333-944455566677"
    p.track_sent("L1", "bob", bob, True)
    bob.alive = False
    p.sweep_link(bob)
    bob2 = FakeLink("ins_" + "b" * 32)
    p.on_frame(bob2, {"v": 1, "op": "rcpt", "msg_id": "L1", "status": "inbox"})
    assert "did reach bob after all" in said[-1][1] and p.dstate["L1"]["state"] == "inbox"
    p.on_frame(bob2, {"v": 1, "op": "rcpt", "msg_id": "L1", "status": "held"})
    p.on_frame(bob2, {"v": 1, "op": "rcpt", "msg_id": "L1", "status": "denied"})
    assert [f["status"] for f in frames] == ["held", "denied"] and "declined" in said[-1][1]


def test_a_backlog_bigger_than_the_receivers_burst_is_paced_and_arrives_whole(short_tmp, reg):  # noqa: F811
    keys = str(short_tmp / "keys")
    ids = {n: ipc.MeshIdentity(ipc.mesh_key_dir(keys, n, MESH)) for n in ("alice", "bob")}
    reg.set_delivery(MESH, dict(QUEUE))
    a = Cell(short_tmp, "alice", ids["bob"].aid)
    a.boot(reg, keys)
    b = _boot_bob(short_tmp, reg, keys, ids["alice"].aid)
    cells = [a, b]
    try:
        assert wait_for(lambda: a.p.by_name.get("bob") and b.p.by_name.get("alice"), timeout=20)
        _grants(reg, a, b, 2)
        assert wait_for(lambda: a.p.mesh.rules_now() and (a.p.mirrors.get("bob") or {}).get("sock"), timeout=20)
        b.stop()
        assert wait_for(lambda: "bob" not in a.p.by_name, timeout=20)
        a.p.sync_mirrors()
        for i in range(15):                                       # more than the receiver's burst of 10
            a.send("bob", f"backlog-{i:02d}")
        assert wait_for(lambda: len(a.p.queues.get("bob") or []) == 15, timeout=20)
        b = _boot_bob(short_tmp, reg, keys, ids["alice"].aid)
        cells.append(b)
        assert wait_for(lambda: b.got("backlog-14"), timeout=60)
        lines = [e["line"] for e in b.lines() if "line" in e]
        got = [i for i in range(15) if any(f"backlog-{i:02d}" in ln for ln in lines)]
        assert got == list(range(15))
        assert not [r for r in a.p.deliveries if r.get("reason") == "rate_limited"]
    finally:
        for c in cells:
            try:
                c.stop()
            except Exception:
                pass


def test_a_drained_message_the_receiver_isnt_ready_for_waits_again_first(tmp_path):
    """The receiver is back but its harness or mirror isn't (a nack `offline`): the message goes back to the front of
    the queue, silently, and nothing behind it overtakes it."""
    import threading as _th
    p, said = _qstub(tmp_path)
    for i in range(3):
        p.queue_offline("bob", "I" + "b" * 43, f"m{i}", f"M{i}")
    n0 = len(said)
    link = FakeLink("ins_" + "b" * 32)
    sent = []

    def send_out(name, body, mid, exp_ms=None, from_queue=False, for_aid=None, **_kw):
        sent.append(mid)
        p.track_sent(mid, name, link, True)
        with p.lock:
            p.outbox[mid] = (name, link.peer)
        # the receiver answers `offline` at once, before the drain even waits (not ready yet)
        p.on_frame(link, {"v": 1, "op": "nack", "msg_id": mid, "reason": "offline", "detail": "not_ready"})
        return None
    p._send_out = send_out
    p.by_name["bob"] = "I" + "b" * 43
    p.cell_aid = lambda name: "I" + "b" * 43
    p.drain_queue("bob")
    assert sent == ["M0"] and [q["mid"] for q in p.queues["bob"]] == ["M0", "M1", "M2"]
    assert len(said) == n0                                        # no "not delivered" for it: it waits again
    assert p.queues["bob"][0]["next_try"] > __import__("time").monotonic()   # with a backoff, not every tick
    p.drain_queue("bob")
    assert sent == ["M0"]                                         # not due yet: nothing goes


def test_a_receipt_that_comes_back_at_once_doesnt_stall_the_drain(tmp_path):
    p, said = _qstub(tmp_path)
    for i in range(3):
        p.queue_offline("bob", "I" + "b" * 43, f"m{i}", f"M{i}")
    link = FakeLink("ins_" + "b" * 32)
    sent = []

    def send_out(name, body, mid, exp_ms=None, from_queue=False, for_aid=None, **_kw):
        sent.append(mid)
        p.track_sent(mid, name, link, True)
        p.on_frame(link, {"v": 1, "op": "rcpt", "msg_id": mid, "status": "inbox"})   # answered before the wait
        return None
    p._send_out = send_out
    p.by_name["bob"] = "I" + "b" * 43
    p.cell_aid = lambda name: "I" + "b" * 43
    t0 = __import__("time").monotonic()
    p.drain_queue("bob")
    assert sent == ["M0", "M1", "M2"] and __import__("time").monotonic() - t0 < 2.0


def test_a_drained_message_whose_link_drops_is_not_overtaken(tmp_path):
    """Reconnect race: the link a drained message went out on closes right after the send (the duplicate-link
    resolution). The message may still arrive; the next one waits for its late answer over the replacing link."""
    import threading as _th
    p, said = _qstub(tmp_path)
    for i in range(2):
        p.queue_offline("bob", "I" + "b" * 43, f"m{i}", f"M{i}")
    l1, l2 = FakeLink("ins_" + "b" * 32), FakeLink("ins_" + "b" * 32)
    sent = []

    def send_out(name, body, mid, exp_ms=None, from_queue=False, for_aid=None, **_kw):
        sent.append(mid)
        link = l1 if mid == "M0" else l2
        p.track_sent(mid, name, link, True)
        if mid == "M0":
            l1.alive = False
            p.sweep_link(l1)                                      # the old link goes, unconfirmed
            _th.Timer(0.3, lambda: p.on_frame(l2, {"v": 1, "op": "rcpt", "msg_id": "M0", "status": "inbox"})).start()
        else:
            p.on_frame(l2, {"v": 1, "op": "rcpt", "msg_id": mid, "status": "inbox"})
        return None
    p._send_out = send_out
    p.by_name["bob"] = "I" + "b" * 43
    p.cell_aid = lambda name: "I" + "b" * 43
    seen = []
    orig = p.drain_answer
    p.drain_answer = lambda mid, reason=None, **kw: seen.append((mid, len(sent))) or orig(mid, reason, **kw)
    p.drain_queue("bob")
    assert sent == ["M0", "M1"] and ("M0", 1) in seen             # M1 went only after M0's late answer


def test_a_late_offline_after_a_lost_link_requeues_without_a_false_not_delivered(tmp_path):
    import threading as _th
    p, said = _qstub(tmp_path)
    for i in range(2):
        p.queue_offline("bob", "I" + "b" * 43, f"m{i}", f"M{i}")
    l1, l2 = FakeLink("ins_" + "b" * 32), FakeLink("ins_" + "b" * 32)
    sent = []

    def send_out(name, body, mid, exp_ms=None, from_queue=False, for_aid=None, **_kw):
        sent.append(mid)
        p.track_sent(mid, name, l1, True)
        with p.lock:
            p.outbox[mid] = (name, l1.peer)
        l1.alive = False
        p.sweep_link(l1)                                          # lost right after the send
        _th.Timer(0.2, lambda: p.on_frame(l2, {"v": 1, "op": "nack", "msg_id": mid, "reason": "offline", "detail": "not_ready"})).start()
        return None
    p._send_out = send_out
    p.by_name["bob"] = "I" + "b" * 43
    p.cell_aid = lambda name: "I" + "b" * 43
    p.drain_queue("bob")
    assert sent == ["M0"] and [q["mid"] for q in p.queues["bob"]] == ["M0", "M1"]
    assert not [t for _n, t in said if "not delivered after all" in t]   # it is queued again, not lost


def test_race_to_drain_drops_copy_and_swept_atomically_under_lock(tmp_path):
    """#2448 N11 & Round 1 nit 4: _race_to_drain drops sent_copy and clears swept before waking drain."""
    p, _said = _qstub(tmp_path, offline="queue", queue_max=5)
    ev = threading.Event()
    slot = [ev, None]
    p.drain_waits = {"M_RACE": slot}
    p.sent_copy = {"M_RACE": {"body": "hi", "size": 2, "sent_ms": 123456}}
    p.sent_copy_bytes = 2
    p.swept = {"M_RACE": {"to": "bob"}}
    assert p._race_to_drain("M_RACE") is True
    assert ev.is_set() and slot[1] == "requeue_race"
    assert "M_RACE" not in p.sent_copy and p.sent_copy_bytes == 0
    assert "M_RACE" not in p.swept
    assert p.race_sent["M_RACE"] == 123456


def test_race_bumped_under_drop_oldest_reports_lost_text(tmp_path):
    """#2448 N3: a race-requeued item bumped by drop_oldest gets the 'lost' wording, not 'not delivered'."""
    p, said = _qstub(tmp_path, offline="queue", queue_max=2, overflow="drop_oldest")
    aid = "I" + "b" * 43
    assert p.queue_offline("bob", aid, "first", "M_R0", race=True, quiet=True)
    assert p.queue_offline("bob", aid, "second", "M_R1", quiet=True)
    assert p.queue_offline("bob", aid, "third", "M_R2", quiet=True)
    lost_events = [r for r in p.deliveries if r["msg_id"] == "M_R0" and r.get("reason") == "queue_overflow"]
    assert lost_events and lost_events[0]["status"] == "lost"
    assert any(ipc.marker("M_R0") in msg and "may not have arrived" in msg.lower() for _to, msg in said)


def test_drain_queue_e2e_through_requeue_race(tmp_path):
    """#2448 N2: drain_queue handles requeue_race end-to-end (keeps race flag, cap from send, no false dequeued)."""
    p, _said = _qstub(tmp_path, offline="queue", queue_max=5)
    aid = "I" + "b" * 43
    p.by_name["bob"] = aid
    p.routes[aid] = {"origin": "peer1", "caps": (ipc.DUP_RCPT_CAP,)}
    assert p.queue_offline("bob", aid, "payload", "M_DRAIN_RACE", quiet=True)
    sent = []

    def _fake_send(name, body, mid, **_kw):
        sent.append(mid)
        if len(sent) == 1:
            # Simulate reconnect race waking the drain wait slot
            slot = p.drain_waits.get(mid)
            if slot is not None:
                p.__dict__.setdefault("race_sent", {})[mid] = int(time.time() * 1000)
                slot[1] = "requeue_race"
                slot[0].set()
        return None

    p._send_out = _fake_send
    # Run one iteration of drain_queue by making bob disappear after requeue
    orig_requeue = p.queue_offline

    def _requeue_then_offline(*a, **kw):
        ok = orig_requeue(*a, **kw)
        p.by_name.pop("bob", None)
        return ok

    p.queue_offline = _requeue_then_offline
    p.drain_queue("bob")
    assert sent == ["M_DRAIN_RACE"]
    assert p.queues.get("bob") and p.queues["bob"][0]["mid"] == "M_DRAIN_RACE"
    assert p.queues["bob"][0].get("race") is True
    assert not [r for r in p.deliveries if r["msg_id"] == "M_DRAIN_RACE" and r.get("status") == "dequeued"]
