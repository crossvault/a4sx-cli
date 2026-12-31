"""#2171 / #2170 / #2165 review: stable addressing, the offline notice and the keep-for-TTL queue on PRESET meshes
(open / own: every free mesh), not only under access rules; one correct final outcome after a link drop.

Two real proxies on a real mesh link in front of the fake Claude Code of tests/ipc_fake_cc_2130.py. The cells carry
no local flows: only the mesh decides who may message whom, as on a real cell.
"""
from __future__ import annotations

import time

import pytest

from tests.test_ipc_proxy_delivery_2130 import MESH, Cell, ipc, wait_for  # noqa: F401
from tests.test_ipc_proxy_delivery_2130 import clean_store, reg, short_tmp  # noqa: F401  (fixtures)

_N = [0]


def _boot(short_tmp, reg, keys, name, peer_aid):  # noqa: F811
    _N[0] += 1
    d = short_tmp / f"s{_N[0]}"
    d.mkdir()
    c = Cell(d, name, peer_aid, flows=False)
    c.boot(reg, keys)
    return c


def _grants(reg, a, b, rev):  # noqa: F811
    ai, bi = a.p.mesh.iid, b.p.mesh.iid
    reg.set_grants(MESH, {"mode": "grants", "policy_rev": rev, "cells": {ai: {"attended": True, "peers": {bi[4:]: 63}},
                                                                         bi: {"attended": True, "peers": {ai[4:]: 63}}}})


@pytest.fixture
def pair(short_tmp, reg):  # noqa: F811
    made = []

    def make(mode):
        keys = str(short_tmp / "keys")
        ids = {n: ipc.MeshIdentity(ipc.mesh_key_dir(keys, n, MESH)) for n in ("alice", "bob")}
        reg.set_traffic(MESH, "open")
        a = _boot(short_tmp, reg, keys, "alice", ids["bob"].aid)
        b = _boot(short_tmp, reg, keys, "bob", ids["alice"].aid)
        made.extend([a, b])
        assert wait_for(lambda: a.p.by_name.get("bob") and b.p.by_name.get("alice"), timeout=60), "never paired"
        if mode == "grants":
            _grants(reg, a, b, 2)
            assert wait_for(lambda: a.p.mesh.rules_now() and b.p.mesh.rules_now(), timeout=20)
        assert wait_for(lambda: (a.p.mirrors.get("bob") or {}).get("sock"), timeout=20)

        def restart_bob():
            nb = _boot(short_tmp, reg, keys, "bob", ids["alice"].aid)
            made.append(nb)
            return nb
        return a, b, restart_bob

    yield make
    for c in made:
        try:
            c.stop()
        except Exception:
            pass


@pytest.mark.parametrize("mode", ["preset", "grants"])
def test_a_restart_mid_conversation_is_queued_and_delivered_after_it(pair, mode):
    a, b, restart_bob = pair(mode)
    a.send("bob", "hello-1")
    assert wait_for(lambda: b.got("hello-1"), timeout=20)
    sock0 = a.p.mirrors["bob"]["sock"]
    b.stop()                                                      # bob's Claude Code quits; it starts again later
    assert wait_for(lambda: "bob" not in a.p.by_name, timeout=20)
    a.p.sync_mirrors()
    assert "bob" in a.p.mirrors and a.p.mirrors["bob"]["sock"] == sock0   # the same address, not "vanished"
    a.send("bob", "while-away")
    assert wait_for(lambda: len(a.p.queues.get("bob") or []) == 1, timeout=10), a.events("drop")
    assert wait_for(lambda: [n for n in a.notices() if "«bob» isn't connected to this cell right now" in n], timeout=10)
    b = restart_bob()
    assert wait_for(lambda: b.got("while-away"), timeout=30)
    assert wait_for(lambda: not a.p.queues.get("bob"), timeout=10)
    assert len(b.got("while-away")) == 1


def _link_to(cell, name):
    rt = cell.p.routes.get(cell.p.by_name.get(name))
    return cell.p.links.get(rt["origin"]) if rt else None


@pytest.mark.parametrize("mode", ["preset", "grants"])
@pytest.mark.parametrize("bob_policy", ["accept", "hold"])
def test_a_network_drop_with_a_late_receipt_gets_one_correction_and_no_duplicate(short_tmp, reg, mode, bob_policy, monkeypatch):  # noqa: F811
    """#2170: bob's receipt went over a link alice had already given up (bob paused, a laptop asleep): alice said "not
    confirmed". When the link is back, bob says it again; alice corrects itself once, and the message is there once."""
    monkeypatch.setenv("A4SX_RESEND_UNCONFIRMED", "0")
    keys = str(short_tmp / "keys")
    ids = {n: ipc.MeshIdentity(ipc.mesh_key_dir(keys, n, MESH)) for n in ("alice", "bob")}
    reg.set_traffic(MESH, "open")
    a = _boot(short_tmp, reg, keys, "alice", ids["bob"].aid)
    _N[0] += 1
    d = short_tmp / f"s{_N[0]}"
    d.mkdir()
    b = Cell(d, "bob", ids["alice"].aid, policy=bob_policy, flows=False)
    b.boot(reg, keys)
    try:
        assert wait_for(lambda: a.p.by_name.get("bob") and b.p.by_name.get("alice"), timeout=60)
        if mode == "grants":
            _grants(reg, a, b, 2)
            assert wait_for(lambda: a.p.mesh.rules_now() and b.p.mesh.rules_now(), timeout=20)
        assert wait_for(lambda: (a.p.mirrors.get("bob") or {}).get("sock"), timeout=20)
        old = _link_to(b, "alice")
        real = old.send
        old.send = lambda fr, **kw: True if fr.get("op") == "rcpt" else real(fr, **kw)   # dead at alice's end: never arrives
        a.send("bob", "across-the-drop")
        assert wait_for(lambda: b.got("across-the-drop"), timeout=20)
        mid = wait_for(lambda: [e["msg_id"] for e in b.events("outcome") if e.get("dir") == "in"
                                and e.get("status") in ("inbox", "held")])
        assert mid
        mid = mid[0]
        assert wait_for(lambda: mid in a.p.dstate, timeout=5)
        _link_to(a, "bob").close("keepalive_timeout")             # alice gives the link up
        lost = wait_for(lambda: [n for n in a.notices() if "the connection to bob dropped before bob confirmed" in n],
                        timeout=20)
        assert lost and "you'll get a correction" in lost[0]
        fixed = wait_for(lambda: [n for n in a.notices() if "Correction: your message to bob" in n],
                         timeout=30)
        if not fixed:
            import json as _j
            import pathlib as _pl
            for c in (a, b):
                for ln in (_pl.Path(c.p.state) / "proxy.log").read_text().splitlines()[-60:]:
                    e = _j.loads(ln)
                    if e["ev"] not in ("mirror_up", "zygote_up"):
                        print("DBG", c.p.agent, {k: v for k, v in e.items() if k not in ("proxy",)})
        assert fixed, (b.events("rcpt_replayed"), a.events("rcpt_ignored"))
        assert "did reach bob after all" in fixed[0]
        if bob_policy == "hold":
            assert "holds" in fixed[0]
        time.sleep(0.35)                                          # nothing more comes: exactly one correction
        assert len([n for n in a.notices() if "Correction:" in n]) == 1
        assert len(b.got("across-the-drop")) == 1                 # and it is there once
        rows = [r for r in a.p.deliveries if r.get("msg_id") == mid]
        assert rows[-1]["status"] in ("inbox", "held") and rows[-2]["status"] == "lost"
    finally:
        for c in (a, b):
            try:
                c.stop()
            except Exception:
                pass


@pytest.mark.parametrize("mode", ["preset", "grants"])
def test_a_direct_send_answered_offline_is_queued_and_delivered_once(pair, mode, monkeypatch):
    """#2165 review 2: bob is announced, but its Claude Code isn't ready (starting, restarting): its proxy answers
    `offline`. The message is queued (not dropped), the sender is told so, and it arrives once bob is ready.

    #2847: bob's watch_harness loop (every 0.3 s) also sees harness() == None and withdraws bob from alice; if that
    withdraw beats the send, alice queues with "can't reach" and no nack ever comes. Bob stays announced
    for this window (the state under test): only its withdraw is suppressed. The 1 s wait lets that loop run first, so
    the race is pinned: red without the fix."""
    a, b, _restart = pair(mode)
    real, real_ann = b.p.harness, b.p.announce
    b.p.announce = lambda link, op="announce": None if op == "withdraw" else real_ann(link, op)
    monkeypatch.setattr(ipc, "DELIVERY_RETRY_MAX_S", 0.3, raising=False)
    b.p.harness = lambda: None                                    # bob's Claude Code isn't there yet
    b.p.presence_tick(b.p.harness())                              # deterministic watch tick (#2847): withdraw first
    time.sleep(0.35)
    a.send("bob", "not-ready-yet")
    told = wait_for(lambda: [n for n in a.notices() if "answered that it isn't ready yet" in n], timeout=20)
    assert told, (a.events("nack_rx"), a.events("withdrawn"),
                  [n for n in a.notices() if "a4sx can't reach" in n], a.notices())
    assert not [n for n in a.notices() if "not delivered" in n.lower()]
    assert a.p.queues.get("bob")
    b.p.announce = real_ann                                       # first, so the re-announce goes out
    b.p.harness = real
    assert wait_for(lambda: b.got("not-ready-yet"), timeout=30)
    assert wait_for(lambda: not a.p.queues.get("bob"), timeout=10)
    a.p.queue_drain()
    time.sleep(0.25)
    assert len(b.got("not-ready-yet")) == 1


# ---- unit: the drain race, the budget, `own` ---------------------------------------------------------------------------
from tests.test_ipc_proxy_delivery_2130 import FakeLink, _stub  # noqa: E402


class _Mesh:
    mesh_id = MESH

    def __init__(self, pol="open", mbr="mbr_a", grants=False):
        self.pol, self.mbr, self.grants = pol, mbr, grants

    def delivery(self, local=True):
        return {"ttl_s": 900, "offline": "drop", "queue_max": 20, "overflow": "drop_newest"}

    def mesh_label(self):
        return "lab"

    traffic_policy = lambda self: self.pol  # noqa: E731
    own_mbr = lambda self: self.mbr  # noqa: E731
    grants_on = lambda self: self.grants  # noqa: E731
    policy_covers_ident = ipc.MeshMode.policy_covers_ident


def test_an_offline_nack_landing_as_the_drain_wait_ends_is_queued_not_lost(tmp_path, monkeypatch):
    """#2165 review 1: the drain's wait ended (no answer), then the `offline` comes. Before: the answer slot was still
    registered, so the nack claimed "requeued" while the drain had already moved on: lost with no notice."""
    p, said = _stub(tmp_path)
    p.mesh = _Mesh()
    bob = "I" + "b" * 43
    p.by_name["bob"] = bob
    p.cell_aid = lambda name: bob
    link = FakeLink("ins_" + "b" * 32)
    p.queue_offline("bob", bob, "m0", "M0")

    def send_out(name, body, mid, exp_ms=None, from_queue=False, for_aid=None, **_kw):
        p.track_sent(mid, name, link, True)
        with p.lock:
            p.outbox[mid] = (name, link.peer)
        p._keep_copy(mid, name, bob, body, exp_ms)
        return None
    p._send_out = send_out
    orig = p._drain_wait

    def wait_then_nack(mid, slot):
        r = orig(mid, slot)
        p.on_frame(link, {"v": 1, "op": "nack", "msg_id": mid, "reason": "offline", "detail": "not_ready"})   # right after the wait ended
        return r
    p._drain_wait = wait_then_nack
    monkeypatch.setattr(ipc, "DELIVERY_DRAIN_ACK_S", 0.1)
    p.drain_queue("bob")
    assert [q["mid"] for q in p.queues.get("bob") or []] == ["M0"]   # queued again, first
    assert [t for _n, t in said if "answered that it isn't ready yet" in t]
    assert not [t for _n, t in said if "not delivered" in t.lower()]


def test_a_queued_reply_spends_the_reply_window_once(tmp_path):
    p, said = _stub(tmp_path)
    p.mesh = _Mesh()
    used = []
    p.flow = lambda s, d: "reply"
    p.use_window = lambda replier, granter: used.append(1) or True
    p.by_name["bob"] = "I" + "b" * 43
    assert p._sender_may("bob", "I" + "b" * 43, from_queue=False) and used == [1]
    for _ in range(3):                                            # each drain attempt
        assert p._sender_may("bob", "I" + "b" * 43, from_queue=True)
    assert used == [1]
    p.flow = lambda s, d: None                                    # a deny since it was queued still wins
    assert not p._sender_may("bob", "I" + "b" * 43, from_queue=True)


def test_a_retried_grants_send_reuses_its_conversation_and_budget(tmp_path):
    """#2165 review 3 / #2177: a queued reply under access rules takes its conversation and reply budget once; a retry
    reuses them, also when that reply used the conversation's last budget (no `reply_closed` for its own retry)."""
    import types
    p, said = _stub(tmp_path)
    bob = "I" + "b" * 43
    link = FakeLink("ins_" + "b" * 32)
    p.routes[bob] = {"name": "bob", "origin": link.peer, "link": link, "caps": frozenset({"rcpt"}),
                     "slots": {"s1": {"launch": "L1", "seq": 1, "epoch": 1}}}
    p.links[link.peer] = link
    p.by_name["bob"] = bob
    budget = {"left": True}
    gm = types.SimpleNamespace(
        grants_check=lambda aid, rt, cap, d, mbr=None: None if cap == "reply" else "not_granted",
        grants_identity=lambda aid, rt: (MESH, "ins_b"),
        convs=types.SimpleNamespace(can_reply=lambda key: budget["left"], is_bare=lambda key: False))
    p.grants_mesh = lambda aid: gm if aid == bob else None
    planned = []
    p._grants_plan = lambda m, aid, rt: planned.append(1) or (None, "01CONV", True)
    p._send_out("bob", "the last reply", "M1")
    assert planned == [1] and link.sent[-1]["conv"] == "01CONV" and link.sent[-1]["reply"] is True
    budget["left"] = False                                        # that reply used the conversation's last slot
    p._send_out("bob", "the last reply", "M1", from_queue=True)   # its retry (the receiver wasn't ready)
    assert planned == [1] and link.sent[-1]["msg_id"] == "M1" and link.sent[-1]["conv"] == "01CONV"
    assert not [t for _n, t in said if "not sent" in t or "NOT delivered" in t]
    p._send_out("bob", "a new reply", "M2")                       # a NEW reply: the budget is checked as before
    assert planned == [1] and [t for _n, t in said if "not sent to «bob»" in t]


def test_messages_queued_again_keep_their_sending_order(short_tmp):  # noqa: F811
    """#2177 review: two sends both answered `offline` / not_ready go back in the order they were sent. #2181: under
    a short /tmp dir, so the mirror socket paths stay below the 107-byte AF_UNIX limit on long xdist temp dirs."""
    p, said = _stub(short_tmp)
    p.mesh = _Mesh()
    bob = "I" + "b" * 43
    p.cell_aid = lambda name: bob
    exp = int(time.time() * 1000) + 60000
    p._keep_copy("M1", "bob", bob, "first", exp)
    p._keep_copy("M2", "bob", bob, "second", exp)
    assert p.requeue_sent("M1") and p.requeue_sent("M2")
    assert [q["mid"] for q in p.queues["bob"]] == ["M1", "M2"]
    p2, _ = _stub(short_tmp / "x")
    p2.mesh = _Mesh()
    p2.cell_aid = lambda name: bob
    p2._keep_copy("M1", "bob", bob, "first", exp)
    p2._keep_copy("M2", "bob", bob, "second", exp)
    assert p2.requeue_sent("M2") and p2.requeue_sent("M1")       # answers in the other order: still M1 first
    assert [q["mid"] for q in p2.queues["bob"]] == ["M1", "M2"]


def test_the_preset_covers_a_remembered_cell_by_its_identity():
    m = _Mesh("open")
    assert m.policy_covers_ident((MESH, "ins_x", "mbr_b"))
    assert not m.policy_covers_ident(("msh_" + "e" * 32, "ins_x", "mbr_b"))   # another mesh: never
    m.pol = "own"
    assert m.policy_covers_ident((MESH, "ins_x", "mbr_a")) and not m.policy_covers_ident((MESH, "ins_x", "mbr_b"))
    assert not m.policy_covers_ident((MESH, "ins_x", None))
    m.pol = "closed"
    assert not m.policy_covers_ident((MESH, "ins_x", "mbr_a"))
    m.pol, m.grants = "open", True                                # access rules decide those pairs, not the preset
    assert not m.policy_covers_ident((MESH, "ins_x", "mbr_a"))


def test_an_offline_preset_cell_keeps_its_mirror_only_while_allowed(tmp_path):
    p, said = _stub(tmp_path)
    p.mesh = _Mesh("own", mbr="mbr_a")
    bob = "I" + "b" * 43
    p.cells["bob"] = {"aid": bob, "ident": (MESH, "ins_b", "mbr_a"), "t": time.monotonic()}
    assert p.want_mirror("bob") and p.offline_flow("bob") == "direct"
    p.cells["bob"]["ident"] = (MESH, "ins_b", "mbr_other")         # another person's cell under `own`: not kept
    assert not p.want_mirror("bob")
    p.mesh.pol = "open"
    assert p.want_mirror("bob")
    p.flows.denied = lambda s, d: True                            # a local deny on this computer wins
    assert not p.want_mirror("bob")
    p.flows.denied = lambda s, d: False
    p.cells["bob"]["t"] -= ipc.CELL_KEEP_S + 1                    # not seen for too long: forgotten
    assert not p.want_mirror("bob")


def test_an_offline_without_not_ready_is_reported_never_sent_again(tmp_path):
    """#2177 review B1: an `offline` that doesn't say `not_ready` (an older receiver, or one that may already have
    handed the message over) is told as not delivered, never queued again: no duplicate."""
    p, said = _stub(tmp_path)
    p.mesh = _Mesh()
    bob = "I" + "b" * 43
    p.by_name["bob"] = bob
    p.cell_aid = lambda name: bob
    link = FakeLink("ins_" + "b" * 32)
    p.track_sent("M1", "bob", link, True)
    with p.lock:
        p.outbox["M1"] = ("bob", link.peer)
    p._keep_copy("M1", "bob", bob, "hi", int(time.time() * 1000) + 60000)
    p.on_frame(link, {"v": 1, "op": "nack", "msg_id": "M1", "reason": "offline"})
    assert not p.queues.get("bob")
    assert [t for _n, t in said if "not delivered" in t.lower()]


def test_an_uncertain_handover_is_never_nacked_offline(short_tmp, reg):  # noqa: F811
    """#2177 review B1, the receiver's side: the mirror took the line but never answered. Claude Code may have it:
    no `offline` (the sender would send it again), the id stays seen, and the message is there at most once."""
    keys = str(short_tmp / "keys")
    ids = {n: ipc.MeshIdentity(ipc.mesh_key_dir(keys, n, MESH)) for n in ("alice", "bob")}
    reg.set_traffic(MESH, "open")
    a = _boot(short_tmp, reg, keys, "alice", ids["bob"].aid)
    b = _boot(short_tmp, reg, keys, "bob", ids["alice"].aid)
    try:
        assert wait_for(lambda: a.p.by_name.get("bob") and b.p.by_name.get("alice"), timeout=60)
        assert wait_for(lambda: (a.p.mirrors.get("bob") or {}).get("sock"), timeout=20)
        real = b.p.deliver

        def uncertain(*args, info=None, **kw):
            real(*args, info=info, **kw)                          # it IS handed over...
            if info is not None:
                info["uncertain"] = True                          # ...but the mirror's answer never came
            return False
        b.p.deliver = uncertain
        a.send("bob", "maybe-there")
        assert wait_for(lambda: b.got("maybe-there"), timeout=20)
        assert wait_for(lambda: b.events("deliver_uncertain"), timeout=10)
        time.sleep(0.35)
        assert not [e for e in b.events("drop") if e.get("reason") == "offline"]
        assert not a.p.queues.get("bob") and len(b.got("maybe-there")) == 1
        assert not [n for n in a.notices() if "not delivered" in n.lower()]
        told = wait_for(lambda: [n for n in a.notices() if "so it most likely arrived. Don't resend it" in n],
                        timeout=10)
        assert told and "bob" in told[0]                          # the sender's final word: don't resend
    finally:
        for c in (a, b):
            try:
                c.stop()
            except Exception:
                pass


class _Sock:
    def __init__(self, fail_at):
        self.fail_at, self.sent = fail_at, b""

    def settimeout(self, t):
        pass

    def connect(self, path):
        if self.fail_at == "connect":
            raise FileNotFoundError(2, "no inbox")

    def sendall(self, b):
        self.sent += b
        if self.fail_at == "send":
            raise BrokenPipeError(32, "pipe")

    def shutdown(self, how):
        pass

    def recv(self, n):
        if self.fail_at == "recv":
            raise ConnectionResetError(104, "reset")
        return b""

    def close(self):
        pass


@pytest.mark.parametrize("fail_at,handed", [("connect", False), ("send", True), ("recv", True)])
def test_an_inbox_error_after_the_write_started_counts_as_handed_over(monkeypatch, fail_at, handed):
    """#2177 review: an error once the line started going out (a reset after the full write, a broken pipe) may leave
    the message in Claude Code: InboxHanded, so the receiver never answers `not_ready` (the sender would resend)."""
    monkeypatch.setattr(ipc, "pf_unix_socket", lambda: _Sock(fail_at))
    with pytest.raises(OSError) as e:
        ipc.inbox_send("/x", b"line\n")
    assert isinstance(e.value, ipc.InboxHanded) is handed


@pytest.mark.parametrize("answer,uncertain", [({"ok": False, "err": "ConnectionResetError", "sent": True}, True),
                                              ({"ok": False, "err": "FileNotFoundError"}, False)])
def test_the_mirrors_after_write_failure_is_uncertain_not_not_ready(tmp_path, monkeypatch, answer, uncertain):
    import json as _json
    p, said = _stub(tmp_path)

    def chan_write(proc, data, timeout):
        rid = _json.loads(data)["rid"]
        p._mirror_delivered({"rid": rid, **answer})
    monkeypatch.setattr(ipc, "_chan_write", chan_write)
    import threading as _th
    m = {"proc": object(), "wlock": _th.Lock()}
    info = {}
    assert p._deliver_via_mirror(m, "/inbox", "{}", "M1", info=info) is False
    assert bool(info.get("uncertain")) is uncertain


def test_the_not_confirmed_texts_promise_a_correction():
    for key in ("lost", "timeout"):
        t = ipc.RCPT_TEXTS[key].format(p="bob")
        assert "you'll get a correction; resend it once only if none comes" in t


def test_a_planned_message_whose_out_was_revoked_is_planned_again_not_sent_as_before(tmp_path):
    """#2177 review: a queued MESSAGE (not a reply) planned while `out` held; `out` is revoked before its retry. The
    retry never reuses the old plan: it is planned again (here a counted reply), never a message without `out`."""
    import types
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    bob = "I" + "b" * 43
    link = FakeLink("ins_" + "b" * 32)
    p.routes[bob] = {"name": "bob", "origin": link.peer, "link": link, "caps": frozenset({"rcpt"}),
                     "slots": {"s1": {"launch": "L1", "seq": 1, "epoch": 1}}}
    p.links[link.peer] = link
    p.by_name["bob"] = bob
    bits = {"message": None, "reply": None}
    gm = types.SimpleNamespace(grants_check=lambda aid, rt, cap, d, mbr=None: bits[cap],
                               grants_identity=lambda aid, rt: (MESH, "ins_b"),
                               convs=types.SimpleNamespace(can_reply=lambda key: True))
    p.grants_mesh = lambda aid: gm if aid == bob else None
    plans = []

    def plan(m, aid, rt):
        plans.append(bits["message"])
        return (None, "01NEW", False) if bits["message"] is None else (None, "02REPLY", True)
    p._grants_plan = plan
    p._send_out("bob", "hi", "M1")
    assert link.sent[-1]["conv"] == "01NEW" and "reply" not in link.sent[-1]
    bits["message"] = "not_granted"                               # `out` revoked; only `reply_to` is left
    p._send_out("bob", "hi", "M1", from_queue=True)
    assert len(plans) == 2                                        # planned again, not the old plan reused
    assert link.sent[-1]["conv"] == "02REPLY" and link.sent[-1]["reply"] is True
    bits["reply"] = "not_granted"                                 # nothing left: refused, and told
    p._send_out("bob", "hi", "M1", from_queue=True)
    assert link.sent[-1]["conv"] == "02REPLY" and [t for _n, t in said if "NOT delivered" in t]


def test_a_drained_message_requeued_after_not_confirmed_gets_its_correction(tmp_path):
    """#2177 review: the drained message's link drops while it waits ("not confirmed: … you'll get a correction"),
    then `offline`/not_ready comes. It goes back to the queue AND the person is told so (no resend, no duplicate)."""
    import threading as _th
    p, said = _stub(tmp_path)
    p.mesh = _Mesh()
    bob = "I" + "b" * 43
    p.by_name["bob"] = bob
    p.cell_aid = lambda name: bob
    link = FakeLink("ins_" + "b" * 32)
    p.queue_offline("bob", bob, "m0", "M0")
    said.clear()

    sent_ev = _th.Event()

    def send_out(name, body, mid, exp_ms=None, from_queue=False, for_aid=None, **_kw):
        p.track_sent(mid, name, link, True)
        with p.lock:
            p.outbox[mid] = (name, link.peer)
        p._keep_copy(mid, name, bob, body, exp_ms)
        sent_ev.set()
        return None
    p._send_out = send_out
    t = _th.Thread(daemon=True, target=p.drain_queue, args=("bob",))
    t.start()
    assert sent_ev.wait(5)
    p.sweep_link(link)                                            # lost while the drain waits
    p.on_frame(link, {"v": 1, "op": "nack", "msg_id": "M0", "reason": "offline", "detail": "not_ready"})
    t.join(5)
    assert not t.is_alive()
    assert [q["mid"] for q in p.queues.get("bob") or []] == ["M0"]
    assert [s for _n, s in said if "the connection to bob dropped" in s]
    fixed = [s for _n, s in said if "Correction: your message to «bob», reported as not confirmed, did not arrive" in s]
    assert len(fixed) == 1 and "Don't send it again" in fixed[0]


def test_a_replayed_receipt_that_cant_be_sent_is_tried_on_the_next_link(tmp_path):
    p, said = _stub(tmp_path)
    old, new1, new2 = FakeLink("ins_" + "a" * 32), FakeLink("ins_" + "a" * 32), FakeLink("ins_" + "a" * 32)
    for lk in (old, new1, new2):
        lk.mesh_link = True
    ent = {"mid": "M1", "link": old, "name": "alice", "t": time.monotonic(), "said": {"inbox"},
           "last": ("inbox", None), "sent_on": old}
    p.native_in["n1"] = ent
    new1.send = lambda fr: False                                  # this link can't take it
    assert p.replay_rcpts(new1) == 0
    assert p.replay_rcpts(new2) == 1 and new2.sent[-1]["msg_id"] == "M1"
    assert p.replay_rcpts(new2) == 0                              # once per link
