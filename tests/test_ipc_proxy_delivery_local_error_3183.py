"""#3183: a receiver's own local error (an OSError: a state file, the disk) while it takes a peer's message is never
reported as `bad_frame` ("its proxy couldn't read it", spec mesh-registry §28.1). Before hand-over it is answered as a
cell that isn't ready (§8.2a step 9: `nack offline` `not_ready`), logged as `msg_local_error` with the class, errno and
step, and the id this frame took is given back, so the sender's resend is delivered. After hand-over nothing is
answered and the id stays taken (never a second delivery). A frame the receiver really can't read stays `bad_frame`.
A fault that lasts ends at the sender as `expired`, with the retry backoff in between (never a hot resend loop).

Unit tests on a proxy that isn't started (the #2130 stub), then two real proxies on a real mesh link (the #2130 pair).
"""
from __future__ import annotations

import errno
import json
import pathlib
import time

import pytest
from tests import test_ipc_proxy_delivery_2130 as d2130
from tests.test_ipc_proxy_delivery_2130 import clean_store, pair, reg, short_tmp, wait_for  # noqa: F401  (fixtures)

ipc = d2130.ipc
MID = "01J0000000000000000000000A.x"


def _fast_ttl(monkeypatch, reg, ttl):  # noqa: F811
    """A short mesh limit with no clock allowance (as test_ipc_proxy_delivery_ttl_2130, on this module's proxy)."""
    monkeypatch.setattr(ipc, "DELIVERY_TTL_MIN_S", 1)
    monkeypatch.setattr(ipc, "DELIVERY_SKEW_S", 0)
    reg.delivery[d2130.MESH] = {"v": 1, "ttl_s": ttl, "offline": "drop"}
    reg.mesh_names[d2130.MESH] = "lab"


class Link:
    def __init__(self, peer="p-bob"):
        self.peer, self.alive, self.sent, self.entry = peer, True, [], {"name": "bob"}

    def send(self, fr):
        self.sent.append(fr)
        return True

    def take(self):
        return True


def _events(p, kind):
    f = pathlib.Path(p.state) / "proxy.log"
    return [json.loads(x) for x in f.read_text().splitlines() if json.loads(x)["ev"] == kind] if f.exists() else []


def _receiver(tmp_path):
    """The stub proxy (agent alice) as the receiver of bob's messages over `Link("p-bob")`: every check before the
    hand-over passes, the hand-over (`deliver`) is recorded."""
    p, _said = d2130._stub(tmp_path)
    p.routes["A-bob"] = {"name": "bob", "origin": "p-bob"}
    p.home_ok = lambda link, name, aid: True
    p._me = lambda link: ("A-alice", "p-alice")
    p.may_send = lambda *a, **k: True
    p.harness = lambda *a: {"pid": 1}
    p.ensure_mirror = lambda name: {"sock": "/nonexistent"}
    p.sender_class = lambda link: ("other", None)
    p.open_window = lambda *a: None
    p.want_mirror = lambda name: True
    p.handed = []

    def deliver(label, sock, mode, text, mid, native_id=None, info=None):
        p.handed.append(mid)
        return True
    p.deliver = deliver
    return p


def _frame(mid=MID, rcpt=False, **extra):
    return {"v": 1, "op": "msg", "msg_id": mid, "from": {"aid": "A-bob", "name": "bob"}, "to": {"aid": "A-alice"},
            "hop": {"count": 1, "path": ["p-bob"]}, "origin_proxy": "p-bob", "body": "hi",
            **({"rcpt": True} if rcpt else {}), **extra}


def _answers(link):
    return [(f["op"], f.get("reason") or f.get("status"), f.get("detail")) for f in link.sent]


def _denied(*_a, **_k):
    raise PermissionError(errno.EACCES, "Permission denied", "/secret/state/path")


def _fail_once(real):
    left = [1]

    def f(*a, **k):
        if left:
            left.pop()
            _denied()
        return real(*a, **k)
    return f


@pytest.mark.parametrize("step", ["dedup", "gate", "mirror"])
@pytest.mark.parametrize("rcpt", [False, True])
def test_a_local_error_before_hand_over_is_not_ready_and_a_resend_is_delivered(tmp_path, step, rcpt):
    p = _receiver(tmp_path)
    link = Link()
    if step == "dedup":     # Dedup.add raises with the id not recorded (it never raises with it recorded)
        p.dedup.add = _fail_once(p.dedup.add)
    elif step == "gate":    # after dedup.add took the id
        p.msg_expiry = _fail_once(p.msg_expiry)
    else:                   # starting the sender's mirror
        p.ensure_mirror = _fail_once(p.ensure_mirror)
    p.on_frame(link, _frame(rcpt=rcpt))                     # never raises: one local error never kills the link
    assert _answers(link) == [("nack", "offline", "not_ready")]
    assert p.handed == [] and MID not in p.dedup
    ev = _events(p, "msg_local_error")
    assert [(e["error"], e["errno"], e["step"], e["msg_id"], e["peer"]) for e in ev] == \
        [("PermissionError", errno.EACCES, step, MID, "p-bob")]
    assert "handed" not in ev[0]
    log = (pathlib.Path(p.state) / "proxy.log").read_text()
    assert "bad_frame" not in log and "/secret/state/path" not in log          # never the path
    assert [e for e in _events(p, "drop") if e["reason"] == "offline" and e.get("detail") == "not_ready"]
    assert [e for e in _events(p, "outcome") if e["status"] == "refused" and e.get("reason") == "offline"]
    # the sender sends it again (it can't have arrived): delivered, once
    link.sent.clear()
    p.on_frame(link, _frame(rcpt=rcpt))
    assert p.handed == [MID] and MID in p.dedup
    assert not [a for a in _answers(link) if a[0] == "nack"]
    p.on_frame(link, _frame(rcpt=rcpt))                     # and a third copy is a duplicate
    assert p.handed == [MID]


@pytest.mark.parametrize("rcpt", [False, True])
def test_a_local_error_never_gives_back_an_id_an_earlier_delivery_took(tmp_path, rcpt):
    """Review 1: a copy of an id an earlier delivery took, failing before the duplicate check (step 6), is the
    duplicate it is: never `not_ready` (that says it can't have arrived); its latest receipt replayed, as for any
    duplicate, and the id stays the first delivery's."""
    p = _receiver(tmp_path)
    link = Link()
    p.on_frame(link, _frame(rcpt=rcpt))
    assert p.handed == [MID]
    first = list(link.sent)
    link.take = _denied                                    # before dedup.add: this copy took nothing
    p.on_frame(link, _frame(rcpt=rcpt))
    again = link.sent[len(first):]
    assert not [f for f in again if f["op"] == "nack"]
    assert again == ([first[-1]] if rcpt else [])          # the latest receipt, once more (rcpt_replayed)
    ev = _events(p, "msg_local_error")
    assert [(e["step"], e.get("duplicate")) for e in ev] == [("checks", True)]
    assert [e for e in _events(p, "drop") if e["reason"] == "duplicate"]
    assert MID in p.dedup                                  # still the first delivery's
    link.take = lambda: True
    p.on_frame(link, _frame(rcpt=rcpt))
    assert p.handed == [MID]                               # never twice


def test_a_peers_own_marks_on_the_frame_are_ignored(tmp_path):
    p = _receiver(tmp_path)
    link = Link()
    p.on_frame(link, _frame())
    link.take = _denied
    # a peer that sends this proxy's internal marks can't make it un-see an id (or keep it from answering)
    p.on_frame(link, _frame(**{"\0taken": True, "\0step": "gate", "\0handed": False}))
    assert MID in p.dedup and link.sent == []             # the duplicate it is (step `checks`), never un-seen
    with pytest.raises(TypeError):
        p.on_frame(link, {**_frame(mid="01J0000000000000000000000B.x", **{"\0handed": True}), "from": "bob"})
    assert _answers(link)[-1] == ("nack", "bad_frame", None)


@pytest.mark.parametrize("rcpt", [False, True])
def test_a_frame_the_receiver_cannot_read_stays_bad_frame(tmp_path, rcpt):
    p = _receiver(tmp_path)
    link = Link()
    with pytest.raises(TypeError):
        p.on_frame(link, {**_frame(rcpt=rcpt), "from": "bob"})          # `from` is not an object
    assert _answers(link) == [("rcpt", "dropped", "bad_frame") if rcpt else ("nack", "bad_frame", None)]
    assert not _events(p, "msg_local_error")


def test_a_frame_shape_error_after_dedup_gives_the_id_back(tmp_path):
    """A non-local error after dedup.add (here a ValueError) is still bad_frame, but the id isn't left taken."""
    p = _receiver(tmp_path)
    link = Link()
    p.msg_expiry = lambda *a: (_ for _ in ()).throw(ValueError("bad exp"))
    with pytest.raises(ValueError):
        p.on_frame(link, _frame())
    assert _answers(link) == [("nack", "bad_frame", None)] and MID not in p.dedup


def test_an_error_after_hand_over_is_never_refused_and_never_delivered_twice(tmp_path):
    p = _receiver(tmp_path)
    link = Link()
    real = p.deliver

    def deliver(*a, **k):
        real(*a, **k)
        _denied()
    p.deliver = deliver
    p.on_frame(link, _frame(rcpt=True))                    # handled: never raised into the link
    assert p.handed == [MID] and MID in p.dedup
    assert not [a for a in _answers(link) if a[0] == "nack" or a[2] == "bad_frame"]
    ev = _events(p, "msg_local_error")
    assert [(e["step"], e.get("handed")) for e in ev] == [("deliver", True)]
    p.on_frame(link, _frame(rcpt=True))                    # a resend is the duplicate it is
    assert p.handed == [MID]
    assert [e for e in _events(p, "drop") if e["reason"] == "duplicate"]


def _host_hold(p):
    """The real agent-host hold (#2129) on one end of a socket pair."""
    import socket
    mine, theirs = socket.socketpair()
    hh = ipc.HostHold(p, mine.detach())
    p.host_hold = hh
    return hh, theirs


@pytest.mark.parametrize("rcpt", [False, True])
def test_an_error_once_held_for_the_agent_host_is_never_refused(tmp_path, rcpt):
    """Review 2/3: once HostHold.hold stored it, the message is with the hold: an error then is after hand-over (no
    nack, no bad_frame, the id kept)."""
    p = _receiver(tmp_path)
    link = Link()
    hh, other = _host_hold(p)
    try:
        hh.send = _denied                                  # after the message is stored
        p.on_frame(link, _frame(rcpt=rcpt))
        assert [h["mid"] for h in hh.held.values()] == [MID] and MID in p.dedup
        assert not [a for a in _answers(link) if a[0] == "nack" or a[2] == "bad_frame"]
        assert [(e["step"], e.get("handed")) for e in _events(p, "msg_local_error")] == [("hold", True)]
    finally:
        other.close()


def test_an_error_before_the_hold_stored_it_is_not_ready(tmp_path, monkeypatch):
    """Review 2: an error inside HostHold.hold BEFORE the message is stored is refused `not_ready` (never lost)."""
    p = _receiver(tmp_path)
    link = Link()
    hh, other = _host_hold(p)
    try:
        monkeypatch.setattr(ipc.secrets, "token_hex", _denied)   # the held entry's id: before it is stored
        p.on_frame(link, _frame())
        assert not hh.held and MID not in p.dedup
        assert _answers(link) == [("nack", "offline", "not_ready")]
        assert [(e["step"], e.get("handed")) for e in _events(p, "msg_local_error")] == [("gate", None)]
    finally:
        other.close()


def test_a_frame_shape_error_once_held_is_never_bad_frame(tmp_path):
    """Review 3: a non-local error once the message is held is never answered bad_frame (it may be delivered)."""
    p = _receiver(tmp_path)
    link = Link()
    hh, other = _host_hold(p)
    try:
        hh.send = lambda *a: (_ for _ in ()).throw(KeyError("late"))
        with pytest.raises(KeyError):
            p.on_frame(link, _frame())
        assert [h["mid"] for h in hh.held.values()] == [MID] and MID in p.dedup
        assert not [a for a in _answers(link) if a[0] == "nack" or a[2] == "bad_frame"]
    finally:
        other.close()


# ---- two real proxies -----------------------------------------------------------------------------------------------
def test_two_proxies_a_passing_local_error_is_retried_and_delivered_once(pair):  # noqa: F811
    a, b = pair()
    b.p.msg_expiry = _fail_once(b.p.msg_expiry)            # bob's proxy fails once after it took the id
    a.send("bob", "through a local hiccup")
    assert wait_for(lambda: b.got("through a local hiccup"), timeout=20)
    assert wait_for(lambda: [e for e in a.events("outcome") if e["status"] == "inbox"])
    assert [e["step"] for e in b.events("msg_local_error")] == ["gate"]
    assert [e for e in a.events("nack_rx") if e["reason"] == "offline" and e.get("detail") == "not_ready"]
    assert a.events("sent_requeued") or a.events("drain_requeued")
    assert not [e for e in a.events("outcome") if e.get("reason") == "bad_frame" or e.get("detail") == "bad_frame"]
    assert not [n for n in a.notices() if "couldn't read" in n]
    a.p.queue_drain()
    time.sleep(0.2)
    assert len(b.got("through a local hiccup")) == 1


def test_two_proxies_a_lasting_local_error_backs_off_and_expires(pair, reg, monkeypatch):  # noqa: F811
    _fast_ttl(monkeypatch, reg, ttl=12)
    a, b = pair()
    assert wait_for(lambda: a.p.mesh.delivery()["ttl_s"] == 12)
    b.p.msg_expiry = _denied                               # bob's proxy can never take it
    a.send("bob", "never through")
    exp = wait_for(lambda: [e for e in a.events("outcome") if e["status"] == "expired"], timeout=40)
    assert exp, (a.events("outcome"), b.events("msg_local_error"))
    sent = a.events("sent")
    assert sent, a.events("outcome")
    # queue_tick expires against time.time() (the wire exp clock); measure elapsed on that same clock so
    # an OS wall-clock sync step relative to time.monotonic() never flakes a valid 12 s TTL expiry.
    took = exp[0]["t"] - sent[0]["t"]
    tries = b.events("msg_local_error")
    # the backoff (2, 4, 8 ... s, DELIVERY_RETRY_MAX_S at most) within 12 s: a handful of tries, never a hot loop
    assert 2 <= len(tries) <= 6, [round(e["t"], 2) for e in tries]
    gaps = [y["t"] - x["t"] for x, y in zip(tries, tries[1:])]
    assert all(g >= 1.5 for g in gaps), gaps
    assert took >= 10, (took, sent[0]["t"], exp[0]["t"])
    assert not b.got("never through")
    # the sender is told it was not delivered within the limit (DELIVERY_TEXTS queue_expired), never "unreadable"
    assert wait_for(lambda: [n for n in a.notices() if "not delivered: «bob»" in n and "delivery time limit" in n],
                    timeout=10), a.notices()
    assert not [n for n in a.notices() if "couldn't read" in n]
    a.p.queue_drain()
    time.sleep(0.5)                                        # and nothing more after it expired
    assert len(b.events("msg_local_error")) == len(tries)
