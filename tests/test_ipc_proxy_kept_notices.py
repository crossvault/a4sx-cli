"""A notice that finds no session waits for it (the Go proxy: internal/proxy/kept_notices_unix_test.go)."""
from __future__ import annotations

import sys

import pytest

from tests.test_cc_attach_proxy import (attach, bound_here, ipc, open_watch, read_line, start)  # noqa: F401
from tests.test_ipc_proxy_delivery_2130 import FakeLink, _stub, clean_store, wait_for  # noqa: F401
from tests.test_ipc_proxy_delivery_queue import _Mesh

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the start check reads /proc")

BOB = "I" + "b" * 43
EXPIRED_HERE = ("not delivered: your queued message to «bob» was dropped after 2 h, because a4sx couldn't find this "
                "cell's own session in that time. Send it again if it's still needed.")


# ---- a notice without a session --------------------------------------------------------------------------------------
def test_a_refusal_without_a_session_is_kept_until_the_session_is_back(attach):  # noqa: F811
    p = attach.p
    start(attach)
    bound_here(attach.d)
    p.note_sock = "note"
    assert p.harness() is None
    p.notify_sender("bob", "unknown_sender", "M1")
    _code, s, buf = open_watch(p.attach_ep)
    assert wait_for(lambda: p.harness() is not None, 5)
    for _ in range(2):   # told once, however often the loop runs
        p.delivery_tick()
    line, buf = read_line(s, buf)
    assert line["type"] == "a4sx.notice" and "your message to bob was NOT delivered" in line["text"]
    s.settimeout(0.5)
    try:
        more = s.recv(4096)
    except TimeoutError:
        more = b""
    s.close()
    assert b"NOT delivered" not in buf + more


def _told_when_back(p, words, first=()):
    """The session is back: it hears `first` in order, then `words`, once."""
    _code, s, buf = open_watch(p.attach_ep)
    assert wait_for(lambda: p.harness() is not None, 5)
    for _ in range(2):
        p.delivery_tick()
    s.settimeout(3)
    for want in (*first, words):
        line, buf = read_line(s, buf)
        assert line["type"] == "a4sx.notice" and want in line["text"], line
    s.close()
    assert words.encode() not in buf


def _signed_off(attach):  # noqa: F811
    p = attach.p
    start(attach)
    bound_here(attach.d)
    p.note_sock, p.mesh, p.sender_checks = "note", _Mesh(), False
    p.mesh.fault = p.mesh.grants = None
    p.cell_aid = lambda _n: BOB
    p.grants_mesh = lambda _a: None
    assert p.harness() is None and not p.harness_present
    return p


def test_queued_while_signed_off_and_the_time_limit_runs_out(attach):  # noqa: F811
    """What the text `queued_signed_off` promises: "You'll be told if it can't be delivered."."""
    p = _signed_off(attach)
    p._send_out("bob", "hello", "M1")
    assert [i["mid"] for i in p.queues["bob"]] == ["M1"]
    item = p.queues["bob"][0]
    item["exp"], item["ttl"] = 0, 7200
    p.delivery_tick()
    assert not p.queues.get("bob")
    _told_when_back(p, EXPIRED_HERE, first=("queued: ",))


# spells of the 2 h wait: (signed on?, seconds)
@pytest.mark.parametrize("spells, fault, wake, key", (
    (((False, 7200),), None, False, "queue_expired_signed_off"), (((False, 7200),), None, True, "queue_expired_signed_off"),
    (((False, 7200),), "mesh_auth_failed", False, "queue_expired_auth_failed"),
    (((True, 7200),), None, False, "queue_expired"), (((True, 7200),), None, True, "wake_expired"),
    (((True, 7200),), "mesh_auth_failed", False, "queue_expired_auth_failed"),
    # «bob» was away the whole time, this session only at the end
    (((True, 7190), (False, 10)), None, False, "queue_expired"),
    (((False, 3500), (True, 3700)), None, False, "queue_expired"),
    (((False, 3700), (True, 3500)), None, False, "queue_expired_signed_off"),
    (((False, 2000), (True, 3000), (False, 2200)), None, False, "queue_expired_signed_off"),
    (((False, 1500), (True, 4000), (False, 1700)), None, False, "queue_expired")))
def test_the_time_limit_names_the_real_cause(attach, monkeypatch, spells, fault, wake, key):  # noqa: F811
    p, said, clock = _signed_off(attach), [], [50000.0]
    p.mesh.local_fault = lambda: fault
    monkeypatch.setattr(p, "_tell", lambda name, mid, text, native=None, **_k: said.append(text))
    monkeypatch.setattr(ipc.time, "monotonic", lambda: clock[0])
    p._set_present(False)   # long before the message: that time doesn't count
    clock[0] += 9000
    p._set_present(spells[0][0])
    p.queue_offline("bob", BOB, "hello", "M1")
    item = p.queues["bob"][0]
    for present, seconds in spells:
        if p.harness_present is not present:
            p._set_present(present)
        clock[0] += seconds
    said.clear()
    p._queue_expired("bob", {**item, "ttl": 7200, "wake": wake})
    assert said == [p.delivery_text(key, "bob", 7200)]
    assert ("«bob» didn't come" in said[0]) is (key == "queue_expired")
    if key == "queue_expired_signed_off":
        assert said == [EXPIRED_HERE]


def test_a_cell_that_refuses_the_link_is_not_called_away(attach, monkeypatch):  # noqa: F811
    import time
    p, said, no = _signed_off(attach), [], [True]
    p.mesh.local_fault = lambda: None
    p.mesh.declines = lambda aid: no[0] and aid == BOB
    monkeypatch.setattr(p, "_tell", lambda name, mid, text, native=None, **_k: said.append(text))
    p._set_present(True)
    for no[0], waits, late in ((True, "queued_declined", "queue_expired_declined"), (False, "queued", "queue_expired")):
        said.clear()
        item = {"mid": "M1", "aid": BOB, "exp": time.time() * 1000 + 60000, "ttl": 7200}
        p._queued_notice_late("bob", dict(item))
        p._queue_expired("bob", dict(item))
        assert said[0].startswith(p.delivery_text(waits, "bob", until="X").split("your message waits")[0])
        assert said[1] == p.delivery_text(late, "bob", 7200)


def test_refused_after_it_was_sent_and_the_session_is_away_again(attach):  # noqa: F811
    p = _signed_off(attach)
    link = FakeLink("ins_bob")
    p.outbox["M1"] = ("bob", "ins_bob")
    p.track_sent("M1", "bob", link, True)
    p.on_frame(link, {"v": 1, "op": "nack", "reason": "denied", "msg_id": "M1"})
    _told_when_back(p, "was NOT delivered")


def _ready(attach, monkeypatch):  # noqa: F811
    """A proxy with no session; what it would tell one goes into `said`."""
    p, said = attach.p, []
    start(attach)
    log = []
    monkeypatch.setattr(p, "event", lambda ev, **kw: log.append((ev, kw)))
    p.session_there, p.takes = False, True
    monkeypatch.setattr(p, "harness", lambda: {"pid": 1} if p.session_there else None)
    monkeypatch.setattr(p, "_say_now", lambda to, text, nid, *_a, **_k: p.session_there and p.takes and
                        not said.append(nid))
    return p, said, log


def test_51_notices_the_oldest_goes_and_the_rest_come_in_order(attach, monkeypatch):  # noqa: F811
    p, said, log = _ready(attach, monkeypatch)
    for i in range(51):
        assert p._say_from("bob", "text", f"n-{i}") is True
    assert [kw["id"] for ev, kw in log if ev == "notice_dropped"] == ["n-0"]
    p.delivery_tick()
    assert said == []
    p.session_there = True
    for i in range(1, 11):   # a few in each pass: the main loop has more to do
        p.delivery_tick()
        assert len(said) == 5 * i
        if i == 1:   # one that comes meanwhile goes behind them
            assert p._say_from("bob", "text", "n-51") is True and len(said) == 5
    p.delivery_tick()
    assert said == [f"n-{i}" for i in range(1, 52)] and p.kept_notices == []
    assert p._say_from("bob", "text", "n-52") is True and said[-1] == "n-52" and p.kept_notices == []   # at once again


def test_a_session_that_never_comes_back_leaves_nothing_behind(attach, monkeypatch):  # noqa: F811
    p, said, log = _ready(attach, monkeypatch)
    p._say_from("bob", "text", "n-1")
    p.kept_notices[0]["at"] -= ipc.KEPT_NOTICE_S + 1
    p.delivery_tick()
    p.session_there = True
    p.delivery_tick()
    assert said == [] and p.kept_notices == [] and ("notice_dropped", {"name": "bob", "id": "n-1", "reason": "too_old"}) in log


def _writes(p, monkeypatch, write):
    """The real _say_now, with a mirror and the proxy's own notice socket; `write(info)` stands in for the writing."""
    tried = []
    monkeypatch.setattr(p, "_say_now", ipc.Proxy._say_now.__get__(p))
    p.mirrors["bob"], p.note_sock = {"sock": "mirror"}, "note"
    monkeypatch.setattr(p, "deliver", lambda _l, sock, _m, _t, nid, info=None, **_k:
                        tried.append((nid, sock)) or write(nid, {} if info is None else info))
    return tried


def test_a_kept_notice_that_may_have_arrived_is_not_written_again(attach, monkeypatch):  # noqa: F811
    p, _said, log = _ready(attach, monkeypatch)
    p._say_from("bob", "text", "n-1")
    p._say_from("bob", "text", "n-2")
    tried = _writes(p, monkeypatch, lambda _nid, info: info.update(uncertain=True) or False)
    p.session_there = True
    for _ in range(5):
        p.delivery_tick()
        for n in p.kept_notices:
            n["next"] = 0.0
    assert tried == [("n-1", "mirror"), ("n-2", "mirror")] and p.kept_notices == []
    assert [kw["reason"] for ev, kw in log if ev == "notice_dropped"] == ["uncertain"] * 2


def test_a_notice_that_may_have_arrived_as_the_session_went_is_not_kept(attach, monkeypatch):  # noqa: F811
    p, _said, _log = _ready(attach, monkeypatch)
    _writes(p, monkeypatch, lambda _nid, info: info.update(uncertain=True) or False)
    assert p._say_from("bob", "text", "n-1") is False and p.kept_notices == []


def test_a_kept_notice_that_raises_holds_nothing_up(attach, monkeypatch):  # noqa: F811
    p, _said, log = _ready(attach, monkeypatch)
    p._say_from("bob", "text", "n-1")
    p._say_from("bob", "text", "n-2")

    def write(nid, _info):
        if nid == "n-1":
            raise RuntimeError("no")
        return True
    tried, files = _writes(p, monkeypatch, write), []
    monkeypatch.setattr(p, "write_deliveries", lambda *_a: files.append(1))
    p.session_there = True
    for i in range(3):
        p.delivery_tick()
        assert len(files) == i + 1
        p.kept_notices and p.kept_notices[0].update(next=0.0)
    assert tried == [("n-1", "mirror")] * 3 + [("n-2", "mirror")] and p.kept_notices == []
    assert [kw["reason"] for ev, kw in log if ev == "notice_dropped"] == ["not_taken"]


def test_a_session_that_does_not_take_it_is_asked_three_times(attach, monkeypatch):  # noqa: F811
    p, said, log = _ready(attach, monkeypatch)
    p._say_from("bob", "text", "n-1")
    p.session_there, p.takes = True, False
    for i in range(3):
        assert len(p.kept_notices) == 1
        p.delivery_tick()
        p.delivery_tick()   # not again before KEPT_NOTICE_RETRY_S
        if p.kept_notices:
            assert p.kept_notices[0]["tries"] == i + 1
            p.kept_notices[0]["next"] = 0.0
    assert p.kept_notices == [] and log[-1][1]["reason"] == "not_taken"
    assert p._say_from("bob", "text", "n-2") is False and p.kept_notices == []   # a session is there: never kept
