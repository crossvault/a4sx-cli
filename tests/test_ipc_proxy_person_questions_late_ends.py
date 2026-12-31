"""§34.21.6: a device that was away when a question ended hears how it ended with its next `hello`: only what it had been sent, once."""
from __future__ import annotations

import json

import pytest

from tests.test_ipc_proxy_human_chat_c1 import DEV, HIID, MESH, NOW, P, cell, inbox, ipc  # noqa: F401
from tests.test_ipc_proxy_person_questions_answer import NO, V, YES3, an, give  # noqa: F401
from tests.test_ipc_proxy_person_questions_mode import qc  # noqa: F401
from tests.test_ipc_proxy_person_questions_send import ac, ack, got, hello  # noqa: F401

LONG = ipc.HC_WITHDRAWN_TTL_S + 60


def shown(c, *names):
    """These devices have the open question and said so."""
    hello(c, *names)
    c.hs.tick()
    for n in names:
        ack(c, n, got(c, n)[0][0]["msg_id"])


def away(c, *names):
    c.fm.online = set(DEV.values()) - {DEV[n] for n in names}


def back(c, *names):
    """All of them are there again, long after the end's own copies were given up, and say `hello`."""
    c.go(LONG)
    c.fm.online = set(DEV.values())
    c.fm.frames.clear()
    c.go(LONG)
    assert not c.fm.frames                                       # without a `hello` nothing comes
    hello(c, *names)
    c.hs.tick()


def told(c, name):
    return [raw.decode() for _f, raw in inbox(c, name)]


def ended_away(c):
    shown(c, "f1", "f2")
    away(c, "f2")
    give(c, YES3)
    c.go(5)


def test_a_device_that_was_away_longer_hears_the_end_with_its_hello(an):
    ended_away(an)
    back(an, "f2")
    assert told(an, "f2") == [V["ends"][0]["body_jcs"]]


@pytest.mark.parametrize("how", ["expired", "cancelled"])
def test_every_kind_of_end(an, how):
    shown(an, "f2")
    away(an, "f2")
    an.hs.finish(an.q, how)
    back(an, "f2")
    (b,) = map(json.loads, told(an, "f2"))
    assert (b["t"], b["hold_id"], b["outcome"]) == ("withdrawn", an.q["id"], how)


def test_a_device_that_got_it_and_never_said_that_it_shows_it(an):
    hello(an, "f2")
    an.hs.tick()
    assert len(got(an, "f2")) == 1
    give(an, YES3)
    back(an, "f2")
    assert told(an, "f2") == [V["ends"][0]["body_jcs"]]


def test_when_nobody_knows_whether_it_got_it_it_hears_the_end(an, monkeypatch):
    hello(an, "f2")
    real = an.hs.post
    monkeypatch.setattr(an.hs, "post", lambda iid, frames, **kw: {(f["msg_id"], f["rcpt_dev"]): "unknown" for f in frames})
    an.hs.tick()
    monkeypatch.setattr(an.hs, "post", real)
    give(an, YES3)
    back(an, "f2")
    assert told(an, "f2") == [V["ends"][0]["body_jcs"]]


@pytest.mark.parametrize("never", ["no hello before", "it was offline"])
def test_a_device_that_never_got_the_question_hears_nothing_of_it(an, never):
    if never == "it was offline":
        hello(an, "f2")
        away(an, "f2")
    shown(an, "f1")
    give(an, YES3)
    back(an, "f1", "f2")
    assert told(an, "f1") and not told(an, "f2")


def test_once_however_often_it_says_hello(an):
    ended_away(an)
    back(an, "f2", "f2", "f2")
    assert len(told(an, "f2")) == 1
    for _ in range(3):
        hello(an, "f2")
        an.go(300)
    assert not told(an, "f2")


def test_hellos_on_an_unbroken_connection_bring_one_more_copy_at_most(an):
    shown(an, "f2")
    give(an, YES3)
    an.go(5)
    assert len(told(an, "f2")) == 1
    n = 0
    for _ in range(10):
        hello(an, "f2")
        an.go(10)
        n += len(told(an, "f2"))
    assert n == 1


def test_what_didnt_arrive_comes_with_the_hello_after_it(an):
    ended_away(an)
    an.go(LONG)
    hello(an, "f2")                                              # and it is gone again
    an.go(LONG)
    back(an, "f2")
    assert len(told(an, "f2")) == 1


def test_no_sooner_than_the_end_itself(an):
    shown(an, "f1", "f2")
    give(an, YES3)
    with an.hs.qlock:
        an.hs.replies = [a for a in an.hs.replies if a["what"] != "withdrawn"]
    hello(an, "f2")
    an.go(4)
    assert not told(an, "f2")
    an.go(1)
    assert len(told(an, "f2")) == 1


def test_not_twice_while_the_ends_own_copy_is_on_its_way(an):
    ended_away(an)
    an.fm.online = set(DEV.values())
    hello(an, "f2")
    an.go(300)
    assert len(told(an, "f2")) == 1


@pytest.mark.parametrize("what", ["removed", "doesn't count here", "paused", "no You cell", "another You cell", "asks went", "another pin",
                                  "the pin isn't confirmed"])
def test_nobody_else_hears_it(an, monkeypatch, what):
    ended_away(an)
    if what in ("removed", "doesn't count here"):
        ch = an.hs.gate(HIID)
        f2 = DEV["f2"]
        new = {**ch, "live": {d: r for d, r in ch["live"].items() if d != f2}} if what == "removed" else {**ch, "inert": {f2}}
        monkeypatch.setattr(an.hs, "gate", lambda iid: new)
    an.go(LONG)
    an.fm.online = set(DEV.values())
    an.fm.frames.clear()
    if what == "paused":
        an.fm.lists[MESH]["entries"] = [{"kind": "instance", "id": HIID, "at": NOW}]
    elif what == "no You cell":
        an.fm.humans = {}
    elif what == "another You cell":
        an.fm.humans = {"ins_" + "9" * 32: {**an.fm.humans[HIID], "instance_id": "ins_" + "9" * 32}}
    elif what == "asks went":
        an.fm.asks_accepted = False
    elif what == "another pin":
        an.hs.ended[an.q["id"]]["pin_id"] = "another"
    elif what == "the pin isn't confirmed":
        an.hs.pins().hold = True
    an.hs.on_hello(DEV["f2"], True)
    an.hs.tick()
    an.go(60)
    assert not an.fm.frames


def test_switched_off_while_it_was_on_its_way(an):
    ended_away(an)
    an.go(LONG)
    hello(an, "f2")
    assert [a["what"] for a in an.hs.replies] == ["withdrawn"]
    an.fm.asks_accepted, an.fm.online = False, set(DEV.values())
    an.fm.frames.clear()
    an.go(60)
    assert not an.fm.frames and not an.hs.replies


def test_a_hello_that_shows_no_questions_brings_nothing(an):
    ended_away(an)
    an.go(LONG)
    an.fm.online = set(DEV.values())
    an.fm.frames.clear()
    hello(an, "f2", kinds=())
    an.go(60)
    assert not told(an, "f2")


def test_many_ends_leave_room_for_an_answers_result_and_all_arrive(an):
    ended_away(an)
    one, n = an.hs.ended[an.q["id"]], ipc.HC_QUESTION_ENDED_KEEP
    an.hs.ended.clear()
    for i in range(n):
        an.hs.ended[f"h_{i}"] = {**one, "id": f"h_{i}", "body": json.dumps({**json.loads(one["body"]), "hold_id": f"h_{i}"}).encode(), "reached": {DEV["f2"]}}
    an.go(LONG)
    an.fm.online = set(DEV.values())
    an.fm.frames.clear()
    an.hs.reply(DEV["f1"], "decision_result", V["answers"][0]["result_jcs"].encode())
    hello(an, "f2")
    assert an.hs.replies[0]["what"] == "decision_result" and len(an.hs.replies) == ipc.HC_QUESTION_REPLIES_MAX // 2
    ids = []
    for _ in range(4):
        for _ in range(4):
            an.hs.tick()
            some = [json.loads(b)["hold_id"] for b in told(an, "f2")]
            assert len(some) <= ipc.HC_QUESTION_LATE_AT_ONCE
            ids += some
            an.go(0)
            assert not told(an, "f2")
            an.clock[0] += 5
            an.boot[0] += 5000
        hello(an, "f2")
    assert ids == [f"h_{i}" for i in reversed(range(n))]


def test_after_a_restart_nothing_is_known_and_nothing_is_sent(an):
    ended_away(an)
    an.hs.ended.clear()
    an.hs.replies.clear()
    back(an, "f2")
    assert not an.fm.frames
