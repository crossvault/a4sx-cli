"""ipc-proxy: when a reply is counted, and which rule decides about one that was held (spec mesh-registry §26.6, §26.8).

A message id counts once: a reply that wasn't handed over isn't counted, so the same message sent again is counted then, also
when it was the last one of its conversation. A held message is checked against the rules as they are at its delivery; where
both cells may write, a marked reply is an ordinary message there as well. The Go proxy has the same cases
(ipcproxy-go/internal/proxy/grants_convs_test.go, internal/mesh/convs_test.go)."""
from __future__ import annotations

import errno
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_grants_p2 import (ATT, IN, IN_N, ME, MESH, OUT, P, PEER_AID, PEER_HEX, PEER_IID, RFROM, RFROM_N, RTO,  # noqa: E402
                                      Clock, FakeLink, _host_sync, clean_store, grants_proxy, ipc, msg, nacks,  # noqa: F401
                                      receive, rules, short_tmp)  # noqa: F401

ASKS, BOTH = OUT | RFROM | RFROM_N, OUT | IN | IN_N


def _deny(flows_file, q):
    flows_file.write_text(json.dumps({"version": 1, "rev": 9, "flows": [], "denies": [
        {"id": "d-1", "from_aid": PEER_AID, "to_aid": q.aid}]}))


def _ready(q, monkeypatch):
    """A harness that takes everything, and no rate limit in the way."""
    q.inbound = ipc.Bucket(1000, 6000)
    monkeypatch.setattr(q, "harness", lambda *_a: {"pid": 1})
    monkeypatch.setattr(q, "ensure_mirror", lambda _n: {"sock": "/nonexistent", "aid": PEER_AID})
    monkeypatch.setattr(q, "drop_mirror", lambda _n: None)
    monkeypatch.setattr(q, "deliver", lambda *_a, **_k: True)


class Hold:
    """An agent host's hold that has room at the first look and is full when the message comes."""
    def refusal(self):
        return None

    def hold(self, *_a, **_k):
        return "rate_limited"


class Update:
    """The update hook: `busy` can't give the hand-over lock, else a boundary holds messages back."""
    def __init__(self, busy):
        self.busy = busy

    def hand_lock(self):
        if self.busy:
            raise BlockingIOError

    def holding(self):
        return True


def _raise(e):
    def f(*_a, **_k):
        raise e
    return f


def _deliver_says(**said):
    def f(*_a, info=None, **_k):
        info.update(said)
        return False
    return f


NOT_HANDED_OVER = {
    "no harness": ("harness", lambda *_a: None),
    "an update holds messages": ("update_hook", Update(False)),
    "an update starts": ("update_hook", Update(True)),
    "the hold filled up": ("host_hold", Hold()),
    "no mirror": ("ensure_mirror", lambda _n: None),
    "a local error": ("ensure_mirror", _raise(PermissionError(errno.EACCES, "Permission denied"))),
    "another error": ("ensure_mirror", _raise(ValueError("x"))),
    "the harness is gone": ("deliver", _deliver_says()),
    "the harness refuses": ("deliver", _deliver_says(nack="denied")),
}


def _frame_in(q, link, fr):
    """As the link's reader hands it over: an error is answered there."""
    q.routes[PEER_AID] = {"name": "bob", "origin": link.peer, "slots": {"s1": {"launch": "x"}}, "link": link}
    q._me = lambda _l: ("I" + "M" * 43, ME)
    link.sent.clear()
    q._one_frame(link, json.dumps(fr).encode())
    return nacks(link)


@pytest.mark.parametrize("before", (0, 19))
@pytest.mark.parametrize("what", NOT_HANDED_OVER)
def test_a_reply_that_was_not_handed_over_is_not_counted(short_tmp, monkeypatch, what, before):
    q, m, _ = grants_proxy(short_tmp, {PEER_HEX: ASKS}, launch=ATT, attended=True)
    _ready(q, monkeypatch)
    link = FakeLink(PEER_IID, PEER_AID, "mbr_bob")
    conv = m.convs.start(P)
    for i in range(before):
        assert _frame_in(q, link, msg(link, conv, True, f"m-{i}")) == []
    name, stub = NOT_HANDED_OVER[what]
    with monkeypatch.context() as mp:
        mp.setattr(q, name, stub, raising=False)
        for _ in range(25):                                       # the sender sends the same message again
            assert "reply_closed" not in _frame_in(q, link, msg(link, conv, True, "m-again"))
    assert _frame_in(q, link, msg(link, conv, True, "m-again")) == []
    for i in range(before + 1, 20):
        assert _frame_in(q, link, msg(link, conv, True, f"m-{i}")) == []
    assert _frame_in(q, link, msg(link, conv, True, "m-21")) == ["reply_closed"]
    assert len(m.convs.accepted[P]) == 20


@pytest.mark.parametrize("how", ("handed over", "uncertain"))
def test_a_reply_the_harness_has_counts_once(short_tmp, monkeypatch, how):
    q, m, _ = grants_proxy(short_tmp, {PEER_HEX: ASKS}, launch=ATT, attended=True)
    _ready(q, monkeypatch)
    if how == "uncertain":
        monkeypatch.setattr(q, "deliver", _deliver_says(uncertain=True))
    link = FakeLink(PEER_IID, PEER_AID, "mbr_bob")
    conv = m.convs.start(P)
    for _ in range(3):
        _frame_in(q, link, msg(link, conv, True, "m-1"))
    assert len(m.convs.accepted[P]) == 1


def test_a_count_taken_back_never_reopens_what_ended_for_another_reason():
    for end in ("the rule is gone", "no rules", "time"):
        clk = Clock()
        c = ipc.MeshConvs(clk)
        conv = c.start(P)
        took = [c.reply_ok(P, conv, consume=True) for _ in range(20)]
        assert all(took) and not c.reply_ok(P, conv, consume=False)
        took[0]()
        assert c.reply_ok(P, conv, consume=False) is True             # open again, for one reply
        if end == "the rule is gone":
            c.end_where(lambda _p: True, lambda _p: True)
        elif end == "no rules":
            c.clear()
        else:
            clk.t += 3600
        took[1]()
        assert not c.reply_ok(P, conv, consume=False), end


def test_a_count_taken_back_leaves_a_newer_conversation_open():
    c = ipc.MeshConvs(Clock())
    old = c.start(P)
    took = [c.reply_ok(P, old, consume=True) for _ in range(20)]
    new = c.start(P)
    took[-1]()
    assert c.start(P) == new != old
    assert c.reply_ok(P, old, consume=True) and not c.reply_ok(P, old, consume=True)


# ---- the held message -------------------------------------------------------------------------------------------------
def _held(q, fr, link, kind=ipc.HostHold):
    h = object.__new__(kind)
    h.p = q
    q._me = lambda _l: ("I" + "M" * 43, ME)
    return h, {"name": "bob", "link": link, "fr": fr}


@pytest.mark.parametrize("kind", (ipc.HostHold, ipc.PersonHold))
@pytest.mark.parametrize("bits,reply,now,want", [
    (BOTH, True, None, None), (BOTH, False, None, None), (ASKS, True, None, None),
    (BOTH, True, OUT, "rules"), (BOTH, True, IN | IN_N, "rules"), (BOTH, False, OUT, "rules"), (ASKS, True, OUT, "rules"),
    (BOTH, True, 0, "rules"), (BOTH, True, ASKS, None), (ASKS, True, BOTH, None),
    (BOTH, True, "deny", "rules"), (BOTH, False, "deny", "rules"), (ASKS, True, "deny", "rules"),
    (BOTH, True, "no list", "other"),
])
def test_the_rules_at_delivery_decide_about_a_held_message(short_tmp, kind, bits, reply, now, want):
    q, m, flows_file = grants_proxy(short_tmp, {PEER_HEX: bits}, launch=ATT, attended=True)
    link = FakeLink(PEER_IID, PEER_AID, "mbr_bob")
    fr = msg(link, m.convs.start(P), reply)
    assert receive(q, link, dict(fr)) == ["offline"]                 # every check passed (no harness here)
    h, held = _held(q, fr, link, kind)
    if now == "deny":
        _deny(flows_file, q)
    elif now == "no list":
        m.lists[MESH] = dict(m.lists[MESH], exp=1)           # it ran out
    elif now is not None:
        m.rules = ipc.mesh_rules_ok(rules({PEER_HEX: now} if now else {}, attended=True), ME)
    assert h._not_allowed_now(held) == want
    if want is not None:
        assert h._refused(want) == ("refused_rules" if (kind, want) == (ipc.PersonHold, "rules") else "refused")


# ---- the sentence about an older cell -----------------------------------------------------------------------------------
ANSWERS, CONV = IN | IN_N | RTO, "C" * 26
OLDER = "after the next message from there. The other cell may need a newer a4sx.\n[a4sx msg "


def _use_up(q, m):
    while m.convs.reply_conv(P, consume=True):
        pass


@pytest.mark.parametrize("what,steps,older", [
    ("nothing came", (), False),
    ("no conv", ("bare",), True),
    ("conv null", ("null",), True),
    ("a conv, used up", ("conv", "used up"), False),
    ("a conv, an hour ago", ("conv", "hour"), False),
    ("a conv after none", ("bare", "conv", "used up"), False),
    ("none after a conv", ("conv", "bare", "used up"), True),
    ("a marked message after none", ("both ways", "bare", "marked", "answers only"), False),
    ("a conv that isn't one", ("not a conv",), False),
    ("another cell's", ("another cell",), False),
    ("refused when it came", ("no right", "bare", "answers only"), False),
    ("a day ago", ("bare", "day"), False),
    ("an hour ago", ("bare", "hour", "sweep"), True),
    ("the rule was gone meanwhile", ("bare", "rule gone"), False),
    ("no rules meanwhile", ("bare", "no rules"), False),
])
def test_a_refused_answer_names_an_older_cell_only_when_its_last_message_had_no_conv(short_tmp, monkeypatch, what, steps,
                                                                                      older):
    q, m, _ = grants_proxy(short_tmp, {PEER_HEX: ANSWERS}, launch=ATT, attended=True)
    clk = m.convs.clock = Clock()
    said = []
    monkeypatch.setattr(q, "_say_from", lambda _t, text, _n: said.append(text) or True)
    monkeypatch.setattr(q, "harness", lambda *_a: {"pid": 1})   # a message is noted only when a session could take it
    monkeypatch.setattr(q, "ensure_mirror", lambda _n: None)
    link = FakeLink(PEER_IID, PEER_AID, "mbr_bob")
    q.routes[PEER_AID] = {"name": "bob", "origin": link.peer, "slots": {"s1": {"launch": "x"}}, "link": link}

    def now(bits):
        m.rules = ipc.mesh_rules_ok(rules({PEER_HEX: bits}, attended=True), ME)

    def came(i, **fields):
        receive(q, link, {**msg(link, mid=f"m-{i}"), **fields})
    for i, step in enumerate(steps):
        {"bare": lambda i=i: came(i), "null": lambda i=i: came(i, conv=None), "conv": lambda i=i: came(i, conv=CONV),
         "marked": lambda i=i: came(i, conv=CONV, reply=True), "not a conv": lambda i=i: came(i, conv="?"),
         "both ways": lambda: now(BOTH), "answers only": lambda: now(ANSWERS), "no right": lambda: now(RTO),
         "used up": lambda: _use_up(q, m), "another cell": lambda: m.convs.heard((P[0], "ins_" + "3" * 32), None),
         "hour": lambda: setattr(clk, "t", clk.t + 3600), "day": lambda: setattr(clk, "t", clk.t + 86400),
         "sweep": m.convs.sweep, "rule gone": lambda: m.convs.end_where(lambda _p: True, lambda _p: True),
         "no rules": m.convs.clear}[step]()
    q._send_out("bob", "an answer", "out-1")
    assert len(said) == 1 and "it can only go as a reply" in said[0]
    assert (OLDER in said[0]) is older and said[0].count("newer a4sx") == int(older)


def test_the_other_refusals_never_name_an_older_cell(short_tmp, monkeypatch):
    q, m, _ = grants_proxy(short_tmp, {PEER_HEX: IN | IN_N}, launch=ATT, attended=True)
    said = []
    monkeypatch.setattr(q, "_say_from", lambda _t, text, _n: said.append(text) or True)
    monkeypatch.setattr(q, "harness", lambda *_a: {"pid": 1})   # a message is noted only when a session could take it
    monkeypatch.setattr(q, "ensure_mirror", lambda _n: None)
    link = FakeLink(PEER_IID, PEER_AID, "mbr_bob")
    receive(q, link, msg(link))
    q._send_out("bob", "a message", "out-1")
    assert m.convs.is_bare(P) and len(said) == 1 and "access rules don't let" in said[0] and "newer" not in said[0]


def test_what_is_kept_about_older_cells_is_bounded(monkeypatch):
    clk = Clock()
    c = ipc.MeshConvs(clk)
    monkeypatch.setattr(ipc.MeshConvs, "CONV_MAX", 3)
    peers = [(P[0], f"ins_{i:032x}") for i in range(4)]
    for p in [*peers[:3], peers[0], peers[3]]:                    # the first one again: heard last but one
        clk.t += 1
        c.heard(p, None)
    assert [c.is_bare(p) for p in peers] == [True, False, True, True]
    clk.t += 86400
    c.sweep()
    assert not c.bare
