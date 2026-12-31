"""ipc-proxy: a queued reply that the receiver refuses once and then takes counts once at both ends, all the way: the
sender's queue and drain, the receiver's limits, and its answer back. The Go proxy has the same case
(ipcproxy-go/internal/proxy/reply_resend_unix_test.go)."""
from __future__ import annotations

import json
import pathlib
import sys
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_grants_p2 import (ATT, IN, IN_N, ME, P, PEER_AID, PEER_HEX, PEER_IID, RTO, FakeLink,  # noqa: E402
                                      clean_store, grants_proxy, ipc, short_tmp)  # noqa: F401
from test_ipc_proxy_reply_count import ASKS, _ready  # noqa: E402

ANSWERS, CONV, MY_AID = IN | IN_N | RTO, "C" * 26, "I" + "M" * 43
SWAP = {PEER_AID: MY_AID, MY_AID: PEER_AID, PEER_IID: ME, ME: PEER_IID, "bob": "erin", "erin": "bob"}


def _swapped(x):
    """Both test cells are «erin» talking to «bob», so each one's names are swapped on the way to the other."""
    if isinstance(x, dict):
        return {k: _swapped(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_swapped(v) for v in x]
    return SWAP.get(x, x) if isinstance(x, str) else x


class Wire(FakeLink):
    """What a cell sends here is handled by the cell at the other end at once."""
    def __init__(self):
        super().__init__(PEER_IID, PEER_AID, "mbr_bob")
        self.other = None

    def send(self, fr):
        super().send(json.loads(json.dumps(fr)))
        q, link = self.other
        q._one_frame(link, json.dumps(_swapped(fr)).encode())
        return True


def _cell(tmp, bits):
    tmp.mkdir()
    q, m, _ = grants_proxy(tmp, {PEER_HEX: bits}, launch=ATT, attended=True)
    link = Wire()
    q._me = lambda _l: (MY_AID, ME)
    m.gate = lambda _l: None
    q.links[link.peer] = link
    q.routes[PEER_AID] = {"name": "bob", "origin": link.peer, "slots": {"s1": {"launch": "x", "seq": 1, "epoch": 1}},
                          "link": link, "caps": frozenset({"rcpt", "ttl", "dup_rcpt"})}
    q.harness_present = True
    return q, m, link


REFUSED_BY = {"the limit of the link": "rate_limited", "the limit of all links": "rate_limited", "not ready": "offline"}


@pytest.mark.parametrize("before", (0, 17))   # with 17 the three below are the last ones of the conversation
@pytest.mark.parametrize("what", REFUSED_BY)
def test_a_queued_reply_refused_once_counts_once(short_tmp, monkeypatch, what, before):  # noqa: F811
    a, am, to_b = _cell(short_tmp / "a", ANSWERS)
    b, bm, to_a = _cell(short_tmp / "b", ASKS)
    clock = types.SimpleNamespace(t=ipc.time.monotonic())
    monkeypatch.setattr(ipc.time, "monotonic", lambda: clock.t)
    _ready(b, monkeypatch)
    got, limited = [], []
    monkeypatch.setattr(b, "deliver", lambda *args, **_k: got.append(args[4]) or True)
    event = b.event
    monkeypatch.setattr(b, "event", lambda ev, **kw: limited.append(ev) if ev == "rate_limited_total" else event(ev, **kw))
    monkeypatch.setattr(ipc, "ulid", lambda: CONV)
    assert bm.convs.start(P) == CONV
    am.convs.seen(P, CONV)
    for _ in range(before):
        assert am.convs.reply_conv(P, consume=True) and bm.convs.reply_ok(P, CONV, consume=True)

    def refuses(link, fr):
        """The other end of a's link: b, which refuses M1 the first time."""
        if json.loads(fr)["msg_id"] != "M1" or refused:
            return type(b)._one_frame(b, link, fr)
        refused.append(1)
        with monkeypatch.context() as mp:
            if what == "the limit of the link":
                mp.setattr(link, "take", lambda: False)
            elif what == "the limit of all links":
                mp.setattr(b, "inbound", ipc.Bucket(0, 0))
            else:
                mp.setattr(b, "harness", lambda *_a: None)
            type(b)._one_frame(b, link, fr)
    refused = []
    to_b.other, to_a.other = (types.SimpleNamespace(_one_frame=refuses), to_a), (a, to_b)

    for mid in ("M0", "M1", "M2"):
        assert a.queue_offline("bob", PEER_AID, "hello", mid)
    a.drain_queue("bob")
    assert [i["mid"] for i in a.queues["bob"]] == ["M1", "M2"]
    for _ in range(50):
        clock.t += 1
        a.drain_queue("bob")

    msgs = [f for f in to_b.sent if f["op"] == "msg"]
    assert [(f["msg_id"], f["conv"], f["reply"]) for f in msgs] == [(mid, CONV, True) for mid in ("M0", "M1", "M1", "M2")]
    assert [(f["msg_id"], f["reason"]) for f in to_a.sent if f["op"] == "nack"] == [("M1", REFUSED_BY[what])]
    assert got == ["M0", "M1", "M2"] and not a.queues.get("bob")
    assert limited == ["rate_limited_total"] * (what == "the limit of all links")
    assert not [r for r in a.deliveries if r["status"] in ("refused", "dropped", "expired", "lost")]
    assert len(am.convs.answered[P]) == len(bm.convs.accepted[P]) == before + 3
    more = 0
    while am.convs.reply_conv(P, consume=True):
        more += 1
    assert more == 17 - before
    assert bool(bm.convs.reply_ok(P, CONV, consume=False)) is (before == 0)
