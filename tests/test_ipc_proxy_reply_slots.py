"""ipc-proxy: a message that isn't handed over uses up nothing its sender needs to send it again (flows with replies only;
for conversations under access rules see test_ipc_proxy_reply_count.py). The Go proxy has the same cases
(ipcproxy-go/internal/proxy/reply_slots_unix_test.go)."""
from __future__ import annotations

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_grants_p2 import (ATT, PEER_AID, PEER_HEX, PEER_IID, FakeLink, clean_store,  # noqa: E402, F401
                                      grants_proxy, ipc, msg, short_tmp)  # noqa: F401
from test_ipc_proxy_reply_count import ASKS, NOT_HANDED_OVER, _frame_in, _ready  # noqa: E402


@pytest.fixture
def pair(short_tmp, monkeypatch):  # noqa: F811
    """This cell may write to bob; bob may only answer, 3 times per message of this cell."""
    q, _m, _ = grants_proxy(short_tmp, {PEER_HEX: ASKS}, launch=ATT, attended=True)
    _ready(q, monkeypatch)
    q.got = []
    monkeypatch.setattr(q, "deliver", lambda *a, **_k: q.got.append(a[4]) or True)
    q.grants_mesh = lambda _aid: None
    q.rule = "reply"
    q.flow = lambda src, _dst: q.rule if src == "bob" else "direct"
    q.reply_cap, q.synced = 3, []
    q.request_sync = lambda: q.synced.append(1)
    q.open_window(q.agent, "bob")
    q.left = lambda: (q.windows.get((q.agent, "bob")) or {"left": 0})["left"]
    return q, FakeLink(PEER_IID, PEER_AID, "mbr_bob")


@pytest.mark.parametrize("before", (0, 2))
@pytest.mark.parametrize("what", NOT_HANDED_OVER)
def test_a_reply_that_was_not_handed_over_keeps_its_slot(pair, monkeypatch, what, before):
    q, link = pair
    for i in range(before):
        assert _frame_in(q, link, msg(link, mid=f"m-{i}")) == []
    name, stub = NOT_HANDED_OVER[what]
    with monkeypatch.context() as mp:
        mp.setattr(q, name, stub, raising=False)
        for _ in range(25):   # the sender sends the same message again
            assert len(_frame_in(q, link, msg(link, mid="m-again"))) == 1
            assert q.left() == 3 - before
    for i in range(before, 3):
        assert _frame_in(q, link, msg(link, mid="m-again" if i == before else f"m-{i}")) == []
    assert _frame_in(q, link, msg(link, mid="m-4")) == ["denied"]
    assert len(q.got) == 3 and q.got.count("m-again") == 1


@pytest.mark.parametrize("what", ("no harness", "an update holds messages"))
def test_not_ready_takes_nothing_of_the_shared_limit_but_the_links_own_limit_holds(pair, monkeypatch, what):
    q, link = pair
    q.inbound = ipc.Bucket(3, 0)
    name, stub = NOT_HANDED_OVER[what]
    own = ipc.Bucket(10, 0)
    link.take = own.take   # the real limit of one link, without a refill
    with monkeypatch.context() as mp:
        mp.setattr(q, name, stub, raising=False)
        said = [_frame_in(q, link, msg(link, mid="m-1")) for _ in range(40)]
    assert said == [["offline"]] * 10 + [["rate_limited"]] * 30   # a flood ends at the link's own limit
    assert q.inbound.tokens == 3 and q.left() == 3
    link.take = lambda: True
    assert _frame_in(q, link, msg(link, mid="m-1")) == [] and q.got == ["m-1"]


def test_a_later_failure_does_cost_the_shared_limit(pair, monkeypatch):
    q, link = pair
    q.inbound = ipc.Bucket(3, 0)
    monkeypatch.setattr(q, "ensure_mirror", lambda _n: None)
    assert [_frame_in(q, link, msg(link)) for _ in range(4)] == [["offline"]] * 3 + [["rate_limited"]]
    assert q.left() == 3


@pytest.mark.parametrize("cap", (1, 3))
@pytest.mark.parametrize("meanwhile", ("nothing", "tidied away", "renewed", "its time is over", "the rule went",
                                       "the rule went and came back",
                                       "tidied, then the rule went and came back"))
def test_a_slot_goes_back_only_into_the_same_open_window(pair, meanwhile, cap):
    q, _link = pair
    q.reply_cap = cap
    q.open_window(q.agent, "bob")
    key = (q.agent, "bob")
    back = q.use_window("bob", q.agent)
    want = cap
    if meanwhile.startswith("tidied"):   # as the main loop does: one that has no slot left stays, its slot is out
        q.tidy_windows()
    if meanwhile == "tidied away":
        pass
    elif meanwhile == "renewed":
        q.open_window(q.agent, "bob")
        q.use_window("bob", q.agent)
        want = cap - 1
    elif meanwhile == "its time is over":
        q.windows[key]["until"] = 0.0
        want = cap - 1
    elif "the rule went" in meanwhile:
        q.rule, q._live_keys, q._flows_rev = None, None, -1
        q.check_flows()
        assert key not in q.windows
        if meanwhile.endswith("back"):
            q.rule = "reply"
        want = 0
    back()
    back()   # once only
    assert q.left() == want
    assert q.window_open(q.agent, "bob") is (want > 0 and meanwhile != "its time is over")
