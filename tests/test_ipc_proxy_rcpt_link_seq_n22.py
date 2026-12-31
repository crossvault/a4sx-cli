"""N-22: a receipt's `sent_seq` counts only on the link it was queued on.

replay_rcpt_for (#2434) sent the latest receipt again over a new link and moved `sent_on` to it, but kept the
`sent_seq` from the old link. rcpt_acked then compared the new link's `acked_seq` with a number from another link's
queue: an unrelated ping answered on the new link made the receipt count as arrived (never replayed: lost), or an old
large number made it never count (replayed on every reconnect).
"""
from __future__ import annotations

import time

from tests.test_ipc_proxy_delivery_2130 import _stub, ipc  # noqa: F401
from tests.test_ipc_proxy_warming_backoff import _link, _rcpts

PEER = "ins_" + "a" * 32


def test_a_receipt_replayed_for_a_duplicate_is_numbered_on_the_new_link(tmp_path):
    p, _said = _stub(tmp_path)
    l1 = _link(PEER)
    ent = {"mid": "M0", "link": l1, "name": "alice", "t": time.monotonic(), "said": set()}
    p.native_in["n0"] = ent
    p.send_rcpt(ent, "inbox")                       # seq N on link 1, never acked there
    n = ent["sent_seq"]
    assert n == 1 and not ipc.rcpt_acked(ent)
    l1.alive = False                                # link 1 drops
    l2 = _link(PEER)                                # link 2: its own queue numbering from 0
    l2.send_t({"t": "ping"})                        # unrelated frames, queued before the replayed receipt
    l2.send_t({"t": "ping"})
    assert p.replay_rcpt_for(l2, "M0") is True      # the sender's duplicate: the receipt goes again on link 2
    assert _rcpts(l2) == ["M0"]
    l2.pong_acked()
    l2.pong_acked()                                 # acked_seq 2 >= N, but only for the pings before the receipt
    assert l2.acked_seq >= n
    assert not ipc.rcpt_acked(ent)                  # not known to have arrived on link 2
    l2.alive = False
    l3 = _link(PEER)
    assert p.replay_rcpts(l3) == 1 and _rcpts(l3) == ["M0"]   # so the next link replays it


def test_a_seq_from_another_link_never_counts():
    l1, l2 = _link(PEER), _link(PEER)
    l2.acked_seq = 5
    assert not ipc.rcpt_acked({"sent_on": l2, "sent_seq": 1, "seq_on": l1})
    assert not ipc.rcpt_acked({"sent_on": l2, "sent_seq": 1})            # no link recorded with the number
    assert ipc.rcpt_acked({"sent_on": l2, "sent_seq": 1, "seq_on": l2})


def test_an_acked_replay_on_the_new_link_is_not_replayed_again(tmp_path):
    p, _said = _stub(tmp_path)
    l1 = _link(PEER)
    for i in range(20):                             # link 1 numbered far ahead of link 2
        l1.send_t({"t": "msg", "m": {"op": "x"}})
    ent = {"mid": "M0", "link": l1, "name": "alice", "t": time.monotonic(), "said": set()}
    p.native_in["n0"] = ent
    p.send_rcpt(ent, "inbox")
    l1.alive = False
    l2 = _link(PEER)
    assert p.replay_rcpt_for(l2, "M0") is True
    l2.send_t({"t": "ping"})                        # a ping after the replayed receipt, answered: it arrived
    l2.pong_acked()
    assert ipc.rcpt_acked(ent)
    l2.alive = False
    assert p.replay_rcpts(_link(PEER)) == 0
