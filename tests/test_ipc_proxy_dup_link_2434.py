"""#2434: a message drained onto a link that the duplicate-link rule then closes is not lost.

The reconnect race (#2335's c11 failure; possible before it too): both ends dial, both links come up, the
duplicate rule closes one. A message that went out on the closed one, unconfirmed, while the pair is still connected
over the other link is sent again over that one (first in its queue, nothing said). The receiver drops a copy it
already has and answers it with its latest receipt, so the resend is confirmed either way. With no other live link
it is "lost with the link" as before (#2130).
"""
from __future__ import annotations

import time

import pytest

from tests.test_ipc_proxy_delivery_2130 import FakeLink, ipc  # noqa: F401
from tests.test_ipc_proxy_delivery_queue import _qstub

AID = "I" + "b" * 43
PEER = "ins_" + "b" * 32


def _sent_on(p, l1, mid="M0", caps=("rcpt", "ttl", "duprcpt"), exp_s=600):
    p.by_name["bob"] = AID
    p.routes[AID] = {"name": "bob", "caps": frozenset(caps), "link": l1, "slots": {}, "origin": PEER}
    p._keep_copy(mid, "bob", AID, "hello bob", int(time.time() * 1000) + exp_s * 1000)
    p.track_sent(mid, "bob", l1, True)


def _lost_said(said):
    return [t for _n, t in said if "the connection to bob dropped before bob confirmed" in t]


def test_a_message_on_a_closed_duplicate_link_goes_again_over_the_live_one(tmp_path):
    p, said = _qstub(tmp_path)
    l1, l2 = FakeLink(PEER), FakeLink(PEER)
    p.links[PEER] = l2                                   # the surviving link of the race
    _sent_on(p, l1)
    l1.alive = False
    p.sweep_link(l1)                                     # the duplicate rule closed l1
    assert [q["mid"] for q in p.queues["bob"]] == ["M0"]                          # first in its queue again
    assert _lost_said(said) == [] and said == []                                  # nothing said
    assert not [r for r in p.deliveries if r["msg_id"] == "M0" and r.get("status") == "lost"]
    assert "M0" not in (getattr(p, "swept", None) or {})                          # a late receipt is no "correction"


@pytest.mark.parametrize("caps, again", [(("rcpt", "ttl", "duprcpt"), True), (("rcpt", "ttl"), False)])
def test_it_goes_again_too_before_the_peer_announced_itself_on_the_live_link(tmp_path, caps, again):
    """The closed link takes its route with it, and the announcement on the link that stays comes a moment later: what
    the peer said on the closed link still counts, for the same instance."""
    p, said = _qstub(tmp_path)
    l1, l2 = FakeLink(PEER), FakeLink(PEER)
    p.links[PEER] = l2
    _sent_on(p, l1, caps=caps)
    l1.alive = False
    p.request_sync = lambda: None
    p._link_gone(l1)
    assert AID not in p.routes and "bob" not in p.by_name
    assert [q["mid"] for q in p.queues.get("bob", ())] == (["M0"] if again else [])
    assert len(_lost_said(said)) == (0 if again else 1)


def test_a_peer_that_does_not_answer_duplicates_gets_lost_as_before(tmp_path):
    """#2434 review: an older peer (no `duprcpt` in its announcement) drops a resend silently; the sender would hear
    "expired … not delivered" much later. So no resend: the honest "may not have arrived" at once, as before."""
    p, said = _qstub(tmp_path)
    l1, l2 = FakeLink(PEER), FakeLink(PEER)
    p.links[PEER] = l2
    _sent_on(p, l1, caps=("rcpt", "ttl"))
    l1.alive = False
    p.sweep_link(l1)
    assert len(_lost_said(said)) == 1 and not p.queues.get("bob")
    assert ipc.DUP_RCPT_CAP not in ipc.PROXY_CAPS                              # never in the list the Go proxy announces


def test_a_message_the_drain_waits_for_goes_back_to_that_drain(tmp_path):
    """#2434 review: a drained message lost in the race is handed back to its drain (which holds the item) at once:
    not queued twice, and the drain doesn't wait out DELIVERY_DRAIN_ACK_S first."""
    import threading
    p, said = _qstub(tmp_path)
    l1, l2 = FakeLink(PEER), FakeLink(PEER)
    p.links[PEER] = l2
    _sent_on(p, l1)
    p.sent_copy["M0"]["sent_ms"] -= 2_000_000                                  # sent 2000 s ago (review N10)
    slot = p.drain_waits["M0"] = [threading.Event(), None]
    l1.alive = False
    p.sweep_link(l1)
    assert slot[0].is_set() and slot[1] == "requeue_race"
    assert not p.queues.get("bob") and "M0" not in p.sent_copy and said == []   # the drain re-queues it, once
    assert abs(p.race_sent["M0"] - (time.time() * 1000 - 2_000_000)) < 5000     # its cap counts from the send


def test_a_race_resend_never_outlives_the_receivers_memory_of_the_first_copy(tmp_path):
    """#2434 review BLOCK: a mesh time limit can be a day; the receiver remembers an id an hour (DEDUP_WINDOW_S). The
    resend is kept at most RACE_REQUEUE_MAX_S, and if it runs out the sender hears "may not have arrived", never
    "expired"; so it is never delivered twice."""
    assert ipc.RACE_REQUEUE_MAX_S < ipc.DEDUP_WINDOW_S and ipc.RACE_REQUEUE_MAX_S < ipc.RCPT_KEEP_S
    p, said = _qstub(tmp_path)
    l1, l2 = FakeLink(PEER), FakeLink(PEER)
    p.links[PEER] = l2
    _sent_on(p, l1, exp_s=86_400)                                             # a day's time limit
    l1.alive = False
    p.sweep_link(l1)
    item = p.queues["bob"][0]
    assert item.get("race") is True
    assert item["exp"] <= int(time.time() * 1000) + ipc.RACE_REQUEUE_MAX_S * 1000 + 1000
    item["exp"] = 0                                                           # it ran out
    p.queue_tick()
    assert len(_lost_said(said)) == 1 and not [t for _n, t in said if "expired" in t.lower()]
    assert "M0" in (getattr(p, "swept", None) or {})                          # a later receipt still corrects it


def test_with_no_other_live_link_it_is_lost_with_the_link_as_before(tmp_path, monkeypatch):
    monkeypatch.setenv("A4SX_RESEND_UNCONFIRMED", "0")
    p, said = _qstub(tmp_path)
    l1 = FakeLink(PEER)
    _sent_on(p, l1)
    l1.alive = False
    p.sweep_link(l1)                                     # the only link: the peer is gone
    assert len(_lost_said(said)) == 1 and not p.queues.get("bob")
    dead = FakeLink(PEER)
    dead.alive = False
    p2, said2 = _qstub(tmp_path / "x")
    p2.links[PEER] = dead                                # a "current" link that is dead too: no resend
    _sent_on(p2, l1)
    p2.sweep_link(l1)
    assert len(_lost_said(said2)) == 1 and not p2.queues.get("bob")


def test_without_a_kept_copy_it_is_lost_as_before(tmp_path):
    p, said = _qstub(tmp_path)
    l1, l2 = FakeLink(PEER), FakeLink(PEER)
    p.links[PEER] = l2
    p.by_name["bob"] = AID
    p.routes[AID] = {"name": "bob", "caps": frozenset({"rcpt", "ttl", "duprcpt"}), "link": l1, "slots": {},
                     "origin": PEER}
    p.track_sent("M0", "bob", l1, True)                  # no copy kept (too many in flight): can't go again
    l1.alive = False
    p.sweep_link(l1)
    assert len(_lost_said(said)) == 1 and not p.queues.get("bob")


def test_the_receiver_answers_a_duplicate_with_its_latest_receipt(tmp_path):
    p, _said = _qstub(tmp_path)
    old, new = FakeLink(PEER), FakeLink(PEER)
    old.alive = False
    p.native_in["n1"] = {"mid": "M0", "link": old, "name": "bob", "t": time.monotonic(), "said": {"inbox"},
                         "last": ("inbox", None)}
    assert p.replay_rcpt_for(new, "M0") is True
    assert new.sent[-1] == {"v": ipc.V, "op": "rcpt", "msg_id": "M0", "status": "inbox"}
    assert p.replay_rcpt_for(FakeLink("ins_" + "c" * 32), "M0") is False         # another peer: never
    assert p.replay_rcpt_for(new, "M9") is False                                   # unknown: nothing
    p.native_in["n2"] = {"mid": "M1", "link": old, "name": "bob", "t": time.monotonic(), "said": set()}
    assert p.replay_rcpt_for(new, "M1") is False                                   # nothing said yet: nothing


# ---- the second mode: the sender's own policy check during the swap --------------------------------------------
import types as _types  # noqa: E402

from tests.test_ipc_proxy_mesh import nodes, reg  # noqa: E402,F401  (fixtures)


def _mlink(peer, aud, alive=True, mbr=None):
    return _types.SimpleNamespace(peer=peer, alive=alive, mesh_link=True,
                                  info={"aud": aud, "sub": peer, **({"mbr": mbr} if mbr else {})})


def test_the_policy_check_uses_the_surviving_link_while_the_route_still_names_the_closed_one(nodes, reg):
    """#2434 (second mode): a queue drain in the millisecond the duplicate rule closes the link the route still names
    was refused at the sender ("not allowed by your flow policy"). The check now uses the live link to the SAME peer
    (instance), from that link's own verified token; nothing else stands in for it."""
    a = nodes("alice", listen=False, start=False)
    a.traffic_policy = lambda: "open"
    dead = _mlink(PEER, a.mesh_id, alive=False)
    route = {"link": dead}
    a.host.links = {}
    assert a.policy_covers(AID, route) is False                               # no other link: refused, as before
    a.host.links = {PEER: _mlink(PEER, a.mesh_id)}
    assert a.policy_covers(AID, route) is True                                # the surviving link of the race
    a.host.links = {PEER: _mlink(PEER, "msh_" + "9" * 32)}
    assert a.policy_covers(AID, route) is False                               # its token says another mesh: no
    a.host.links = {PEER: _mlink(PEER, a.mesh_id, alive=False)}
    assert a.policy_covers(AID, route) is False                               # dead too: no
    a.host.links = {"ins_" + "c" * 32: _mlink("ins_" + "c" * 32, a.mesh_id)}
    assert a.policy_covers(AID, route) is False                               # another peer's link never counts
    a.traffic_policy = lambda: "own"
    a.token_claims = {"mbr": "mbr_me"}
    a.host.links = {PEER: _mlink(PEER, a.mesh_id, mbr="mbr_other")}
    assert a.policy_covers(AID, route) is False                               # `own`: the surviving link's member
    a.host.links = {PEER: _mlink(PEER, a.mesh_id, mbr="mbr_me")}
    assert a.policy_covers(AID, route) is True


def test_a_race_requeue_is_never_queued_twice_and_counts_from_the_first_send(tmp_path):
    """#2434 review round 2: S1, a send whose link went mid-send (the sweep requeued it, then the send-failure branch
    queues it again) stays ONE entry; S2, the cap counts from the first send, and one sent too long ago is "lost"."""
    p, said = _qstub(tmp_path)
    l1, l2 = FakeLink(PEER), FakeLink(PEER)
    p.links[PEER] = l2
    _sent_on(p, l1, exp_s=86_400)
    l1.alive = False
    p.sweep_link(l1)
    assert p.queue_offline("bob", AID, "hello bob", "M0") is True             # the send-failure branch's call
    assert [q["mid"] for q in p.queues["bob"]] == ["M0"]                       # once only
    # S2: a message first sent RACE_REQUEUE_MAX_S ago is not resent: "lost"
    p2, said2 = _qstub(tmp_path / "x")
    p2.links[PEER] = FakeLink(PEER)
    _sent_on(p2, l1, exp_s=86_400)
    p2.sent_copy["M0"]["sent_ms"] -= ipc.RACE_REQUEUE_MAX_S * 1000 + 1000
    p2.sweep_link(l1)
    assert not p2.queues.get("bob") and len(_lost_said(said2)) == 1
    # and a recent one gets the cap from its first send, not from the requeue
    p3, _s3 = _qstub(tmp_path / "y")
    p3.links[PEER] = FakeLink(PEER)
    _sent_on(p3, l1, exp_s=86_400)
    p3.sent_copy["M0"]["sent_ms"] -= 2_000_000                                 # sent 2000 s ago
    p3.sweep_link(l1)
    item = p3.queues["bob"][0]
    assert item["exp"] <= time.time() * 1000 - 2_000_000 + ipc.RACE_REQUEUE_MAX_S * 1000 + 2000


def test_the_resend_needs_the_route_of_the_surviving_instance(tmp_path):
    """#2434 review N1: the caps read (and the resend) belong to the instance whose link survived."""
    p, said = _qstub(tmp_path)
    l1, l2 = FakeLink(PEER), FakeLink(PEER)
    p.links[PEER] = l2
    _sent_on(p, l1)
    p.routes[AID]["origin"] = "ins_" + "d" * 32                                # the name's route is another instance
    l1.alive = False
    p.sweep_link(l1)
    assert not p.queues.get("bob") and len(_lost_said(said)) == 1
