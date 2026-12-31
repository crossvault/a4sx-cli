"""Resend an unconfirmed message ONCE on link drop when
A4SX_RESEND_UNCONFIRMED=1 (default OFF).

Builds on #2434 (duprcpt / _race_resendable / sweep_link):
1. Lost in the freeze/drop window -> delivered once when receiver returns (and OFF behaves as today).
2. Receiver had it already -> NOT shown twice (duprcpt replays last receipt, inbox count == 1).
3. Receiver WITHOUT duprcpt -> behaves as today (no resend, "Not confirmed" immediately).
4. Time limit (TTL) passed before receiver returns -> expires cleanly ("Not confirmed" ONCE).
5. Order against newer messages -> resent message stays ahead of newer offline-queued messages.
6. At-most-once resend (2nd link drop emits "Not confirmed" once) & never when receiver already gave ANY receipt.
"""
from __future__ import annotations

import time
import types

import pytest

from tests.test_ipc_proxy_delivery_2130 import FakeLink, ipc  # noqa: F401
from tests.test_ipc_proxy_delivery_queue import _qstub

AID = "I" + "b" * 43
PEER = "ins_" + "b" * 32


def _make_mesh_link(peer=PEER):
    l = FakeLink(peer)
    l.mesh_link = True
    return l


def _setup_route(p, link, caps=("rcpt", "ttl", "duprcpt")):
    p.by_name["bob"] = AID
    p.routes[AID] = {
        "name": "bob",
        "caps": frozenset(caps),
        "link": link,
        "slots": {"s1": {"launch": "L1"}},
        "origin": PEER,
    }
    p.links[PEER] = link
    p.request_sync = lambda: None
    p.mesh.policy_covers = lambda peer, rt: True
    p.mesh.gate = lambda link: None
    p.mesh.ident = types.SimpleNamespace(aid=p.aid)
    p.mesh.iid = p.id


def _lost_said(said):
    return [t for _n, t in said if "the connection to bob dropped before bob confirmed" in t]


def _drop_link(p, link):
    link.alive = False
    p.links.pop(link.peer, None)
    p._link_gone(link)


def test_1_lost_in_drop_window_delivered_once_on_return(tmp_path, monkeypatch):
    # --- Subcase 1a: default ON (unset env) -> requeued quietly, delivered once on return ---
    monkeypatch.delenv("A4SX_RESEND_UNCONFIRMED", raising=False)
    p, said = _qstub(tmp_path / "on")
    l1 = _make_mesh_link()
    _setup_route(p, l1)
    p._send_out("bob", "hello across drop", "M-drop-1")
    assert len(l1.sent) == 1 and l1.sent[0]["msg_id"] == "M-drop-1"

    # Link drops before any receipt arrives (no other live link!)
    _drop_link(p, l1)
    assert _lost_said(said) == []
    assert not [r for r in p.deliveries if r["msg_id"] == "M-drop-1" and r.get("status") == "lost"]
    assert "M-drop-1" not in (getattr(p, "swept", None) or {})
    assert [q["mid"] for q in p.queues.get("bob", ())] == ["M-drop-1"]
    assert p.queues["bob"][0].get("resent_once") is True

    # Receiver returns on a new link -> drain sends the exact same msg_id once
    l2 = _make_mesh_link()
    _setup_route(p, l2)
    orig_send = l2.send

    def _accept_and_confirm(fr):
        ok = orig_send(fr)
        if fr.get("op") == "msg":
            p.on_rcpt(l2, {"v": ipc.V, "op": "rcpt", "msg_id": fr["msg_id"], "status": "inbox"})
            p.on_rcpt(l2, {"v": ipc.V, "op": "rcpt", "msg_id": fr["msg_id"], "status": "released"})
        return ok

    l2.send = _accept_and_confirm
    p.drain_queue("bob")

    msg_frames = [fr for fr in l2.sent if fr.get("op") == "msg"]
    assert [fr["msg_id"] for fr in msg_frames] == ["M-drop-1"]
    assert not p.queues.get("bob")
    assert _lost_said(said) == []
    assert not [r for r in p.deliveries if r["msg_id"] == "M-drop-1" and r.get("status") == "lost"]
    assert [r for r in p.deliveries if r["msg_id"] == "M-drop-1" and r.get("status") == "released"]

    # --- Subcase 1b: explicit switch OFF (=0) -> behaves as today ("Not confirmed" immediately) ---
    monkeypatch.setenv("A4SX_RESEND_UNCONFIRMED", "0")
    p2, said2 = _qstub(tmp_path / "off")
    l_off = _make_mesh_link()
    _setup_route(p2, l_off)
    p2._send_out("bob", "hello default off", "M-off-1")
    _drop_link(p2, l_off)
    assert len(_lost_said(said2)) == 1
    assert not p2.queues.get("bob")
    assert [r for r in p2.deliveries if r["msg_id"] == "M-off-1" and r.get("status") == "lost" and r.get("reason") == "link_down"]


def test_2_receiver_already_had_it_not_shown_twice(tmp_path, monkeypatch):
    monkeypatch.setenv("A4SX_RESEND_UNCONFIRMED", "1")
    sender, said = _qstub(tmp_path / "sender")
    receiver, _ = _qstub(tmp_path / "receiver")
    l1 = _make_mesh_link()
    _setup_route(sender, l1)

    # Sender sends M-dup-1; receiver ALREADY received it on l1 (inbox count == 1), but receipt was lost in drop!
    sender._send_out("bob", "already there", "M-dup-1")
    inbox_deliveries = []
    receiver.dedup.add("M-dup-1")
    inbox_deliveries.append("M-dup-1")
    receiver.native_in["n1"] = {
        "mid": "M-dup-1",
        "link": l1,
        "name": "alice",
        "t": time.monotonic(),
        "said": {"inbox"},
        "last": ("inbox", None),
    }

    # Link drops before receipt reaches sender
    _drop_link(sender, l1)
    assert _lost_said(said) == []
    assert [q["mid"] for q in sender.queues.get("bob", ())] == ["M-dup-1"]

    # Receiver returns on l2; sender resends M-dup-1 -> receiver hits dedup, replays receipt via duprcpt
    l2_sender = _make_mesh_link()
    l2_recv = _make_mesh_link(sender.id)
    # Match peer id on receiver's native_in to l2_recv.peer
    receiver.native_in["n1"]["link"] = types.SimpleNamespace(peer=l2_recv.peer, alive=False)
    _setup_route(sender, l2_sender)
    orig_send = l2_sender.send

    def _wire_to_receiver(fr):
        ok = orig_send(fr)
        if fr.get("op") == "msg":
            # Receiver dedup check + duprcpt replay (exact same path as on_msg)
            if receiver.dedup.add(fr["msg_id"]):
                inbox_deliveries.append(fr["msg_id"])
            else:
                if fr.get("rcpt") is True:
                    receiver.replay_rcpt_for(l2_recv, fr["msg_id"])
            for rfr in list(l2_recv.sent):
                l2_recv.sent.remove(rfr)
                if rfr.get("op") == "rcpt":
                    sender.on_rcpt(l2_sender, rfr)
        return ok

    l2_sender.send = _wire_to_receiver
    sender.drain_queue("bob")

    assert len(inbox_deliveries) == 1  # NOT shown twice!
    assert _lost_said(said) == []
    assert not [r for r in sender.deliveries if r["msg_id"] == "M-dup-1" and r.get("status") == "lost"]
    inbox_rcpts = [r for r in sender.deliveries if r["msg_id"] == "M-dup-1" and r.get("status") == "inbox"]
    assert len(inbox_rcpts) == 1


def test_3_receiver_without_duprcpt_behaves_as_today(tmp_path, monkeypatch):
    monkeypatch.setenv("A4SX_RESEND_UNCONFIRMED", "1")
    p, said = _qstub(tmp_path)
    l1 = _make_mesh_link()
    _setup_route(p, l1, caps=("rcpt", "ttl"))  # NO duprcpt!
    p._send_out("bob", "hello old peer", "M-nodup-1")

    _drop_link(p, l1)
    assert not p.queues.get("bob")
    assert len(_lost_said(said)) == 1
    assert [r for r in p.deliveries if r["msg_id"] == "M-nodup-1" and r.get("status") == "lost" and r.get("reason") == "link_down"]


def test_4_ttl_expired_before_receiver_returns(tmp_path, monkeypatch):
    monkeypatch.setenv("A4SX_RESEND_UNCONFIRMED", "1")
    p, said = _qstub(tmp_path)
    l1 = _make_mesh_link()
    _setup_route(p, l1)
    p._send_out("bob", "hello ttl", "M-ttl-1")

    _drop_link(p, l1)
    assert _lost_said(said) == []
    assert [q["mid"] for q in p.queues.get("bob", ())] == ["M-ttl-1"]

    # TTL expires before receiver returns
    p.queues["bob"][0]["exp"] = int(time.time() * 1000) - 1000
    p.queue_tick()

    assert not p.queues.get("bob")
    assert len(_lost_said(said)) == 1
    assert not [t for _n, t in said if "expired" in t.lower()]
    lost_rows = [r for r in p.deliveries if r["msg_id"] == "M-ttl-1" and r.get("status") == "lost" and r.get("reason") == "link_down"]
    assert len(lost_rows) == 1

    # Receiver returns after expiry -> nothing resent
    l2 = _make_mesh_link()
    _setup_route(p, l2)
    p.drain_queue("bob")
    assert [fr for fr in l2.sent if fr.get("op") == "msg"] == []


def test_5_order_against_newer_messages(tmp_path, monkeypatch):
    monkeypatch.setenv("A4SX_RESEND_UNCONFIRMED", "1")
    p, said = _qstub(tmp_path)
    l1 = _make_mesh_link()
    _setup_route(p, l1)

    # M1 sent before drop
    p._send_out("bob", "first before drop", "M-ord-1")
    # Link drops -> M1 requeued quietly with its original send timestamp
    _drop_link(p, l1)
    # M2 queued AFTER drop while bob is offline
    assert p.queue_offline("bob", AID, "second after drop", "M-ord-2") is True
    assert [q["mid"] for q in p.queues["bob"]] == ["M-ord-1", "M-ord-2"]

    # Receiver returns -> M1 must be drained and sent AHEAD of M2!
    l2 = _make_mesh_link()
    _setup_route(p, l2)
    sent_order = []
    orig_send = l2.send

    def _record_and_confirm(fr):
        ok = orig_send(fr)
        if fr.get("op") == "msg":
            sent_order.append(fr["msg_id"])
            p.on_rcpt(l2, {"v": ipc.V, "op": "rcpt", "msg_id": fr["msg_id"], "status": "inbox"})
        return ok

    l2.send = _record_and_confirm
    p.drain_queue("bob")
    assert sent_order == ["M-ord-1", "M-ord-2"]

    # Also verify strict chronological insertion when M2 was already in queue before sweep_link runs
    p2, _ = _qstub(tmp_path / "prequeued")
    l3 = _make_mesh_link()
    _setup_route(p2, l3)
    p2._send_out("bob", "first", "M-pre-1")
    # Simulate M2 queued right after M1 (even within the same millisecond!)
    assert p2.queue_offline("bob", AID, "second", "M-pre-2") is True
    _drop_link(p2, l3)
    assert [q["mid"] for q in p2.queues["bob"]] == ["M-pre-1", "M-pre-2"]


def test_6_at_most_once_resend_and_never_after_receipt(tmp_path, monkeypatch):
    monkeypatch.setenv("A4SX_RESEND_UNCONFIRMED", "1")
    monkeypatch.setattr(ipc, "DELIVERY_DRAIN_ACK_S", 0.05)
    p, said = _qstub(tmp_path / "once")
    l1 = _make_mesh_link()
    _setup_route(p, l1)

    # 1st send -> 1st drop -> requeued ONCE with resent_once=True
    p._send_out("bob", "only resend once", "M-once-1")
    _drop_link(p, l1)
    assert _lost_said(said) == []
    assert [q["mid"] for q in p.queues.get("bob", ())] == ["M-once-1"]
    assert p.queues["bob"][0].get("resent_once") is True

    # Receiver returns -> drain sends M-once-1 again, but NO receipt arrives and link drops a 2nd time!
    l2 = _make_mesh_link()
    _setup_route(p, l2)
    orig_send = l2.send

    def _drop_during_resend(fr):
        ok = orig_send(fr)
        if fr.get("op") == "msg":
            # Verify dstate and sent_copy propagated resent_once=True
            assert p.dstate[fr["msg_id"]].get("resent_once") is True
            assert p.sent_copy[fr["msg_id"]].get("resent_once") is True
            _drop_link(p, l2)
        return ok

    l2.send = _drop_during_resend
    p.drain_queue("bob")

    # Must NOT be requeued a second time, and must emit "Not confirmed" ONCE!
    assert not p.queues.get("bob")
    assert len(_lost_said(said)) == 1
    lost_rows = [r for r in p.deliveries if r["msg_id"] == "M-once-1" and r.get("status") == "lost" and r.get("reason") == "link_down"]
    assert len(lost_rows) == 1

    # --- Subcase 6b: Never resend when receiver already gave ANY receipt (inbox / held) ---
    for rcpt_status in ("inbox", "held"):
        p3, said3 = _qstub(tmp_path / f"rcpt_{rcpt_status}")
        l3 = _make_mesh_link()
        _setup_route(p3, l3)
        mid = f"M-rcpt-{rcpt_status}"
        p3._send_out("bob", "confirmed", mid)
        p3.on_rcpt(l3, {"v": ipc.V, "op": "rcpt", "msg_id": mid, "status": rcpt_status})
        _drop_link(p3, l3)
        assert not p3.queues.get("bob")
        assert _lost_said(said3) == []
