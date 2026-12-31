"""C11 receipts when the peer is gone: offline at send time (dropped at once, told), and a link that dies before the
peer confirmed (lost, told). Conformance plan §3 C11; spec.md A §6.1 (`DELIVERY_TEXTS`, `RCPT_TEXTS`), A §6.2
(sender-side tracking), A §3.9 (`from_harness`: `nack_local offline`), B §4.5 (keepalive).

#2170: one correct final outcome when the receipt comes back after the sender gave the link up (the frozen-peer case,
thawed). #2171/#2165: a peer that is gone keeps its address and the message waits for it.

The invariant every case checks: a message the session sent ends either in the peer's Claude Code or in a notice
to the sender that carries the message's tag. Never "sent" and then nothing."""
from __future__ import annotations

import signal
import time

import pytest

from ._proc import wait_for

OFFLINE = "is offline or can't be reached"
LOST = "the connection to bob dropped before bob confirmed your message"
QUEUED = "«bob» isn't connected to this cell right now"
CORRECTED = "Correction: your message to bob, reported as not confirmed, did reach bob after all"


def _pair(net, impls, alice_env=None, **bob):
    net.open()
    a = net.cell("alice", impls[0], env=alice_env)
    b = net.cell("bob", impls[1], **bob)
    net.linked(a, b)
    return a, b


@pytest.mark.parametrize("how", ["leave", "crash"])
def test_a_peer_that_is_gone_keeps_its_address_and_the_message_waits_for_it(net, impls, how):
    """#2171 stable addressing on a preset (open) mesh, with #2165's queue: bob leaves (SIGTERM, a clean leave) or
    crashes (SIGKILL, no goodbye). bob's mirror at alice stays under the same socket, so Claude Code keeps listing bob
    and a send to it is not "sent into the void": alice's proxy keeps it, tells alice it is queued, and delivers it
    exactly once when bob is back."""
    a, b = _pair(net, impls)
    sock = a.mirror("bob")["messagingSocketPath"]
    n = len(net.reg.registrations)
    b.stop(sig=signal.SIGTERM if how == "leave" else signal.SIGKILL)
    time.sleep(1.0)
    m = a.mirror("bob")
    assert m and m["messagingSocketPath"] == sock, "bob's address changed or went while bob was away"
    a.cc.send(sock, "while bob is away")
    q = wait_for(lambda: [e for e in a.events("queued") if e.get("name") == "bob"], timeout=20)
    assert q, (a.events("drop"), a.events("nack_local"), a.cc.poll_out())
    mid = q[-1]["msg_id"]
    told = wait_for(lambda: [x for x in a.notices_for(mid) if QUEUED in x])
    assert told and "while bob is away" not in told[0]
    assert a.outcomes(msg_id=mid, status="queued")
    assert b.cc.got("while bob is away") == []
    b.start()
    assert wait_for(lambda: len(net.reg.registrations) > n, timeout=30), "bob did not register again"
    assert wait_for(lambda: b.cc.got("while bob is away"), timeout=40), a.events()[-30:]
    assert wait_for(lambda: [e for e in a.events("dequeued") if e.get("msg_id") == mid], timeout=20)
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="inbox"), timeout=20)
    time.sleep(1.5)
    assert len(b.cc.got("while bob is away")) == 1                 # delivered once
    assert not [x for x in a.notices_for(mid) if "Not delivered" in x]


def test_a_link_that_dies_before_the_receipt_is_reported_lost(net, impls):
    a, b = _pair(net, impls, alice_env={"A4SX_RESEND_UNCONFIRMED": "0"})
    b.proc.send_signal(signal.SIGSTOP)                          # bob's proxy freezes: no receipt, no pong
    try:
        a.send("bob", "into a frozen peer")
        sent = wait_for(lambda: [e for e in a.events("sent") if e["to"] == "bob"])
        assert sent
        mid = sent[-1]["msg_id"]
        told = wait_for(lambda: [n for n in a.notices_for(mid) if LOST in n],
                        timeout=30)
        assert told, a.cc.notices()
        assert "into a frozen peer" not in told[0]
        assert wait_for(lambda: a.outcomes(msg_id=mid, status="lost"))
    finally:
        b.proc.send_signal(signal.SIGCONT)


@pytest.mark.parametrize("bob_policy", ["accept", "hold"])
def test_a_frozen_peer_that_thaws_gets_one_correction_and_the_message_once(net, impls, bob_policy):
    """#2170: bob's proxy freezes (a paused process, a laptop asleep) with alice's message on its link. alice gives the
    link up and says "not confirmed". bob thaws, hands the message over and answers; its receipt can't use the dead
    link, so it says it again on the next one. alice corrects itself exactly once, the message is there once, and
    its last outcome is the receipt's, not "lost"."""
    a, b = _pair(net, impls, alice_env={"A4SX_RESEND_UNCONFIRMED": "0"}, policy=bob_policy,
                 **({"inbound_hint": "hold"} if bob_policy == "hold" else {}))
    b.proc.send_signal(signal.SIGSTOP)
    try:
        a.send("bob", "across the freeze")
        sent = wait_for(lambda: [e for e in a.events("sent") if e["to"] == "bob"])
        assert sent
        mid = sent[-1]["msg_id"]
        assert wait_for(lambda: [n for n in a.notices_for(mid) if LOST in n], timeout=30), a.cc.notices()
    finally:
        b.proc.send_signal(signal.SIGCONT)
    assert wait_for(lambda: b.cc.got("across the freeze"), timeout=30), b.events()[-30:]
    fixed = wait_for(lambda: [n for n in a.notices_for(mid) if CORRECTED in n], timeout=40)
    assert fixed, (a.notices_for(mid), b.events("rcpt_replayed"), a.events("rcpt_ignored"))
    if bob_policy == "hold":
        assert "while it is held" in fixed[0]          # the correction says it is held there now
    final = "held" if bob_policy == "hold" else "inbox"
    assert wait_for(lambda: a.outcomes(msg_id=mid, status=final), timeout=10)
    time.sleep(2.0)                                                 # nothing more comes
    assert len([n for n in a.notices_for(mid) if "Correction:" in n]) == 1
    assert len(b.cc.got("across the freeze")) == 1
    outs = [e["status"] for e in a.outcomes(msg_id=mid)]
    assert outs[-1] == final and "lost" in outs, outs
