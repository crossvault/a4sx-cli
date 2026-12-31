"""C05/C06 holds: Claude Code's own hold (crossSessionInbound, mode mismatch) with its receipts relayed to the
sender, and the agent host's per-message hold (AHP: hold / deliver / decline). Conformance plan §3 C05, C06; spec.md
A §5.2 (headless hold and the inbound hint), A §5.3 (HostHold and its channel protocol), A §6.1-§6.4 (receipts).

Every case runs on a real mesh link between two real proxies, for every implementation pair."""
from __future__ import annotations

import sys
import time

import pytest

from ._proc import msg_tag, unwrap, wait_for

HELD = "received your message, but its agent has not seen it"


def _sent_id(cell, n=1):
    s = wait_for(lambda: len(cell.events("sent")) >= n and cell.events("sent"))
    assert s, cell.stderr()[-2000:]
    return s[n - 1]["msg_id"]


def _pair(net, impls, **bob):
    net.open()
    a = net.cell("alice", impls[0])
    b = net.cell("bob", impls[1], **bob)
    net.linked(a, b)
    return a, b


# ---- Claude Code's hold, relayed as receipts ------------------------------------------------------------------------
def test_held_by_the_receivers_setting_then_released_the_sender_hears_both_once(net, impls):
    a, b = _pair(net, impls, policy="hold", inbound_hint="hold")
    a.send("bob", "hold me then let go")
    assert wait_for(lambda: b.cc.got("hold me then let go"))       # in Claude Code's hold queue
    mid = _sent_id(a)
    held = wait_for(lambda: [n for n in a.notices_for(mid) if HELD in n])
    assert held and "crossSessionInbound: hold" in held[0] and "hold me" not in held[0]
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="held"))
    b.cc.settle("delivered")                                       # its person approves it
    rel = wait_for(lambda: [n for n in a.notices_for(mid) if "Your held message was approved on" in n])
    assert rel and "hold me" not in rel[0]
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="released"))
    time.sleep(0.5)
    assert len([n for n in a.notices_for(mid) if HELD in n]) == 1   # "held" is said once


def test_held_then_expired_the_sender_is_told_it_was_not_delivered(net, impls):
    a, b = _pair(net, impls, policy="hold", inbound_hint="hold")
    a.send("bob", "will expire in the hold")
    assert wait_for(lambda: b.cc.got("will expire in the hold"))
    mid = _sent_id(a)
    assert wait_for(lambda: [n for n in a.notices_for(mid) if HELD in n])
    b.cc.settle("expired")
    exp = wait_for(lambda: [n for n in a.notices_for(mid) if "was held and expired without approval" in n])
    assert exp and "--auto-allow-ipc-messages" in exp[0]
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="expired"))
    assert wait_for(lambda: b.outcomes(msg_id=mid, status="expired"))


def test_held_then_denied_the_sender_hears_declined(net, impls):
    a, b = _pair(net, impls, policy="hold")                          # no hint: Claude Code's receipt tells
    a.send("bob", "deny this one")
    assert wait_for(lambda: b.cc.got("deny this one"))
    mid = _sent_id(a)
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="held"))
    b.cc.settle("denied")
    den = wait_for(lambda: [n for n in a.notices_for(mid) if "your message was declined on" in n])
    assert den and "deny this one" not in den[0]
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="denied"))


def test_mode_mismatch_hold_is_explained_with_the_fix(net, impls):
    """The 11-17 case: an unattended (bypass) receiver; every relayed message is stamped `prompting`, so Claude Code
    holds it. The sender hears "held" with the mode-mismatch reason at once."""
    a, b = _pair(net, impls, policy="bypass", inbound_hint="bypass")
    a.send("bob", "to an unattended cell")
    assert wait_for(lambda: b.cc.got("to an unattended cell"))
    mid = _sent_id(a)
    held = wait_for(lambda: [n for n in a.notices_for(mid) if HELD in n])
    assert held and "different permission mode" in held[0]
    # Claude Code's receipt went to the mirror that delivered it (same pid) and was taken, never refused
    assert wait_for(lambda: [e for e in b.cc.lines() if e.get("receipt_sent") == "held"])
    assert not [e for e in b.cc.lines() if "receipt_refused" in e]


# ---- the agent host's per-message hold (AHP) ------------------------------------------------------------------------
host_only = pytest.mark.skipif(sys.platform == "win32", reason="the host hold is Linux/macOS only")


def _hosted(net, impls):
    net.open()
    a = net.cell("alice", impls[0])
    b = net.cell("bob", impls[1], host=True)
    net.linked(a, b)
    return a, b, b.host


@host_only
def test_host_hold_holds_until_deliver_then_exactly_that_one_reaches_claude_code(net, impls):
    a, b, host = _hosted(net, impls)
    a.send("bob", "first of two")
    a.send("bob", "second of two")
    ev = wait_for(lambda: len(host.held()) == 2 and host.held())
    assert ev, b.stderr()[-2000:]
    by_body = {unwrap(e["text"])["body"]: e for e in ev}
    one, two = by_body["first of two"], by_body["second of two"]
    assert set(one) == {"ev", "id", "from", "where", "mode", "at", "text"} and one["from"] == "alice"
    time.sleep(1.0)
    assert b.cc.got("first of two") == [] and b.cc.got("second of two") == []   # nothing on its own
    held_note = wait_for(lambda: [n for n in a.cc.notices() if "holds it for its person's decision" in n])
    assert held_note and "first of two" not in held_note[0]
    ans = host.ask("deliver", id=one["id"])
    assert ans == {"op": "deliver", "rid": host.rid, "ok": True}
    hit = wait_for(lambda: b.cc.got("first of two"))
    assert hit and hit[0][0] == b.mirror("alice")["pid"]
    assert wait_for(lambda: {"ev": "gone", "id": one["id"], "why": "delivered"} in host.gone())
    time.sleep(1.0)
    assert b.cc.got("second of two") == []
    assert [h["id"] for h in host.ask("list")["held"]] == [two["id"]]
    assert host.ask("deliver", id=one["id"])["err"] == "unknown"                 # never twice
    assert wait_for(lambda: [n for n in a.cc.notices() if "Your held message was approved on" in n])


@host_only
def test_host_decline_drops_it_and_the_sender_hears_denied(net, impls):
    a, b, host = _hosted(net, impls)
    a.send("bob", "please decline me")
    item = wait_for(host.held)
    assert item
    item = item[0]
    assert host.ask("decline", id=item["id"])["ok"] is True
    assert wait_for(lambda: {"ev": "gone", "id": item["id"], "why": "declined"} in host.gone())
    mid = _sent_id(a)
    assert unwrap(item["text"])["tag"] == msg_tag(mid)
    den = wait_for(lambda: [n for n in a.notices_for(mid) if "your message was declined on" in n])
    assert den and "please decline me" not in den[0]
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="denied"))
    time.sleep(0.5)
    assert b.cc.got("please decline me") == [] and host.ask("list")["held"] == []


@host_only
def test_host_channel_answers_in_order_echoing_rid_and_op(net, impls):
    a, b, host = _hosted(net, impls)
    assert host.ask("ping") == {"op": "ping", "rid": host.rid, "ok": True}
    assert host.ask("list") == {"op": "list", "rid": host.rid, "ok": True, "held": []}
    bad = host.ask("deliver", id="nope")
    assert bad["ok"] is False and bad["err"] in ("unknown", "bad_request") and bad["rid"] == host.rid


@host_only
def test_host_hold_an_undecided_message_expires_and_the_sender_is_told(net, impls):
    """Needs the `test_timing` knob (conformance plan §2.4): the real hold lasts 15 min."""
    net.open()
    a = net.cell("alice", impls[0])
    b = net.cell("bob", impls[1], host=True, extra_conf={"test_timing": {"host_hold_ttl_s": 1}})
    if not b.events("test_timing"):
        if b.impl == "go":
            pytest.fail("the Go proxy must take `test_timing` in --config and log the `test_timing` event")
        pytest.skip(f"{b.impl} proxy doesn't take `test_timing` in --config (conformance plan §2.4)")
    net.linked(a, b)
    a.send("bob", "nobody decides")
    item = wait_for(b.host.held)
    assert item
    assert wait_for(lambda: {"ev": "gone", "id": item[0]["id"], "why": "expired"} in b.host.gone(), timeout=20)
    mid = _sent_id(a)
    exp = wait_for(lambda: [n for n in a.notices_for(mid) if "held for its person's decision" in n
                            and "no one decided" in n])
    assert exp and "nobody decides" not in exp[0]
    assert b.cc.got("nobody decides") == []
