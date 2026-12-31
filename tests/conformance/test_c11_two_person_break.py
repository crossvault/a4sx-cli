"""A message between two people's cells never vanishes without a word. Conformance plan §3 C11 (receipts) and C10 (rules); spec.md A §6.2 (sender tracking: every tracked
message ends in a receipt, `lost`, `expired` or `timeout`), A §3.9 (`from_harness`), B §5.3 (a recompile under the
same `policy_rev` is accepted), B §4.4 (duplicate links and replacement).

The invariant, checked per message: whatever the sender's Claude Code handed to the peer's mirror ends EITHER in
the peer's Claude Code (and then, if the sender recorded `inbox`, that is true) OR in a notice to the sender that
carries the message's tag. Never a silent "delivered", never "sent" and then nothing.

The peer restarts three ways while the sender keeps sending: with a new instance id under the same rules revision
(a re-created cell; the registry recompiles every cell's rules on an instance change while `policy_rev` stays),
with the same instance id after a clean leave, and after a crash (a rejoin with the same id)."""
from __future__ import annotations

import signal
import time

import pytest

from ._proc import msg_tag, unwrap, wait_for
from .conftest import ALL_BITS

REV = 7
SETTLE_S = 40      # longest legitimate wait for an outcome here: keepalive (3 s) + receipt/lost paths, with slack


#: the burst runs ~25 messages in a few seconds: above the default rate limits (10 per link burst), which would turn
#: the scenario into a rate-limit one (those refusals are told too, but they're not what this checks)
RATE = {"rate": {"burst": 200, "per_min": 6000, "total_burst": 200, "total_per_min": 6000}}


def _granted(net, impls):
    a = net.cell("alice", impls[0], extra_conf=RATE)
    b = net.cell("bob", impls[1], extra_conf=RATE)
    net.grants(REV, {(a, b): ALL_BITS, (b, a): ALL_BITS})
    net.linked(a, b)
    return a, b


def _out_ids(a):
    """Every message id alice's proxy assigned to something its Claude Code sent to bob, in order."""
    seen, out = set(), []
    for e in a.events():
        mid = e.get("msg_id")
        if not mid or mid in seen or e.get("dir") == "in":
            continue
        out_ev = e["ev"] in ("sent", "nack_local", "drop", "gate_refused")
        if out_ev or (e["ev"] == "outcome" and e.get("dir") == "out"):
            if (e.get("to") or e.get("name") or e.get("peer")) == "bob":
                seen.add(mid)
                out.append(mid)
    return out


def _delivered_tags(b):
    return {unwrap(f[3])["tag"] for f in b.cc.frames() if unwrap(f[3] or "")}


def _keep_sending(a, n, every, during):
    """Send n numbered messages, one every `every` seconds, calling during(i) before each. A send goes only while
    alice's Claude Code lists bob (its mirror exists), as the real Claude Code does. Returns how many went."""
    went = 0
    for i in range(n):
        during(i)
        m = a.mirror("bob")
        if m:
            a.cc.send(m["messagingSocketPath"], f"seq-{i:03d}")
            went += 1
        time.sleep(every)
    return went


def _unaccounted(a, b, went):
    """(unaccounted ids, false-inbox ids, ids seen): see the module doc."""
    def check():
        ids = _out_ids(a)
        # Causal order: receiver delivers -> receipt sent -> sender logs outcome="inbox".
        # Read sender outcomes BEFORE receiver's log to avoid a TOCTOU false_inbox (#3184).
        inbox_ids = {mid for mid in ids if a.outcomes(msg_id=mid, status="inbox")}
        got = _delivered_tags(b)
        bad, false_inbox = [], []
        for mid in ids:
            tag = msg_tag(mid)
            delivered = tag in got
            told = bool(a.notices_for(mid))
            if mid in inbox_ids and not delivered:
                false_inbox.append(mid)
            if not (delivered or told):
                bad.append(mid)
        return bad, false_inbox, ids
    end = time.time() + SETTLE_S
    while True:
        bad, false_inbox, ids = check()
        errors = [e for e in a.cc.poll_out() if "send_error" in e]
        if (not bad and not false_inbox and len(ids) + len(errors) >= went) or time.time() > end:
            return bad, false_inbox, ids, errors
        time.sleep(0.25)


def _report(a, b, bad):
    def trail(c, mid):
        return [(e["ev"], e.get("status"), e.get("reason")) for e in c.events() if e.get("msg_id") == mid]
    return [(mid[-12:], trail(a, mid), trail(b, mid)) for mid in bad]


def test_peer_re_registers_with_a_new_instance_id_under_the_same_rules_revision(net, impls):
    a, b = _granted(net, impls)
    old = b.iid()
    new_id = [None]

    def during(i):
        if i == 4:
            b.stop()                         # bob goes ...
            b.rekey()                        # ... and comes back as a new instance (new key, same name)
            b.start()
            new = net.registered(b)[0]
            assert new != old
            new_id[0] = new
            # the registry recompiles on the instance change; policy_rev stays 7 (the old id is still listed)
            ia = a.iid()
            net.grants_ids(REV, {(ia, old): ALL_BITS, (old, ia): ALL_BITS, (ia, new): ALL_BITS, (new, ia): ALL_BITS})
    went = _keep_sending(a, 20, 0.3, during)
    bad, false_inbox, ids, errors = _unaccounted(a, b, went)
    assert not false_inbox, _report(a, b, false_inbox)
    assert not bad, _report(a, b, bad)
    assert len(ids) + len(errors) >= went, (went, len(ids), errors)
    # and the pair works again afterwards, on the new instance: wait for alice to link to bob's new id
    # and both mirrors to be ready, not just alice's stable-address mirror from before the rekey (#2416)
    assert wait_for(
        lambda: (any(e.get("peer") == new_id[0] for e in a.events("mesh_link_up"))
                 and a.mirror("bob") and b.mirror("alice")),
        timeout=30,
    ), (new_id[0], a.events("mesh_link_up"), a.events("ann_refused"), b.events("ann_refused"))
    a.send("bob", "after the new id")
    assert wait_for(lambda: b.cc.got("after the new id"), timeout=20)


@pytest.mark.parametrize("how", ["leave", "crash"])
def test_peer_restarts_with_the_same_instance_id_while_the_sender_keeps_sending(net, impls, how):
    a, b = _granted(net, impls)
    iid = b.iid()

    def during(i):
        if i == 4:
            n = len(net.reg.registrations)
            b.stop(sig=signal.SIGTERM if how == "leave" else signal.SIGKILL)
            b.start()
            assert wait_for(lambda: len(net.reg.registrations) > n, timeout=30), "bob did not register again"
            assert b.iid() == iid
    went = _keep_sending(a, 20, 0.3, during)
    bad, false_inbox, ids, errors = _unaccounted(a, b, went)
    assert not false_inbox, _report(a, b, false_inbox)
    assert not bad, _report(a, b, bad)
    assert len(ids) + len(errors) >= went, (went, len(ids), errors)
    assert wait_for(lambda: a.mirror("bob"), timeout=30)
    a.send("bob", "after the restart")
    assert wait_for(lambda: b.cc.got("after the restart"), timeout=20)


def test_a_holding_sender_is_still_told(net, impls):
    """Every a4sx notice about a sender's own messages goes into that sender's
    Claude Code as a cross-session message, so a sender whose Claude Code holds inbound messages gets its refusals
    held too. Black-box: the notice is written into the sender's inbox (what Claude Code then does with it is its
    own hold). This pins that the proxy does write it; the product fix (a channel Claude Code doesn't hold) is open."""
    a = net.cell("alice", impls[0], policy="hold", inbound_hint="hold")
    b = net.cell("bob", impls[1])
    net.grants(REV, {(a, b): ALL_BITS, (b, a): 8 | 1})              # bob takes no messages from alice
    net.linked(a, b)
    a.send("bob", "refused while alice holds")
    sent = wait_for(lambda: [e for e in a.events("sent") if e["to"] == "bob"])
    assert sent
    told = wait_for(lambda: a.notices_for(sent[-1]["msg_id"]))
    assert told and "access rules" in told[0]


HELD_RESTARTED = "cell restarted while the message was held"


def test_a_held_message_whose_receiver_restarts_is_still_followed_up(net, impls):
    """Fixed by #2165's `held_restarted`: bob's Claude Code holds alice's
    message; alice is told "held ... you'll be told if it is released or expires". bob's proxy restarts (bob's Claude
    Code session stays): its receipt can't come back any more, so alice hears that at once (not silence, not an hour
    later), once, and the message's outcome ends `untracked`."""
    a = net.cell("alice", impls[0], extra_conf=RATE)
    b = net.cell("bob", impls[1], policy="hold", inbound_hint="hold", extra_conf=RATE)
    net.grants(REV, {(a, b): ALL_BITS, (b, a): ALL_BITS})
    net.linked(a, b)
    a.send("bob", "held across a restart")
    assert wait_for(lambda: b.cc.got("held across a restart"))
    mid = wait_for(lambda: [e for e in a.events("sent") if e["to"] == "bob"])[-1]["msg_id"]
    held = wait_for(lambda: a.notices_for(mid))
    assert held and len(held) == 1 and "you'll be told if it is released or expires" in held[0]
    b.stop()
    b.start()
    follow = wait_for(lambda: [n for n in a.notices_for(mid) if HELD_RESTARTED in n], timeout=30)
    assert follow, (a.notices_for(mid), a.events("route")[-3:])
    assert "held across a restart" not in follow[0]
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="untracked"), timeout=10)
    net.linked(a, b)
    b.cc.settle("expired")             # the old hold runs out at bob's Claude Code: its receipt has nowhere to go
    time.sleep(2.0)
    later = a.notices_for(mid)[len(held):]
    assert len(later) == 1, later      # exactly the one follow-up
