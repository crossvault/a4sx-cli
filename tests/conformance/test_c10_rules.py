"""C10 access rules: the gate refuses a pair the rules don't allow and the sender is told why (`not_granted`), and
how a rules revision differs from a membership change. Conformance plan §3 C10; spec.md B §5.3 (access rules,
`mesh_rules_ok`: a `policy_rev` lower than the last accepted one fails closed), B §5.5 (the policy-change notice,
` (rev N)`), A §6.1 (`NOTICE_REASONS`), B §7.3.

Real proxies on a real mesh link; the rules come signed in each cell's own revocation list from the fake registry."""
from __future__ import annotations

import time

from ._proc import NOTICE, unwrap, wait_for
from .conftest import ALL_BITS

LINK_ONLY = 8            # reply_to: a link bit, but no `in` / `out` for messages
OUT = 1
NOT_GRANTED = "the mesh's access rules don't let this pair message"
RULES_UNAVAILABLE = "Couldn't load this mesh's access rules"


def _granted_pair(net, impls, rev=7):
    a, b = net.cell("alice", impls[0]), net.cell("bob", impls[1])
    net.grants(rev, {(a, b): ALL_BITS, (b, a): ALL_BITS})
    net.linked(a, b)
    time.sleep(1.0)        # the first rules may or may not come as a change (it depends on which list came first)
    return a, b


def _rules(net, rev, bits, attended=True):
    net.grants(rev, bits, attended)


def test_a_granted_pair_messages_both_ways(net, impls):
    a, b = _granted_pair(net, impls)
    a.send("bob", "granted a2b")
    b.send("alice", "granted b2a")
    assert wait_for(lambda: b.cc.got("granted a2b") and a.cc.got("granted b2a"))
    assert wait_for(lambda: [e for e in a.events("access_rules") if e.get("ok") and e.get("policy_rev") == 7])


def test_the_receivers_gate_refuses_not_granted_and_the_sender_is_told_why(net, impls):
    a, b = _granted_pair(net, impls)
    # a new revision: alice may still send (out), bob no longer takes messages from alice (no `in`)
    _rules(net, 8, {(a, b): ALL_BITS, (b, a): LINK_ONLY | OUT})
    assert wait_for(lambda: [e for e in b.events("access_rules") if e.get("policy_rev") == 8])
    a.send("bob", "after the cut")
    sent = wait_for(lambda: [e for e in a.events("sent") if e["to"] == "bob"])
    assert sent, a.stderr()[-2000:]
    mid = sent[-1]["msg_id"]
    told = wait_for(lambda: [n for n in a.notices_for(mid) if NOT_GRANTED in n])
    assert told and "bob" in told[0] and "after the cut" not in told[0]
    assert "`a4sx mesh permit`" in told[0]
    time.sleep(0.5)
    assert b.cc.got("after the cut") == []
    assert [e for e in b.events("drop") if e.get("reason") == "not_granted"]      # the receiver's own record


def test_a_membership_change_under_the_same_revision_names_the_new_cell_and_keeps_the_pair(net, impls):
    """The registry recompiles every cell's rules when an instance joins or leaves, while `policy_rev` stays: a
    mesh showed "(rev 7)" notices each time some cells came and went. #2230: the same revision now says
    "cells changed", and names the new cell once its peer record is known. The existing pair keeps working."""
    a, b = _granted_pair(net, impls)
    carol = net.cell("carol", impls[0])
    net.registered(carol)
    before, before_b = len(a.cc.notices()), len(b.cc.notices())
    _rules(net, 7, {(a, b): ALL_BITS, (b, a): ALL_BITS, (a, carol): ALL_BITS, (carol, a): ALL_BITS})
    note = wait_for(lambda: [n for n in a.cc.notices()[before:] if "cells changed:" in n])
    assert note and ("«carol»" in note[0] or f"«{carol.iid()[4:12]}»" in note[0]), a.cc.notices()
    assert "may now message each other" in note[0]
    assert f"«{b.iid()[4:12]}»" not in note[0] and "«bob»" not in note[0]
    assert not [n for n in a.cc.notices()[before:] if "(rev 7)" in n]      # the rules didn't change: no rev head
    assert not [n for n in b.cc.notices()[before_b:] if "changed" in n]    # nothing changed for bob: no notice
    a.send("bob", "still paired")
    assert wait_for(lambda: b.cc.got("still paired"))


def test_an_identical_recompile_says_nothing(net, impls):
    a, b = _granted_pair(net, impls)
    before = (len(a.cc.notices()), len(b.cc.notices()))
    n_rules = len(a.events("access_rules"))
    calls = len([c for c in net.reg.calls if c[1].endswith("/revocations")])
    _rules(net, 7, {(a, b): ALL_BITS, (b, a): ALL_BITS})              # seq moves, nothing else
    # both proxies fetched the new list (each long-poll answers at once on the seq move)
    assert wait_for(lambda: len([c for c in net.reg.calls if c[1].endswith("/revocations")]) >= calls + 2)
    time.sleep(1.5)
    assert (len(a.cc.notices()), len(b.cc.notices())) == before
    assert len(a.events("access_rules")) == n_rules


def _ups(c):
    return len(c.events("mesh_link_up"))


def _rules_back_after_the_rollback(c, ups_before):
    """`c` accepted rev 7 after it refused the rolled-back rev 6, still holds rev 7 (its latest access_rules entry),
    and its mesh link is up again: a `mesh_link_up` since rev 6 was posted, and none of its own `mesh_link_refused`
    closes after the last one. Read from the cell's own log, so it holds for both implementations."""
    ev = c.events()
    rules = [(i, e) for i, e in enumerate(ev) if e.get("ev") == "access_rules"]
    refused = [i for i, e in rules if e.get("ok") is False]
    if not refused or not rules[-1][1].get("ok") or rules[-1][1].get("policy_rev") != 7:
        return False
    if not [i for i, e in rules if i > refused[0] and e.get("ok") and e.get("policy_rev") == 7]:
        return False
    ups = [i for i, e in enumerate(ev) if e.get("ev") == "mesh_link_up"]
    closes = [i for i, e in enumerate(ev) if e.get("ev") == "mesh_link_refused"]
    return len(ups) > ups_before and (not closes or ups[-1] > closes[-1])


def _never_accepted_rev_6(*cells):
    """The strengthened negative: at no point did either cell log rev 6 as accepted (the log is append-only, so
    reading it at the end covers the whole run)."""
    return {c.name: [e for e in c.events("access_rules") if e.get("ok") and e.get("policy_rev") == 6] for c in cells}


def test_a_lower_policy_rev_fails_closed_and_the_session_is_told(net, impls):
    a, b = _granted_pair(net, impls, rev=7)
    ups = (_ups(a), _ups(b))
    _rules(net, 6, {(a, b): ALL_BITS, (b, a): ALL_BITS})              # a stale/rolled-back compile
    told = wait_for(lambda: [n for n in a.cc.notices() if RULES_UNAVAILABLE in n])
    assert told and told[0].startswith(NOTICE)
    # both cells fail closed on rev 6 (each from its own list), and the link between them closes
    assert wait_for(lambda: [e for e in a.events("access_rules") if e.get("ok") is False]
                    and [e for e in b.events("access_rules") if e.get("ok") is False])
    _rules(net, 7, {(a, b): ALL_BITS, (b, a): ALL_BITS})              # the right revision again
    # rev 7 accepted on BOTH cells and the link back up on both sides, before anything is sent: the send must not
    # race the rev-6 close (#3036 review, the C10 analysis)
    ok = wait_for(lambda: _rules_back_after_the_rollback(a, ups[0]) and _rules_back_after_the_rollback(b, ups[1]),
                  timeout=30)
    assert ok, (a.events("access_rules"), b.events("access_rules"), a.events("mesh_link_up"),
                b.events("mesh_link_up"), a.events("mesh_link_refused"), b.events("mesh_link_refused"))
    assert wait_for(lambda: a.mirror("bob") and b.mirror("alice"), timeout=30)
    a.send("bob", "rules back")
    hit = wait_for(lambda: b.cc.got("rules back"), timeout=20)
    assert hit and unwrap(hit[0][3])["body"] == "rules back"
    assert _never_accepted_rev_6(a, b) == {"alice": [], "bob": []}

