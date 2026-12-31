"""C03 flows and rate (local mode): who may message whom on one island, decided by the island's flows file at both
ends, and the per-link rate limit, as the sessions and the event log see it. Conformance plan §3 C03; spec.md A §4
(flows, denies, reply windows, widening notices), A §3.9 (refusals and their notices)."""
from __future__ import annotations

import json
import os
import time

from ._proc import NOTICE, msg_tag, unwrap, wait_for


def _write_flows(path, flows, denies=None):
    doc = {"version": 1, "rev": 1, "flows": flows, **({"denies": denies} if denies is not None else {})}
    tmp = str(path) + ".tmp"
    with open(tmp, "w") as f:
        json.dump(doc, f)
    os.replace(tmp, path)


def _flow(a, b, direction="both", replies="allowed"):
    return {"from_aid": a.aid, "to_aid": b.aid, "from_name": a.name, "to_name": b.name, "direction": direction,
            "replies": replies}


def _start(*cells):
    for c in cells:
        c.start()


def _sent(cell, to):
    s = wait_for(lambda: [e for e in cell.events("sent") if e["to"] == to])
    assert s, cell.stderr()[-1500:]
    return s[-1]


def test_links_and_mirrors_only_where_a_flow_exists(island, impls):
    a, b, c = island("alice", impls[0]), island("bob", impls[1]), island("carol", impls[0])
    _write_flows(island.flows, [_flow(a, b)])
    _start(a, b, c)
    assert wait_for(lambda: a.mirror("bob") and b.mirror("alice"), timeout=30), (a.stderr(), b.stderr())
    time.sleep(1.5)
    assert a.mirror("carol") is None and b.mirror("carol") is None
    assert c.mirror("alice") is None and c.mirror("bob") is None
    assert not c.events("link_up")                          # no flow: no link, so no announcement either
    assert (island.reg / f"{c.proxy_id}.json").exists()      # but carol is registered on the island
    up = a.events("link_up") + b.events("link_up")
    assert len(up) == 2 and {e["peer"] for e in up} == {a.proxy_id, b.proxy_id}
    assert {e["name"] for e in a.events("route")} == {"bob"} and {e["name"] for e in a.events("mirror_up")} == {"bob"}


def test_a_message_and_its_events_on_both_sides(island, impls):
    a, b = island("alice", impls[0]), island("bob", impls[1])
    _write_flows(island.flows, [_flow(a, b)])
    _start(a, b)
    assert wait_for(lambda: a.mirror("bob") and b.mirror("alice"), timeout=30)
    a.send("bob", "events please")
    assert wait_for(lambda: b.cc.got("events please"))
    sent = _sent(a, "bob")
    assert sent["via"] == b.proxy_id and sent["rcpt"] is True and sent["msg_id"].endswith("." + a.events("start")[0]["launch"])
    mid = sent["msg_id"]
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="inbox"))        # bob's receipt reached alice
    assert wait_for(lambda: b.outcomes(dir="in", msg_id=mid, status="inbox", peer="alice", peer_id=a.proxy_id))
    out = a.outcomes(msg_id=mid)
    assert [o["status"] for o in out] == ["sent", "inbox"] and all(o["dir"] == "out" and o["peer"] == "bob" for o in out)
    start = a.events("start")[0]
    assert start["aid"] == a.aid and start["island"] == "isl" and start["local"] is True
    time.sleep(0.5)
    assert a.cc.notices() == [] and b.cc.notices() == []


def test_one_way_with_replies_opens_a_reply_window_only_after_a_message(island, impls):
    a, b = island("alice", impls[0]), island("bob", impls[1])
    _write_flows(island.flows, [_flow(a, b, "one-way", "allowed")])
    _start(a, b)
    assert wait_for(lambda: a.mirror("bob"), timeout=30)
    time.sleep(1.0)
    assert b.mirror("alice") is None                       # bob may only answer, and nothing was said yet
    a.send("bob", "question")
    assert wait_for(lambda: b.cc.got("question"))
    assert wait_for(lambda: b.mirror("alice"), timeout=10)  # the window: bob may answer now
    b.send("alice", "answer")
    hit = wait_for(lambda: a.cc.got("answer"))
    assert hit and unwrap(hit[0][3])["from"] == "bob"


def test_one_way_without_replies_keeps_the_senders_row_only_for_its_receipt(island, impls):
    """bob may not answer, so alice's mirror at bob exists only while Claude Code's own receipt for the delivered
    message can still come (RCPT_SETTLE_S, shortened here by test_timing), then it goes."""
    a = island("alice", impls[0])
    b = island("bob", impls[1], extra_conf={"test_timing": {"rcpt_settle_s": 1}})
    _write_flows(island.flows, [_flow(a, b, "one-way", "none")])
    _start(a, b)
    assert wait_for(lambda: a.mirror("bob"), timeout=30)
    time.sleep(1.0)
    assert b.mirror("alice") is None
    a.send("bob", "no answer expected")
    assert wait_for(lambda: b.cc.got("no answer expected"))
    assert wait_for(lambda: b.mirror("alice") is None, timeout=10)
    assert b.events("test_timing") and b.events("test_timing")[0]["rcpt_settle_s"] == 1


def test_removing_the_flow_takes_the_mirrors_away_at_once(island, impls):
    a, b = island("alice", impls[0]), island("bob", impls[1])
    _write_flows(island.flows, [_flow(a, b)])
    _start(a, b)
    assert wait_for(lambda: a.mirror("bob") and b.mirror("alice"), timeout=30)
    _write_flows(island.flows, [])
    assert wait_for(lambda: a.mirror("bob") is None and b.mirror("alice") is None, timeout=15)
    assert wait_for(lambda: a.events("mirror_down") and b.events("mirror_down"), timeout=5)


def test_a_new_flow_is_announced_once_from_the_new_peers_mirror(island, impls):
    a, b = island("alice", impls[0]), island("bob", impls[1])
    _write_flows(island.flows, [])
    _start(a, b)
    time.sleep(1.0)
    _write_flows(island.flows, [_flow(a, b)])
    assert wait_for(lambda: a.mirror("bob") and b.mirror("alice"), timeout=30)
    note = wait_for(lambda: [f for f in a.cc.frames() if (f[3] or "").startswith("a4sx: new peer allowed: bob")])
    assert note, a.events()[-20:]
    pp, fr, attrs, body = note[0]
    assert body.startswith("a4sx: new peer allowed: bob (both)\n[a4sx msg ") and attrs["from-name"] == "bob (proxy notice)"
    assert pp == a.mirror("bob")["pid"]
    assert a.events("flow_widened") and a.events("widening_notice")
    time.sleep(1.0)
    assert len([f for f in a.cc.frames() if (f[3] or "").startswith("a4sx: new peer allowed")]) == 1


def test_an_invalid_flows_file_denies_everyone_and_says_so_once(island, impls):
    a, b = island("alice", impls[0]), island("bob", impls[1])
    _write_flows(island.flows, [_flow(a, b)])
    _start(a, b)
    assert wait_for(lambda: a.mirror("bob") and b.mirror("alice"), timeout=30)
    with open(island.flows, "w") as f:
        f.write('{"version": 1, "flows": [{"from_aid": "*", "to_aid": "*"}]}')
    assert wait_for(lambda: a.mirror("bob") is None and b.mirror("alice") is None, timeout=15)
    want = ("[a4sx ipc-proxy notice] the island flows file is not a valid flows document, so every peer is denied "
            "until it is fixed (run `a4sx mesh flows` from your own terminal).\n[a4sx msg ")
    note = wait_for(lambda: [n for n in a.cc.notices() if n.startswith(want)])
    assert note
    assert [e for e in a.events("flows") if e["state"] == "invalid" and e.get("level") == "error"]
    time.sleep(2.5)
    assert len([n for n in a.cc.notices() if n.startswith(want)]) == 1


def test_a_local_deny_beats_a_flow_in_its_direction_only(island, impls):
    a, b = island("alice", impls[0]), island("bob", impls[1])
    _write_flows(island.flows, [_flow(a, b)], denies=[{"from_aid": a.aid, "to_aid": b.aid}])
    _start(a, b)
    assert wait_for(lambda: b.mirror("alice"), timeout=30)   # bob -> alice is still allowed
    time.sleep(1.0)
    assert a.mirror("bob") is None                          # alice -> bob is denied: no peer row for it
    b.send("alice", "from bob")
    assert wait_for(lambda: a.cc.got("from bob"))


def test_a_message_over_the_links_rate_is_refused_and_the_sender_is_told(island, impls):
    a = island("alice", impls[0])
    b = island("bob", impls[1], extra_conf={"rate": {"burst": 1, "per_min": 1}})
    _write_flows(island.flows, [_flow(a, b)])
    _start(a, b)
    assert wait_for(lambda: a.mirror("bob") and b.mirror("alice"), timeout=30)
    a.send("bob", "first one")
    assert wait_for(lambda: b.cc.got("first one"))
    a.send("bob", "second one")
    refused = wait_for(lambda: [n for n in a.cc.notices() if "was NOT delivered" in n])
    assert refused, a.events()[-10:]
    mid = [e for e in a.events("sent") if e["to"] == "bob"][-1]["msg_id"]
    assert refused[0] == ("your message to bob was NOT delivered: rate limited. Nothing reached bob.\n"
                          f"{NOTICE} [a4sx msg {msg_tag(mid)}]")
    assert wait_for(lambda: [e for e in a.events("nack_rx") if e["reason"] == "rate_limited" and e["msg_id"] == mid])
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="refused", reason="rate_limited"))
    assert wait_for(lambda: b.outcomes(dir="in", msg_id=mid, status="refused", reason="rate_limited"))
    assert not b.cc.got("second one")


def test_the_receiver_enforces_the_flows_even_when_the_sender_does_not(island, impls):
    """Both ends check every message: bob's proxy runs without its sender-side check (the test switch), so it sends
    to alice, whom it may not message; alice's proxy refuses it and bob's session hears why."""
    a = island("alice", impls[0])
    b = island("bob", impls[1], env={"A4SX_IPC_TEST_NO_SENDER_CHECKS": "1"})
    _write_flows(island.flows, [_flow(a, b, "one-way", "none")])
    _start(a, b)
    assert wait_for(lambda: b.mirror("alice"), timeout=30)   # no sender check: bob gets a row for alice
    b.send("alice", "not allowed this way")
    refused = wait_for(lambda: [n for n in b.cc.notices() if "was NOT delivered" in n])
    assert refused
    mid = [e for e in b.events("sent") if e["to"] == "alice"][-1]["msg_id"]
    assert refused[0] == ("your message to alice was NOT delivered: not allowed by the flow policy. "
                          f"Nothing reached alice.\n{NOTICE} [a4sx msg {msg_tag(mid)}]")
    assert wait_for(lambda: a.outcomes(dir="in", msg_id=mid, status="refused", reason="denied"))
    assert not a.cc.got("not allowed this way")
