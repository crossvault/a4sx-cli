"""C02 delivery: a message from one session reaches the other, byte for byte, from the right mirror (conformance
plan §3 C02; spec.md A §2-§4 envelope and mirrors, B §28 receipts). Island (local mode) and mesh, every pair."""
from __future__ import annotations

import json
import time

from ._proc import MIRROR_CWD, NOTICE, msg_tag, unwrap, wait_for


def _flows(path, *pairs):
    flows = [{"id": f"f-{i}", "from_aid": a.aid, "to_aid": b.aid, "from_name": a.name, "to_name": b.name,
              "direction": "both", "replies": "allowed"} for i, (a, b) in enumerate(pairs)]
    tmp = str(path) + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"version": 1, "rev": 1, "flows": flows}, f)
    import os
    os.replace(tmp, path)


# ---- island (local mode) --------------------------------------------------------------------------------------------
def test_island_two_agents_find_each_other_and_deliver_both_ways(island, impls):
    a, b = island("alice", impls[0]), island("bob", impls[1])
    _flows(island.flows, (a, b))
    b.start()
    a.start()
    assert wait_for(lambda: a.mirror("bob") and b.mirror("alice"), timeout=30), (a.stderr(), b.stderr())
    rec = a.mirror("bob")
    assert rec["cwd"].startswith(MIRROR_CWD) and rec["name"] == "bob" and rec["pid"] != a.cc.pid
    a.send("bob", "island ping")
    hit = wait_for(lambda: b.cc.got("island ping"))
    assert hit
    pp, fr, attrs, text = hit[0]
    u = unwrap(text)
    assert u and u["from"] == "alice" and u["body"] == "island ping"
    assert attrs["from-name"].startswith("alice")
    assert pp == b.mirror("alice")["pid"]                      # written by bob's mirror of alice, not the proxy
    b.send("alice", "island pong")
    assert wait_for(lambda: a.cc.got("island pong"))


def test_island_registry_entry_goes_away_with_its_proxy(island, impls):
    a, b = island("alice", impls[0]), island("bob", impls[1])
    _flows(island.flows, (a, b))
    a.start()
    b.start()
    assert wait_for(lambda: a.mirror("bob"), timeout=30)
    b.stop()
    assert wait_for(lambda: a.mirror("bob") is None, timeout=30)   # bob's mirror at alice goes with bob
    assert not (island.reg / f"{b.proxy_id}.json").exists()


# ---- mesh -----------------------------------------------------------------------------------------------------------
def test_mesh_message_arrives_byte_exact_from_the_peer_mirror_and_is_confirmed_silently(net, impls):
    net.open()
    a, b = net.cell("alice", impls[0]), net.cell("bob", impls[1])
    net.linked(a, b)
    body = "hello «mesh» — line one\nline two\ttabbed"
    a.send("bob", body)
    hit = wait_for(lambda: b.cc.got("line two"))
    assert hit, b.stderr()[-2000:]
    pp, fr, attrs, text = hit[0]
    u = unwrap(text)
    assert u and u["from"] == "alice" and u["body"] == body
    assert attrs["from-name"].startswith("alice") and attrs.get("from-mode") == "prompting"
    assert attrs["from"].startswith("uds:")
    assert pp == b.mirror("alice")["pid"]
    sent = wait_for(lambda: a.events("sent"))
    assert sent and sent[-1]["to"] == "bob" and sent[-1]["rcpt"] is True
    mid = sent[-1]["msg_id"]
    assert u["tag"] == msg_tag(mid)                         # the tag names the sender's msg id
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="inbox"))
    assert wait_for(lambda: [r for r in a.deliveries() if r["msg_id"] == mid and r["status"] == "inbox"], timeout=10)
    time.sleep(0.5)
    assert a.cc.notices() == []                             # delivered: silence


def test_mesh_both_directions_and_many_messages_each_exactly_once(net, impls):
    """Each send is its own connection to a mirror, so arrival order is not part of the contract (measured: the
    Python proxy reorders back-to-back sends now and then); each message arrives exactly once."""
    net.open()
    a, b = net.cell("alice", impls[0]), net.cell("bob", impls[1])
    net.linked(a, b)
    for i in range(5):
        a.send("bob", f"a2b #{i}")
        b.send("alice", f"b2a #{i}")
    assert wait_for(lambda: len(b.cc.got("a2b #")) == 5 and len(a.cc.got("b2a #")) == 5)
    assert sorted(unwrap(f[3])["body"] for f in b.cc.got("a2b #")) == [f"a2b #{i}" for i in range(5)]
    assert sorted(unwrap(f[3])["body"] for f in a.cc.got("b2a #")) == [f"b2a #{i}" for i in range(5)]
    assert not [n for n in a.cc.notices() + b.cc.notices() if NOTICE in n]
