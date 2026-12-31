"""C05/C06 holds on one island (local mode): Claude Code's own hold (crossSessionInbound, a mode mismatch) relayed to
the sender as receipts, and the agent host's per-message hold (AHP: hold / deliver / decline). The same cases as
test_c05_holds.py, over an island link instead of a mesh link, so they run against an implementation without mesh.
Conformance plan §3 C05, C06; spec.md A §5.2, A §5.3, A §6.1-§6.4."""
from __future__ import annotations

import json
import os
import sys
import time

import pytest

from ._proc import msg_tag, unwrap, wait_for

HELD = "received your message, but its agent has not seen it"
host_only = pytest.mark.skipif(sys.platform == "win32", reason="the host hold is Linux/macOS only")


def _pair(island, impls, host=False, **bob):
    a, b = island("alice", impls[0]), island("bob", impls[1], **bob)
    tmp = str(island.flows) + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"version": 1, "flows": [{"from_aid": a.aid, "to_aid": b.aid, "direction": "both"}]}, f)
    os.replace(tmp, island.flows)
    b.start(host=host)
    a.start()
    assert wait_for(lambda: a.mirror("bob") and b.mirror("alice"), timeout=30), (a.stderr(), b.stderr())
    return a, b


def _sent_id(cell, n=1):
    s = wait_for(lambda: len(cell.events("sent")) >= n and cell.events("sent"))
    assert s, cell.stderr()[-2000:]
    return s[n - 1]["msg_id"]


# ---- Claude Code's hold, relayed as receipts ------------------------------------------------------------------------
def test_held_by_the_receivers_setting_then_released(island, impls):
    a, b = _pair(island, impls, policy="hold", inbound_hint="hold")
    a.send("bob", "hold me then let go")
    assert wait_for(lambda: b.cc.got("hold me then let go"))
    mid = _sent_id(a)
    held = wait_for(lambda: [n for n in a.notices_for(mid) if HELD in n])
    assert held and "crossSessionInbound: hold" in held[0] and "hold me" not in held[0]
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="held", reason="setting"))
    b.cc.settle("delivered")
    rel = wait_for(lambda: [n for n in a.notices_for(mid) if "Your held message was approved on" in n])
    assert rel
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="released"))
    assert wait_for(lambda: b.outcomes(dir="in", msg_id=mid, status="released"))
    time.sleep(0.5)
    assert len([n for n in a.notices_for(mid) if HELD in n]) == 1


def test_held_then_expired(island, impls):
    a, b = _pair(island, impls, policy="hold", inbound_hint="hold")
    a.send("bob", "will expire in the hold")
    assert wait_for(lambda: b.cc.got("will expire in the hold"))
    mid = _sent_id(a)
    assert wait_for(lambda: [n for n in a.notices_for(mid) if HELD in n])
    b.cc.settle("expired")
    exp = wait_for(lambda: [n for n in a.notices_for(mid) if "was held and expired without approval" in n])
    assert exp and "--auto-allow-ipc-messages" in exp[0]
    assert wait_for(lambda: b.outcomes(msg_id=mid, status="expired"))


def test_held_then_denied_without_a_hint_claude_codes_receipt_tells(island, impls):
    a, b = _pair(island, impls, policy="hold")
    a.send("bob", "deny this one")
    assert wait_for(lambda: b.cc.got("deny this one"))
    mid = _sent_id(a)
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="held"))
    b.cc.settle("denied")
    den = wait_for(lambda: [n for n in a.notices_for(mid) if "your message was declined on" in n])
    assert den and "deny this one" not in den[0]


def test_mode_mismatch_hold_and_the_receipt_reaches_the_delivering_mirror(island, impls):
    a, b = _pair(island, impls, policy="bypass", inbound_hint="bypass")
    a.send("bob", "to an unattended cell")
    assert wait_for(lambda: b.cc.got("to an unattended cell"))
    mid = _sent_id(a)
    held = wait_for(lambda: [n for n in a.notices_for(mid) if HELD in n])
    assert held and "different permission mode" in held[0]
    assert wait_for(lambda: [e for e in b.cc.lines() if e.get("receipt_sent") == "held"])
    assert not [e for e in b.cc.lines() if "receipt_refused" in e]


# ---- the agent host's per-message hold (AHP) ------------------------------------------------------------------------
@host_only
def test_host_hold_holds_until_deliver_then_exactly_that_one(island, impls):
    a, b = _pair(island, impls, host=True)
    host = b.host
    a.send("bob", "first of two")
    a.send("bob", "second of two")
    ev = wait_for(lambda: len(host.held()) == 2 and host.held())
    assert ev, b.stderr()[-2000:]
    by_body = {unwrap(e["text"])["body"]: e for e in ev}
    one, two = by_body["first of two"], by_body["second of two"]
    assert set(one) == {"ev", "id", "from", "where", "mode", "at", "text"} and one["from"] == "alice"
    assert one["where"] is None and one["mode"] == "prompting"
    time.sleep(1.0)
    assert b.cc.got("first of two") == [] and b.cc.got("second of two") == []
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
    assert host.ask("deliver", id=one["id"])["err"] == "unknown"
    assert wait_for(lambda: [n for n in a.cc.notices() if "Your held message was approved on" in n])
    assert b.events("host_held") and b.events("host_delivered")


@host_only
def test_host_decline_drops_it_and_the_sender_hears_denied(island, impls):
    a, b = _pair(island, impls, host=True)
    a.send("bob", "please decline me")
    item = wait_for(b.host.held)
    assert item
    item = item[0]
    assert b.host.ask("decline", id=item["id"])["ok"] is True
    assert wait_for(lambda: {"ev": "gone", "id": item["id"], "why": "declined"} in b.host.gone())
    mid = _sent_id(a)
    assert unwrap(item["text"])["tag"] == msg_tag(mid)
    assert wait_for(lambda: [n for n in a.notices_for(mid) if "your message was declined on" in n])
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="denied"))
    assert b.cc.got("please decline me") == []


@host_only
def test_host_channel_answers_echoing_rid_and_op(island, impls):
    a, b = _pair(island, impls, host=True)
    host = b.host
    assert host.ask("ping") == {"op": "ping", "rid": host.rid, "ok": True}
    assert host.ask("list") == {"op": "list", "rid": host.rid, "ok": True, "held": []}
    assert host.ask("deliver", id="nope") == {"op": "deliver", "rid": host.rid, "ok": False, "err": "bad_request"}
    assert host.ask("deliver", id="h_" + "0" * 16) == {"op": "deliver", "rid": host.rid, "ok": False, "err": "unknown"}
    assert host.ask("frob") == {"op": "frob", "rid": host.rid, "ok": False, "err": "bad_request"}


@host_only
def test_host_hold_an_undecided_message_expires_and_the_sender_is_told(island, impls):
    a, b = _pair(island, impls, host=True, extra_conf={"test_timing": {"host_hold_ttl_s": 1}})
    a.send("bob", "nobody decides")
    item = wait_for(b.host.held)
    assert item
    assert wait_for(lambda: {"ev": "gone", "id": item[0]["id"], "why": "expired"} in b.host.gone(), timeout=20)
    mid = _sent_id(a)
    exp = wait_for(lambda: [n for n in a.notices_for(mid) if "held for its person's decision" in n
                            and "no one decided" in n])
    assert exp and "nobody decides" not in exp[0]
    assert b.cc.got("nobody decides") == []


@host_only
def test_host_stopping_expires_what_it_holds_and_the_sender_is_told(island, impls):
    a, b = _pair(island, impls, host=True)
    a.send("bob", "held when bob stops")
    assert wait_for(b.host.held)
    mid = _sent_id(a)
    b.stop()
    stop = wait_for(lambda: [n for n in a.notices_for(mid) if "stopped (its a4sx agent host or the cell ended)" in n])
    assert stop
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="expired", reason="host_stop"))


@host_only
def test_host_control_fd_below_3_is_refused(impl, short_tmp):
    import subprocess
    from . import _impl
    from ._proc import proxy_env
    conf = short_tmp / "conf.json"
    conf.write_text("{}")   # checked before the config's contents are
    r = subprocess.run(_impl.proxy_cmd(impl) + ["run", "--config", str(conf), "--host-control-fd", "2"],
                       capture_output=True, text=True, timeout=30, env=proxy_env(short_tmp / "userrun"))
    assert r.returncode == 2
    assert r.stderr == "ipc-proxy: --host-control-fd takes an inherited fd of 3 or more (the agent host makes it)\n"


@host_only
def test_a_closed_host_channel_refuses_new_messages_and_keeps_none(island, impls):
    a, b = _pair(island, impls, host=True)
    b.host.close()
    assert wait_for(lambda: b.events("host_control_closed"), timeout=10)
    a.send("bob", "nobody can release this")
    mid = _sent_id(a)
    assert wait_for(lambda: b.events("host_hold_closed"))
    told = wait_for(lambda: [n for n in a.notices_for(mid) if "was NOT delivered" in n])
    assert told and "the agent or its proxy is offline" in told[0]
    assert wait_for(lambda: a.outcomes(msg_id=mid, status="refused", reason="offline"))
    assert b.cc.got("nobody can release this") == []


@host_only
def test_a_flow_removed_while_held_refuses_the_deliver(island, impls):
    a, b = _pair(island, impls, host=True)
    a.send("bob", "held, then no longer allowed")
    item = wait_for(b.host.held)
    assert item
    with open(island.flows, "w") as f:
        json.dump({"version": 1, "flows": []}, f)
    time.sleep(1.5)
    ans = b.host.ask("deliver", id=item[0]["id"])
    assert ans["ok"] is False and ans["err"] == "refused"
    assert wait_for(lambda: {"ev": "gone", "id": item[0]["id"], "why": "refused"} in b.host.gone())
    assert b.cc.got("held, then no longer allowed") == []
    assert b.events("host_refused")
