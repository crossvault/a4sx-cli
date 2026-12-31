"""ipc-proxy: access rules at the cell's end (specs/mesh-registry/v0.7 §26.5–§26.8; #1861 P2).

Adversarial first: the rules come only from the OWN mesh's verified list and fail closed on every defect (missing,
malformed, another cell's `sub`, a lower `policy_rev`, a stale list, an unknown mode); both ends check on their own;
local allows add nothing and local denies still win; R1 at the receiver from its OWN launch (missing = unattended)
even when the registry says attended; R3 with the starter's mandatory caps; an inbound handshake without a rule bit
is refused; every cell of another mesh is refused until P3. Then the launcher's launch-mode sources, the mint fields
(and the older registry), propagation through the fake registry, and two real proxies end to end.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import time
import types

import pytest
from tests._builders import load_python_module

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import (FAST, MESH, OTHER, StubHost, clean_store, ipc, make_proxy, nodes, reg,  # noqa: F401
                                 short_tmp, wait_for)  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
ME = "ins_" + "1" * 32
PEER_IID = "ins_" + "2" * 32
PEER_HEX = PEER_IID[4:]
PEER_AID = "I" + "P" * 43
ATT = {"permission_bypass": False, "auto_allow_ipc": False}
OUT, IN, IN_N, RTO, RFROM, RFROM_N = 1, 2, 4, 8, 16, 32


@pytest.fixture(autouse=True)
def _host_sync(monkeypatch):
    monkeypatch.setattr(StubHost, "request_sync", lambda self: None, raising=False)


def rules(peers=None, rev=1, attended=False, sub=ME):
    return {"v": 1, "sub": sub, "policy_rev": rev, "attended": attended, "peers": dict(peers or {})}


# ---- the claim (§26.5) ----------------------------------------------------------------------------------------
def test_the_rules_claim_is_checked_and_fails_closed():
    good = rules({PEER_HEX: OUT | IN})
    assert ipc.mesh_rules_ok(good, ME) == good
    bad = [None, "x", dict(good, v=2), dict(good, sub=PEER_IID), dict(good, sub=None), dict(good, policy_rev=-1),
           dict(good, policy_rev="3"), dict(good, policy_rev=True), dict(good, attended="yes"),
           dict(good, attended=None), dict(good, peers=[]), dict(good, peers={"ZZ": 1}),
           dict(good, peers={"A" * 32: 1}), dict(good, peers={PEER_HEX: "1"}),
           dict(good, peers={PEER_HEX: True}), dict(good, peers={PEER_HEX: -1}), dict(good, peers={PEER_HEX: 1 << 31}),
           dict(good, peers={ME[4:]: 1}),                                      # never a pair with itself
           dict(good, peers={f"{i:032x}": 1 for i in range(1, 1002)})]        # more than 1,000 cells
    for b in bad:
        assert ipc.mesh_rules_ok(b, ME) is None, b
    assert ipc.mesh_rules_ok(dict(good, policy_rev=4), ME, last_rev=5) is None      # a lower policy_rev: refused
    assert ipc.mesh_rules_ok(dict(good, policy_rev=5), ME, last_rev=5) is not None  # the same one is fine
    # unknown higher bits (P3 `via`) are kept but never widen anything
    r = ipc.mesh_rules_ok(rules({PEER_HEX: 64 | 4096}), ME)
    assert r is not None
    for cap in ("message", "reply"):
        for d in ("out", "in"):
            assert not ipc.grants_decision(r, ATT, PEER_HEX, True, cap, d)


def test_the_decision_table_at_both_ends():
    d = ipc.grants_decision
    r = rules({PEER_HEX: OUT})
    assert d(r, ATT, PEER_HEX, True, "message", "out")
    assert not d(r, ATT, PEER_HEX, True, "message", "in") and not d(r, ATT, PEER_HEX, True, "reply", "out")
    assert not d(r, ATT, "f" * 32, True, "message", "out")                  # a cell not in `peers`: default deny
    assert not d(None, ATT, PEER_HEX, True, "message", "out")               # no rules: nothing
    r = rules({PEER_HEX: IN}, attended=True)
    assert d(r, ATT, PEER_HEX, False, "message", "in")                      # attended by both views
    assert d(r, ATT, PEER_HEX, True, "message", "in")
    # R1 (§26.7): this cell's OWN launch counts it unattended -> another person's cell needs `in_named`, whatever
    # `rules.attended` says; a missing launch field counts as unattended
    for launch in (None, {}, {"permission_bypass": True, "auto_allow_ipc": False},
                   {"permission_bypass": False, "auto_allow_ipc": True}, {"permission_bypass": 0, "auto_allow_ipc": 0}):
        assert not d(r, launch, PEER_HEX, False, "message", "in"), launch
        assert d(r, launch, PEER_HEX, True, "message", "in")               # R1 never between one person's cells
        assert ipc.grants_refusal(r, launch, PEER_HEX, False, "message", "in") == "unattended"
    assert d(rules({PEER_HEX: IN | IN_N}, attended=True), None, PEER_HEX, False, "message", "in")
    # the registry's view says unattended: the `_named` bit too, even with an attended launch
    assert not d(rules({PEER_HEX: IN}, attended=False), ATT, PEER_HEX, False, "message", "in")
    # replies: reply_to when this cell answers, reply_from(_named) when it receives an answer
    assert d(rules({PEER_HEX: RTO}), ATT, PEER_HEX, True, "reply", "out")
    assert d(rules({PEER_HEX: RFROM}, attended=True), ATT, PEER_HEX, False, "reply", "in")
    assert not d(rules({PEER_HEX: RFROM}, attended=True), None, PEER_HEX, False, "reply", "in")
    assert d(rules({PEER_HEX: RFROM | RFROM_N}, attended=True), None, PEER_HEX, False, "reply", "in")
    assert ipc.grants_refusal(None, ATT, PEER_HEX, True, "message", "in") == "rules_unavailable"
    assert ipc.grants_refusal(rules(), ATT, PEER_HEX, True, "message", "out") == "not_granted"


# ---- R3 (§26.8): the conversation tables --------------------------------------------------------------------
class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


P = (MESH, PEER_IID)


def test_the_starter_picks_the_conv_and_keeps_one_open_per_target():
    c = ipc.MeshConvs(Clock())
    a = c.start(P)
    assert ipc.MESH_CONV_RE.match(a) and c.start(P) == a                    # reused while open
    assert c.start((MESH, "ins_" + "3" * 32)) != a                          # another target, another conv
    assert not c.reply_ok(P, "0" * 26, consume=True)                        # a conv it never started
    assert not c.reply_ok((MESH, "ins_" + "3" * 32), a, consume=True)       # the same conv from another cell


def test_the_starter_caps_a_modified_replier():
    clk = Clock()
    c = ipc.MeshConvs(clk)
    a = c.start(P)
    clk.t += 59 * 60
    assert c.reply_ok(P, a, consume=True)                                   # 59 min after the starter's message
    clk.t += 59 * 60
    assert not c.reply_ok(P, a, consume=True)                               # replies don't extend it: cut off at 1 h
    b = c.start(P)
    assert b != a                                                           # the next message opens a new conv
    # the 21st reply of a conversation is refused, and the 20th ended it
    for _ in range(20):
        assert c.reply_ok(P, b, consume=True)
    assert not c.reply_ok(P, b, consume=True)
    assert c.start(P) not in (a, b)
    # only the starter's own messages extend it, and never past 24 h
    clk2 = Clock()
    c2 = ipc.MeshConvs(clk2)
    x = c2.start(P)
    for _ in range(25):
        clk2.t += 3500
        assert c2.start(P) in (x,) or clk2.t - 1000.0 >= 86400
    assert c2.start(P) != x


def test_the_61st_reply_per_hour_from_one_replier_is_refused():
    clk = Clock()
    c = ipc.MeshConvs(clk)
    n = 0
    for _ in range(3):
        conv = c.start(P)
        for _ in range(20):
            assert c.reply_ok(P, conv, consume=True)
            n += 1
    assert n == 60
    conv = c.start(P)
    assert not c.reply_ok(P, conv, consume=True)                            # 61st within the hour
    clk.t += 3600
    assert c.reply_ok(P, c.start(P), consume=True)                          # the next hour


def test_the_replier_table_its_budget_and_expiry():
    clk = Clock()
    c = ipc.MeshConvs(clk)
    assert c.reply_conv(P, consume=True) is None                            # nothing started: no reply
    c.seen(P, "not a conv!")
    assert c.reply_conv(P, consume=False) is None                           # a malformed conv is never noted
    c.seen(P, "A" * 26)
    clk.t += 10
    c.seen(P, "B" * 26)
    assert c.reply_conv(P, consume=False) == "B" * 26                       # the most recent open one
    for _ in range(20):
        assert c.reply_conv(P, consume=True) == "B" * 26
    assert c.reply_conv(P, consume=True) == "A" * 26                        # B used its 20; A still open
    clk.t += 3600
    assert c.reply_conv(P, consume=True) is None                            # 1 h after the last inbound message
    # at most 60 replies per hour to one starter, across conversations; at most 10 open per starter
    clk.t += 7200
    for i in range(12):
        c.seen(P, f"{i:026d}")
    assert len([k for k in c.received if k[0] == P]) == 10
    sent = 0
    while c.reply_conv(P, consume=True) is not None:
        sent += 1
    assert sent == 60


def test_a_reply_goes_only_to_the_cell_that_wrote():
    c = ipc.MeshConvs(Clock())
    c.seen(P, "H" * 26)
    sibling = (MESH, "ins_" + "4" * 32)                                     # the same person's other cell
    assert c.reply_conv(sibling, consume=True) is None
    assert c.reply_conv((OTHER, PEER_IID), consume=True) is None            # the same id in another mesh
    assert c.reply_conv(P, consume=True) == "H" * 26


def test_the_tables_are_bounded_and_end_on_tightening_and_restart():
    c = ipc.MeshConvs(Clock())
    for i in range(c.CONV_MAX + 50):
        c.start((MESH, f"ins_{i:032x}"))
        c.seen((MESH, f"ins_{i:032x}"), "C" * 26)
    assert len(c.started) == c.CONV_MAX and len(c.received) == c.CONV_MAX
    assert (MESH, f"ins_{0:032x}") not in c.open_to                         # the least recently used ended first
    assert c.end_where(lambda p: p[1].endswith("1"), lambda p: True)
    assert not c.received and all(not k[0][1].endswith("1") for k in c.started)
    assert not ipc.MeshConvs().started                                      # a restart starts empty


# ---- MeshMode against the fake registry ----------------------------------------------------------------------
def grants_doc(cells, rev=1, mode="grants"):
    return {"mode": mode, "policy_rev": rev, "cells": cells}


def test_the_mint_carries_features_launch_id_and_launch_mode(nodes, reg):
    a = nodes("alice", launch={"permission_bypass": False, "auto_allow_ipc": True})
    b = nodes("bob")
    ma = [m for m in reg.mints if m.get("instance_id") == a.iid]
    mb = [m for m in reg.mints if m.get("instance_id") == b.iid]
    assert ma[0]["features"] == ["rules"] and ma[0]["launch_mode"] == {"permission_bypass": False, "auto_allow_ipc": True}
    assert "launch_mode" not in mb[0]                                       # not started by the launcher: omitted
    assert len(ipc.mesh_b64u_decode(ma[0]["launch_id"])) == 16 and ma[0]["launch_id"] != mb[0]["launch_id"]
    a.mint()
    assert [m for m in reg.mints if m.get("instance_id") == a.iid][-1]["launch_id"] == ma[0]["launch_id"]


def test_the_mint_reports_the_harness_only_when_told(nodes, reg):
    """v0.12.23 §38.4: the harness the launcher or attaching client named; a proxy told nothing sends nothing (the
    registry shows `generic`)."""
    a = nodes("alice", harness="agy")
    b = nodes("bob")
    ma = [m for m in reg.mints if m.get("instance_id") == a.iid]
    mb = [m for m in reg.mints if m.get("instance_id") == b.iid]
    assert ma[0]["harness"] == "agy" and "harness" not in mb[0]
    a.mint()
    assert [m for m in reg.mints if m.get("instance_id") == a.iid][-1]["harness"] == "agy"


def test_an_older_registry_refusing_harness_keeps_the_other_mint_fields(nodes, reg):
    """v0.12.23 §38.4: a registry before v0.12.23 refuses `harness`: minted again at once without it, never sent again
    in this launch, and NOT the pre-v0.7 fallback (features, launch id and launch mode stay)."""
    reg.mint_harness = False
    a = nodes("alice", harness="claude", launch={"permission_bypass": False, "auto_allow_ipc": False})
    mine = [m for m in reg.mints if m.get("instance_id") == a.iid]
    assert mine[0]["harness"] == "claude" and "harness" not in mine[1]
    assert mine[1]["features"] == ["rules"] and mine[1]["launch_mode"] and mine[1]["launch_id"] == mine[0]["launch_id"]
    assert a.mint_compat is False and a.harness_refused is True and a.token
    a.mint()
    assert "harness" not in [m for m in reg.mints if m.get("instance_id") == a.iid][-1]   # remembered
    assert a.host.ev("mint_fields_refused")


def test_the_reported_harness_option():
    assert ipc.mesh_reported_harness("agy", None) == "agy"
    assert ipc.mesh_reported_harness("my-harness-2", "grok") == "my-harness-2"     # the label wins over the kind
    assert ipc.mesh_reported_harness(None, "grok") == "grok"
    assert ipc.mesh_reported_harness(None, "claude-attach") == "claude"
    assert ipc.mesh_reported_harness(None, "claude-stream") == "claude"
    assert ipc.mesh_reported_harness(None, None) is None                            # told nothing: nothing
    for bad in ("generic", "Claude", "", "-x", "a" * 33, "agy cli", "agy\n", "\u0430gy"):
        with pytest.raises(SystemExit):
            ipc.mesh_reported_harness(bad, None)
    assert ipc.mesh_capabilities()["harness_label"] is True


def test_harness_label_without_mesh_is_refused(capsys):
    with pytest.raises(SystemExit) as ei:
        ipc.main_run(["--harness-label", "agy"])
    assert ei.value.code == ipc.EXIT_CONFIG
    assert ("--harness-label only works with --mesh. Pass --mesh <mesh_id> or drop --harness-label. "
            "Nothing was changed.") in capsys.readouterr().err


def test_an_older_registry_gets_the_instance_id_only(nodes, reg):
    reg.mint_fields = False
    a = nodes("alice")
    mine = [m for m in reg.mints if m.get("instance_id") == a.iid]
    assert set(mine[0]) > {"instance_id"} and set(mine[1]) == {"instance_id"}
    a.mint()
    assert set([m for m in reg.mints if m.get("instance_id") == a.iid][-1]) == {"instance_id"}   # remembered
    assert a.host.ev("mint_fields_refused")


def test_client_update_required_stops_mesh_mode_with_one_clear_line(nodes, reg, capsys):
    reg.mint_refuse = (409, "client_update_required")
    a = nodes("alice", start=False)
    a._bootstrap()
    assert a.stopped
    assert len([m for m in reg.mints]) == 1                                 # no retry storm
    assert ("mesh-client-update", ipc.MESH_TEXT_CLIENT_UPDATE) in a.host.local
    assert "a4sx update" in capsys.readouterr().err


def test_rules_fail_closed_on_every_defect(nodes, reg):
    reg.grants[MESH] = grants_doc({})
    a = nodes("alice", wants=False)
    assert wait_for(lambda: a.grants_on())
    reg.set_grants(MESH, grants_doc({a.iid: {"attended": True, "peers": {PEER_HEX: OUT}}}, rev=5))
    assert wait_for(lambda: a.rules_now() is not None and a.rules_now()["policy_rev"] == 5)
    assert a.grants_link_ok(MESH, PEER_IID) is True and a.grants_link_ok(OTHER, PEER_IID) is False
    for raw in ("missing", {"v": 2}, dict(rules({PEER_HEX: OUT}, rev=6), sub=PEER_IID), rules({PEER_HEX: OUT}, rev=4)):
        reg.rules_raw[a.iid] = raw if raw == "missing" or raw.get("sub") != ME else dict(raw, sub=a.iid)
        if isinstance(raw, dict) and raw.get("policy_rev") == 4:
            reg.rules_raw[a.iid] = dict(raw, sub=a.iid)                     # its own sub, a LOWER policy_rev
        reg.set_grants(MESH, reg.grants[MESH])
        assert wait_for(lambda: a.rules_now() is None), raw
        assert a.grants_link_ok(MESH, PEER_IID) is False
        assert a.grants_check(PEER_AID, None, "message", "out") == "rules_unavailable"
        reg.rules_raw.pop(a.iid)
        reg.set_grants(MESH, grants_doc({a.iid: {"peers": {PEER_HEX: OUT}}}, rev=7))
        assert wait_for(lambda: a.rules_now() is not None)
    # the harness was told, once per outage (not once per list)
    told = [t for k, t in a.host.local if k == "rules_unavailable"]
    assert told and all(t == ipc.MESH_TEXT_RULES_UNAVAILABLE for t in told) and len(told) == 4
    # a stale list: refused; an unknown mode: refused, never a preset
    a.lists[MESH] = dict(a.lists[MESH], exp=int(time.time()) - 1)
    assert a.rules_now() is None
    reg.set_grants(MESH, grants_doc({a.iid: {"peers": {PEER_HEX: OUT}}}, rev=8, mode="tomorrow"))
    assert wait_for(lambda: a.lists[MESH].get("policy_mode") == "tomorrow")
    assert a.grants_on() and a.rules_now() is None
    # back to a preset (a confirmed human decision on the registry): v0.4 rules again
    reg.set_grants(MESH, None)
    assert wait_for(lambda: not a.grants_on()) and a.grants_link_ok(MESH, PEER_IID) is None


def test_new_rules_arrive_within_seconds(nodes, reg):
    reg.grants[MESH] = grants_doc({})
    a = nodes("alice", wants=False)
    assert wait_for(lambda: a.grants_on())
    t0 = time.monotonic()
    reg.set_grants(MESH, grants_doc({a.iid: {"peers": {PEER_HEX: OUT}}}, rev=2))
    assert wait_for(lambda: (a.rules_now() or {}).get("policy_rev") == 2, timeout=60)
    assert time.monotonic() - t0 < 10                                       # long poll: seconds, bound 60 s


def test_an_inbound_handshake_without_a_rule_bit_is_refused(nodes, reg):
    reg.grants[MESH] = grants_doc({})
    a = nodes("alice", start=False)
    b = nodes("bob", start=False)
    for m in (a, b):
        m.start()
        assert m.started.wait(15)
    a, b = sorted((a, b), key=lambda m: m.iid)            # the lower instance id dials (§8.3)
    # a may message b; b's rules give the pair nothing: b refuses a's hello, nothing of b's is sent
    reg.set_grants(MESH, grants_doc({a.iid: {"peers": {b.iid[4:]: OUT}}, b.iid: {"peers": {}}}, rev=2))
    assert wait_for(lambda: a.rules_now() and b.rules_now() is not None and a.rules_now()["policy_rev"] == 2)
    assert wait_for(lambda: [e for e in b.host.ev("mesh_handshake_refused") if e.get("reason") == "not_granted"]
                    and [e for e in a.host.ev("dial_refused") if e.get("reason") == "not_granted"], timeout=15), (
        a.host.ev("dial_failed")[:3], b.host.ev("mesh_handshake_refused")[:1])
    assert b.iid not in a.direct and a.iid not in b.direct
    # both get a bit: the link comes up; a tightening takes it down at the next list
    reg.set_grants(MESH, grants_doc({a.iid: {"peers": {b.iid[4:]: OUT | RFROM}},
                                     b.iid: {"peers": {a.iid[4:]: IN | RTO}}}, rev=3))
    assert wait_for(lambda: b.iid in a.direct and a.iid in b.direct, timeout=20)
    reg.set_grants(MESH, grants_doc({a.iid: {"peers": {}}, b.iid: {"peers": {}}}, rev=4))
    assert wait_for(lambda: b.iid not in a.direct and a.iid not in b.direct, timeout=15)


def test_every_cell_of_another_mesh_is_refused_until_p3(nodes, reg):
    reg.grants[MESH] = grants_doc({})
    a = nodes("alice", wants=False)
    assert wait_for(lambda: a.grants_on())
    reg.set_grants(MESH, grants_doc({a.iid: {"peers": {PEER_HEX: OUT | IN}}}, rev=2))
    assert wait_for(lambda: a.rules_now() is not None and a.rules_now()["policy_rev"] == 2)
    fed = types.SimpleNamespace(mesh_link=True, alive=True, info={"aud": OTHER, "sub": PEER_IID, "mbr": "mbr_x"})
    for cap in ("message", "reply"):
        for d in ("out", "in"):
            assert a.grants_check(PEER_AID, {"link": fed}, cap, d) == "not_granted"
    assert a.grants_link_ok(OTHER, PEER_IID) is False


# ---- the Proxy's decisions (both ends, local flows, R1, R3) ----------------------------------------------------
class FakeLink:
    mesh_link, via = True, False

    def __init__(self, peer, aid, mbr, aud=MESH):
        self.peer, self.alive, self.kind = peer, True, "tls"
        self.entry = {"aid": aid, "name": "bob"}
        self.info = {"aud": aud, "sub": peer, "mbr": mbr, "aid": aid}
        self.sent = []

    def take(self):
        return True

    def send(self, fr):
        self.sent.append(fr)
        return True


def grants_proxy(tmp, peers_bits, attended=False, launch=None, flows=()):
    flows_file = tmp / "flows.json"
    flows_file.write_text(json.dumps({"version": 1, "rev": 1, "flows": list(flows), "denies": []}))
    q = make_proxy(tmp, "erin", flows=None, flows_file=str(flows_file))
    m = ipc.MeshMode(StubHost("erin"), {"mesh_id": MESH, "tier": "reduced", "registry": "http://127.0.0.1:9",
                                        "key": "k", "key_root": str(tmp / "keys"), "agent": "erin",
                                        "launch": launch, "timing": FAST})
    m.host = q
    m.iid = ME
    now = int(time.time())
    m.lists[MESH] = {"aud": MESH, "seq": 2, "mesh_status": "active", "entries": [], "feds": {}, "kids_revoked": [],
                     "iat": now, "exp": now + 900, "policy_mode": "grants", "traffic": "closed",
                     "rules": rules(peers_bits, attended=attended)}
    m.token_claims = {"mbr": "mbr_me", "exp": now + 600, "iat": now}
    m.rules = ipc.mesh_rules_ok(m.lists[MESH]["rules"], ME)
    q.mesh = m
    q.by_name["bob"] = PEER_AID
    q.mesh_aids.add(PEER_AID)
    m.peers[PEER_IID] = {"mesh_id": MESH, "instance_id": PEER_IID, "aid": PEER_AID, "candidates": []}
    q.flows.poll()
    return q, m, flows_file


def msg(link, conv=None, reply=False, mid="m-1"):
    fr = {"v": 1, "op": "msg", "msg_id": mid, "origin_proxy": link.peer,
          "from": {"aid": link.entry["aid"], "name": "bob"}, "to": {"aid": "I" + "M" * 43, "name": "erin"},
          "hop": {"ttl": 16, "count": 1, "path": [link.peer]}, "body": "hi"}
    if conv:
        fr["conv"] = conv
    if reply:
        fr["reply"] = True
    return fr


def nacks(link):
    return [f.get("reason") for f in link.sent if f.get("op") == "nack"]


def receive(q, link, fr):
    q.routes[link.entry["aid"]] = {"name": "bob", "origin": link.peer, "slots": {"s1": {"launch": "x"}}, "link": link}
    q._me = lambda _l: ("I" + "M" * 43, ME)
    q.on_msg(link, fr)
    return nacks(link)


def test_the_receiver_refuses_without_in_and_says_why(short_tmp):
    q, m, _ = grants_proxy(short_tmp, {PEER_HEX: OUT}, launch=ATT, attended=True)
    link = FakeLink(PEER_IID, PEER_AID, "mbr_bob")
    assert receive(q, link, msg(link, conv="C" * 26)) == ["not_granted"]   # we may send; bob may not send to us
    assert q.flow("erin", "bob") == "direct" and q.flow("bob", "erin") is None
    m.rules = ipc.mesh_rules_ok(rules({PEER_HEX: IN}, attended=True), ME)
    link.sent.clear()
    assert receive(q, link, msg(link, conv="C" * 26, mid="m-2")) == ["offline"]   # through every check; no harness
    # the wire answer is gate_refused with the reason (§26.6), never the peer's text
    ml = types.SimpleNamespace(sent=[], peer="x")
    ipc.MeshLink.send(types.SimpleNamespace(send_t=lambda fr: ml.sent.append(fr) or True, proxy=q, peer="x"),
                      {"op": "nack", "reason": "unattended", "msg_id": "m-3"})
    assert ml.sent == [{"t": "notice", "code": "gate_refused", "reason": "unattended", "msg_id": "m-3"}]


def test_r1_uses_the_receivers_own_launch(short_tmp):
    bits = {PEER_HEX: IN}                                                    # `in` but not `in_named`
    # enforcement review 5 (§26.18): another person's sender learns only "not granted", never this launch's mode
    for launch, want in ((None, ["not_granted"]), ({"permission_bypass": True, "auto_allow_ipc": False}, ["not_granted"]),
                         ({"permission_bypass": False, "auto_allow_ipc": True}, ["not_granted"]), (ATT, ["offline"])):
        d = short_tmp / f"r1-{len(os.listdir(short_tmp))}"
        d.mkdir()
        q, _m, _ = grants_proxy(d, bits, attended=True, launch=launch)
        link = FakeLink(PEER_IID, PEER_AID, "mbr_bob")
        assert receive(q, link, msg(link)) == want, launch
        same = FakeLink(PEER_IID, PEER_AID, "mbr_me")                       # one person's cells: no R1
        assert receive(q, same, msg(same, mid="m-9")) == ["offline"]


def test_local_allows_add_nothing_and_local_denies_still_win(short_tmp):
    q, m, flows_file = grants_proxy(short_tmp, {}, flows=[])
    flows_file.write_text(json.dumps({"version": 1, "rev": 2, "flows": [
        {"id": "f-1", "from_aid": q.aid, "to_aid": PEER_AID, "direction": "both"}], "denies": []}))
    q.flows.poll()
    assert q.flow("erin", "bob") is None and q.flow("bob", "erin") is None and not q.want_link(PEER_AID)
    link = FakeLink(PEER_IID, PEER_AID, "mbr_bob")
    assert receive(q, link, msg(link)) == ["not_granted"]
    assert m.write_peer_view_rows_note() == ["f-1"]                          # `mesh flows` marks it inactive
    # the rules allow both ways; a local deny on this computer still wins, in both directions it names
    m.rules = ipc.mesh_rules_ok(rules({PEER_HEX: OUT | IN | IN_N}), ME)
    assert q.flow("erin", "bob") == "direct" and q.want_link(PEER_AID)
    flows_file.write_text(json.dumps({"version": 1, "rev": 3, "flows": [], "denies": [
        {"id": "d-1", "from_aid": PEER_AID, "to_aid": q.aid}]}))
    q.flows.poll()
    link.sent.clear()
    assert receive(q, link, msg(link, mid="m-2")) == ["local_deny"]
    assert q.flow("erin", "bob") == "direct" and q.want_link(PEER_AID)      # the other direction stays
    flows_file.write_text(json.dumps({"version": 1, "rev": 4, "flows": [], "denies": [
        {"id": "d-1", "from_aid": PEER_AID, "to_aid": q.aid}, {"id": "d-2", "from_aid": q.aid, "to_aid": PEER_AID}]}))
    q.flows.poll()
    assert not q.want_link(PEER_AID) and not q.want_mirror("bob")


def test_a_foreign_session_is_refused_and_its_allows_ignored(short_tmp):
    q, m, flows_file = grants_proxy(short_tmp, {PEER_HEX: OUT | IN | IN_N})
    flows_file.write_text(json.dumps({"version": 1, "rev": 2, "flows": [
        {"from_aid": q.aid, "to_aid": PEER_AID, "direction": "both"}], "denies": []}))
    q.flows.poll()
    m.peers[PEER_IID] = dict(m.peers[PEER_IID], mesh_id=OTHER)
    assert q.flow("erin", "bob") is None and not q.want_link(PEER_AID)
    link = FakeLink(PEER_IID, PEER_AID, "mbr_bob", aud=OTHER)
    assert receive(q, link, msg(link)) == ["not_granted"]


def test_r3_the_sender_end_picks_message_or_reply(short_tmp):
    q, m, _ = grants_proxy(short_tmp, {PEER_HEX: RTO | RFROM | RFROM_N | IN | IN_N}, launch=ATT)
    q.harness = lambda *_a: {"pid": 1}   # a message is noted only when a session could take it
    q.ensure_mirror = lambda _n: None
    link = FakeLink(PEER_IID, PEER_AID, "mbr_bob")
    q.routes[PEER_AID] = {"name": "bob", "origin": PEER_IID, "slots": {"s1": {"launch": "x"}}, "link": link}
    # no `out`: a reply only, and only inside a conversation bob started
    assert q._grants_may_send(m, "bob", PEER_AID) == "reply_closed" and not q.want_mirror("bob")
    assert receive(q, link, msg(link, conv="D" * 26)) == ["offline"]          # bob's message notes its conv
    assert q._grants_may_send(m, "bob", PEER_AID) is None and q.want_mirror("bob")
    why, conv, reply = q._grants_plan(m, PEER_AID, q.routes[PEER_AID])
    assert (why, conv, reply) == (None, "D" * 26, True)                       # the frame says `reply: true`
    # a `conv` alone never makes a frame a reply; a reply bob sends must be in a conversation WE started
    link.sent.clear()
    assert receive(q, link, msg(link, conv="E" * 26, reply=True, mid="m-5")) == ["reply_closed"]
    m.rules = ipc.mesh_rules_ok(rules({PEER_HEX: OUT | RFROM | RFROM_N}), ME)
    why, conv, reply = q._grants_plan(m, PEER_AID, q.routes[PEER_AID])
    assert why is None and reply is False and ipc.MESH_CONV_RE.match(conv)
    link.sent.clear()
    assert receive(q, link, msg(link, conv=conv, reply=True, mid="m-6")) == ["offline"]
    link.sent.clear()
    assert receive(q, link, msg(link, conv=conv, mid="m-7")) == ["not_granted"]   # not a reply: needs `in`


def test_tightening_ends_conversations_and_removes_the_row(short_tmp):
    q, m, _ = grants_proxy(short_tmp, {PEER_HEX: RTO | IN | IN_N}, launch=ATT)
    q.harness = lambda *_a: {"pid": 1}   # a message is noted only when a session could take it
    q.ensure_mirror = lambda _n: None
    link = FakeLink(PEER_IID, PEER_AID, "mbr_bob")
    receive(q, link, msg(link, conv="F" * 26))
    assert q.want_mirror("bob")
    m.lists[MESH] = dict(m.lists[MESH], seq=3, rules=rules({PEER_HEX: IN | IN_N}, rev=2))
    m.grants_seen = ("grants", "old")
    m.dial_wanted = lambda: None
    m.apply_rules()
    assert not m.convs.received and not q.want_mirror("bob")


def test_the_launch_mode_option_and_capabilities():
    assert ipc.mesh_parse_launch_mode("permission_bypass=0,auto_allow_ipc=1") == {"permission_bypass": False,
                                                                                  "auto_allow_ipc": True}
    for bad in ("", "permission_bypass=0", "permission_bypass=2,auto_allow_ipc=0", "x=1,y=0",
                "permission_bypass=0,permission_bypass=1", "permission_bypass=0,auto_allow_ipc=0,z=1"):
        assert ipc.mesh_parse_launch_mode(bad) is None, bad
    caps = ipc.mesh_capabilities()
    assert caps["rules"] is True and caps["launch_mode"] is True
    assert ipc.mesh_launch_unattended(None) and ipc.mesh_launch_unattended({"permission_bypass": False})
    assert not ipc.mesh_launch_unattended(ATT)


# ---- the launcher's launch mode (§26.7 "What sets the launch mode") -----------------------------------------
@pytest.fixture
def amdx(tmp_path, monkeypatch):
    mod = load_python_module(ROOT / "cli" / "amdx.py", "amdx_grants_p2", cache=False)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    (tmp_path / "claude").mkdir()
    (tmp_path / "proj" / ".claude").mkdir(parents=True)
    managed = tmp_path / "managed.json"
    monkeypatch.setattr(mod, "_mesh_managed_settings_paths", lambda: [str(managed)])
    return mod


def test_any_promptless_permission_mode_counts_even_when_a_later_one_prompts(amdx, tmp_path):
    """Delta review: `--permission-mode auto --permission-mode default` counts (any occurrence, as the registry)."""
    got = amdx._mesh_launch_mode(["--permission-mode", "auto", "--permission-mode", "default"], None,
                                 cwd=str(tmp_path / "proj"))
    assert got["permission_bypass"] is True


@pytest.mark.parametrize("flags", [["--dangerously-skip-permissions"], ["--allow-dangerously-skip-permissions"],
                                   ["--permission-mode", "bypassPermissions"], ["--permission-mode=BYPASSPERMISSIONS"],
                                   ["--permission-mode bypassPermissions"],    # a profile entry with two words
                                   ["--permission-mode", "auto"], ["--permission-mode=acceptEdits"]])   # review 2
def test_every_bypass_flag_sets_permission_bypass(amdx, tmp_path, flags):
    got = amdx._mesh_launch_mode(["--model", "x"] + flags, None, cwd=str(tmp_path / "proj"))
    assert got == {"permission_bypass": True, "auto_allow_ipc": False}


@pytest.mark.parametrize("layer", ["user", "project", "local", "managed"])
def test_every_settings_layer_with_bypass_counts(amdx, tmp_path, layer):
    path = {"user": tmp_path / "claude" / "settings.json", "project": tmp_path / "proj" / ".claude" / "settings.json",
            "local": tmp_path / "proj" / ".claude" / "settings.local.json", "managed": tmp_path / "managed.json"}[layer]
    assert amdx._mesh_launch_mode([], None, cwd=str(tmp_path / "proj"))["permission_bypass"] is False
    path.write_text(json.dumps({"permissions": {"defaultMode": "default"}}))
    assert amdx._mesh_launch_mode([], None, cwd=str(tmp_path / "proj"))["permission_bypass"] is False
    # enforcement review 2: every promptless mode counts (the safe direction): acceptEdits, auto, bypassPermissions
    for mode in ("acceptEdits", "auto"):
        path.write_text(json.dumps({"permissions": {"defaultMode": mode}}))
        assert amdx._mesh_launch_mode([], None, cwd=str(tmp_path / "proj"))["permission_bypass"] is True, mode
    # enforcement review 1: crossSessionInbound accept in ANY layer is auto-allow
    path.write_text(json.dumps({"crossSessionInbound": "accept"}))
    assert amdx._mesh_launch_mode([], None, cwd=str(tmp_path / "proj")) == {"permission_bypass": False,
                                                                          "auto_allow_ipc": True}
    path.write_text(json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}))
    assert amdx._mesh_launch_mode(["--permission-mode", "default"], None,
                                  cwd=str(tmp_path / "proj"))["permission_bypass"] is True


def test_an_unreadable_settings_layer_counts_as_bypass(amdx, tmp_path):
    p = tmp_path / "proj" / ".claude" / "settings.json"
    p.write_text("{not json")
    assert amdx._mesh_launch_mode([], None, cwd=str(tmp_path / "proj"))["permission_bypass"] is True
    p.unlink()
    p.mkdir()                                                               # not a regular file
    assert amdx._mesh_launch_mode([], None, cwd=str(tmp_path / "proj"))["permission_bypass"] is True
    p.rmdir()
    if os.geteuid() != 0:
        p.write_text("{}")
        p.chmod(0)
        assert amdx._mesh_launch_mode([], None, cwd=str(tmp_path / "proj"))["permission_bypass"] is True


def test_auto_allow_from_the_flag_and_the_config_key(amdx, tmp_path):
    a = types.SimpleNamespace(auto_allow_ipc_messages=True)
    assert amdx._mesh_launch_mode([], amdx._ipc_auto_allow_source(a, {}), cwd=str(tmp_path / "proj")) == \
        {"permission_bypass": False, "auto_allow_ipc": True}
    a = types.SimpleNamespace(auto_allow_ipc_messages=False)
    cfg = {"ipc": {"auto_allow_messages": True}}
    assert amdx._mesh_launch_mode([], amdx._ipc_auto_allow_source(a, cfg), cwd=str(tmp_path / "proj"))["auto_allow_ipc"]
    assert not amdx._mesh_launch_mode([], amdx._ipc_auto_allow_source(a, {}), cwd=str(tmp_path / "proj"))["auto_allow_ipc"]


def test_the_launcher_passes_the_launch_mode_to_a_proxy_that_takes_it(amdx, tmp_path, monkeypatch):
    key = tmp_path / "k.key"
    key.write_text("a4sx_lib_" + "t" * 32)
    key.chmod(0o600)
    path = "/x/ipc_proxy.py"
    pre = {"mesh": {"mesh_id": MESH, "tier": "reduced", "registry": "https://r.example", "key": str(key)},
           "name": "erin", "proxy_path": path, "launch_mode": {"permission_bypass": True, "auto_allow_ipc": False}}
    monkeypatch.setattr(amdx, "_mesh_open_key_fd", lambda k: os.open(str(key), os.O_RDONLY))
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, path, {"launch_mode": True})
    argv, fds, _tick = amdx._mesh_launch_parts(pre, ["proxy"], "/s.json", {})
    for fd in fds:
        os.close(fd)
    i = argv.index("--mesh-launch-mode")
    assert argv[i + 1] == "permission_bypass=1,auto_allow_ipc=0"
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, path, {})                    # an older proxy: no new flag
    argv, fds, _tick = amdx._mesh_launch_parts(pre, ["proxy"], "/s.json", {})
    for fd in fds:
        os.close(fd)
    assert "--mesh-launch-mode" not in argv


def test_the_launcher_labels_a_claude_code_cell_for_a_proxy_that_takes_it(amdx, tmp_path, monkeypatch):
    """v0.12.23 §38.4: a Claude Code launch says `claude`; another harness's --harness-kind names its own; an older
    proxy gets no label (its cell shows `generic`)."""
    key = tmp_path / "k.key"
    key.write_text("a4sx_lib_" + "t" * 32)
    key.chmod(0o600)
    path = "/x/ipc_proxy.py"
    pre = {"mesh": {"mesh_id": MESH, "tier": "reduced", "registry": "https://r.example", "key": str(key)},
           "name": "erin", "proxy_path": path}
    monkeypatch.setattr(amdx, "_mesh_open_key_fd", lambda k: os.open(str(key), os.O_RDONLY))

    def parts(proxy_argv, caps):
        monkeypatch.setitem(amdx._MESH_PROXY_CAPS, path, caps)
        argv, fds, _tick = amdx._mesh_launch_parts(pre, proxy_argv, "/s.json", {})
        for fd in fds:
            os.close(fd)
        return argv
    argv = parts(["proxy"], {"harness_label": True})
    assert argv[argv.index("--harness-label") + 1] == "claude"
    assert "--harness-label" not in parts(["proxy"], {})                                  # an older proxy
    assert "--harness-label" not in parts(["proxy", "--harness-kind", "grok"], {"harness_label": True})
    pre["harness"] = "codex"
    assert "--harness-label" not in parts(["proxy"], {"harness_label": True})            # not a Claude Code launch


# ---- two real proxies, access rules only -------------------------------------------------------------------------
def test_two_real_proxies_follow_the_rules_at_both_ends(short_tmp, reg):
    tmp_path = short_tmp
    reg.grants[MESH] = grants_doc({})
    ids = {n: ipc.MeshIdentity(ipc.mesh_key_dir(str(tmp_path / "keys"), n, MESH)) for n in ("alice", "bob")}
    pa = make_proxy(tmp_path, "alice", [])
    pb = make_proxy(tmp_path, "bob", [])
    for p in (pa, pb):
        p.harness_present = True
        p.conf["mesh"] = {"mesh_id": MESH, "tier": "reduced", "registry": reg.origin, "key": "a4sx_lib_" + "t" * 32,
                          "key_root": str(tmp_path / "keys"), "listen": ("127.0.0.1", 0), "allow_loopback": True,
                          "timing": FAST, "launch": dict(ATT)}
        p.start_mesh()

    def ev(p, kind):
        f = pathlib.Path(p.state) / "proxy.log"
        return [json.loads(x) for x in f.read_text().splitlines() if json.loads(x)["ev"] == kind] if f.exists() else []

    def send(mid, **extra):
        link = pa.links[pb.mesh.iid]
        frame = {"v": 1, "op": "msg", "msg_id": mid, "origin_proxy": pa.mesh.iid, "delivery": "any",
                 "to": {"aid": ids["bob"].aid, "slot": "s1", "launch": "x", "name": "bob"},
                 "from": {"aid": ids["alice"].aid, "slot": "s1", "launch": pa.launch, "name": "alice"},
                 "seq": 1, "epoch": 1, "ts": 0, "body": "hello", "sig": "",
                 "hop": {"ttl": 16, "count": 1, "path": [pa.mesh.iid]}, **extra}
        link.send(frame)
        return wait_for(lambda: [e for e in ev(pb, "drop") if e.get("msg_id") == mid])

    try:
        assert wait_for(lambda: pa.mesh.started.is_set() and pb.mesh.started.is_set())
        a_hex, b_hex = pa.mesh.iid[4:], pb.mesh.iid[4:]
        # same fake member? each registration gets its own member: R1 applies; bob's launch is attended and the
        # registry marked him attended, so `in` is enough
        reg.set_grants(MESH, grants_doc({pa.mesh.iid: {"attended": True, "peers": {b_hex: OUT | RFROM}},
                                         pb.mesh.iid: {"attended": True, "peers": {a_hex: IN | RTO}}}, rev=2))
        assert wait_for(lambda: pa.by_name.get("bob") == ids["bob"].aid and pb.by_name.get("alice") == ids["alice"].aid,
                        timeout=20), (ev(pa, "access_rules"), ev(pb, "access_rules"))
        assert pa.flow("alice", "bob") == "direct" and pb.flow("alice", "bob") == "direct"
        assert pb.flow("bob", "alice") == "reply" and not pb.want_mirror("alice")
        (got,) = send("g-1", conv="G" * 26)
        assert got["reason"] == "offline"                                   # through bob's checks; no harness here
        # bob loses `in` (keeps reply_to, so the link stays): alice's proxy still sends, bob's refuses
        reg.set_grants(MESH, grants_doc({pa.mesh.iid: {"attended": True, "peers": {b_hex: OUT | RFROM}},
                                         pb.mesh.iid: {"attended": True, "peers": {a_hex: RTO}}}, rev=3))
        assert wait_for(lambda: pb.mesh.rules_now() and pb.mesh.rules_now()["policy_rev"] == 3)
        (got,) = send("g-2", conv="G" * 26)
        assert got["reason"] == "not_granted"
        view = json.loads((pathlib.Path(pb.mesh.ident.dir) / "peers.json").read_text())
        assert view["policy_mode"] == "grants" and view["rules"] == "ok" and view["traffic"] == "closed"
        assert {r["instance_id"] for r in view["peers"]} <= {pa.mesh.iid}  # only cells with a bit (filtered)
    finally:
        for p in (pa, pb):
            if p.mesh:
                p.mesh.stop()


def test_mesh_flows_marks_allows_a_grants_mesh_ignores(amdx, tmp_path, monkeypatch, capsys):
    root = tmp_path / "keys"
    monkeypatch.setattr(amdx, "_mesh_key_root", lambda: str(root))
    d = root / "alice" / "mesh" / MESH
    d.mkdir(parents=True)
    for p in (root, root / "alice", root / "alice" / "mesh", d):
        os.chmod(p, 0o700)
    doc = {"v": 1, "mesh_id": MESH, "instance_id": ME, "peers": [], "traffic": "closed", "policy_mode": "grants",
           "rules": "ok", "inactive_flows": ["f-1"], "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    (d / "peers.json").write_text(json.dumps(doc))
    assert amdx._mesh_grants_inactive() == {"f-1": MESH}
    flows = {"version": 1, "rev": 3, "flows": [
        {"id": "f-1", "from_aid": "I" + "A" * 43, "to_aid": PEER_AID, "direction": "both", "from_name": "alice"},
        {"id": "f-2", "from_aid": "I" + "A" * 43, "to_aid": "I" + "C" * 43, "direction": "both"}], "denies": []}
    monkeypatch.setattr(amdx, "_mesh_island", lambda *a, **k: "isl")
    monkeypatch.setattr(amdx, "_mesh_secure_tree", lambda *a, **k: str(tmp_path))
    monkeypatch.setattr(amdx, "_mesh_read_flows", lambda path: flows)
    amdx.cmd_mesh_flows(types.SimpleNamespace(running=False, island=None, config=None, json=False))
    out = capsys.readouterr().out
    lines = {ln.split()[0]: ln for ln in out.splitlines() if ln.strip().startswith("f-")}
    assert lines["f-1"].endswith(f"(inactive: «{MESH}» uses access rules)")
    assert "inactive" not in lines["f-2"]
    assert amdx.MESH_TEXT_GRANTS_VIEW.format(agent="alice", mesh=MESH) in out
    doc["policy_mode"] = None
    (d / "peers.json").write_text(json.dumps(doc))
    assert amdx._mesh_grants_inactive() == {} and amdx._mesh_grants_views() == []


def test_an_island_handshake_without_a_rule_bit_is_refused(nodes, reg, short_tmp):
    """Two cells on one computer use the mesh like any pair (§26.15 finding 4): the island transport checks too."""
    reg.grants[MESH] = grants_doc({})
    isl = str(short_tmp)
    a = nodes("alice", listen=False, island="isl-x", island_dir=os.path.join(isl, "m"), start=False)
    b = nodes("bob", listen=False, island="isl-x", island_dir=os.path.join(isl, "m"), start=False)
    for m in (a, b):
        m.start()
        assert m.started.wait(15)
    a, b = sorted((a, b), key=lambda m: m.iid)
    reg.set_grants(MESH, grants_doc({a.iid: {"peers": {b.iid[4:]: OUT}}, b.iid: {"peers": {}}}, rev=2))
    assert wait_for(lambda: [e for e in b.host.ev("mesh_handshake_refused") if e.get("reason") == "not_granted"]
                    and [e for e in a.host.ev("dial_refused") if e.get("reason") == "not_granted"], timeout=15), (
        a.host.ev("dial_failed")[:3])
    assert b.iid not in a.direct and a.iid not in b.direct
    reg.set_grants(MESH, grants_doc({a.iid: {"peers": {b.iid[4:]: OUT}}, b.iid: {"peers": {a.iid[4:]: IN}}}, rev=3))
    la = wait_for(lambda: a.direct.get(b.iid), timeout=20)
    assert la is not None and la.kind == "island"



def test_the_received_table_gives_each_starter_a_fair_share(monkeypatch):
    """Enforcement review 7: a full table ends a conversation of the starter holding the MOST, so flooding cells end
    their own first and never push out another starter's."""
    clk = Clock()
    c = ipc.MeshConvs(clk)
    monkeypatch.setattr(ipc.MeshConvs, "CONV_MAX", 30)
    victim = (MESH, "ins_" + "9" * 32)
    c.seen(victim, "V" * 26)
    for n in range(5):                                       # five colluding cells, ten conversations each
        for i in range(10):
            clk.t += 1
            c.seen((MESH, f"ins_{n:032x}"), f"{n}{i:025d}".replace("0", "A")[:26])
    assert (victim, "V" * 26) in c.received and len(c.received) <= 30
    assert c.can_reply(victim)
