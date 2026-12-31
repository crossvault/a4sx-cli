"""L13: a cell that has just joined can be written to at once.

What happened (2026-12-22, access rules, a4sx 1.0.0): the sender was told "this cell may now message «new»", its link to
the new cell came up, the agent wrote, and only then the new cell's announcement (which makes the route) arrived. Between
link and route the proxy had no address for the name: the on-demand lookup leaves linked cells out, and the preset's check,
which has no say in a mesh with access rules, answered "not allowed by your flow policy". Nobody's rules had changed.
"""
from __future__ import annotations

import collections
import pathlib
import sys
import time
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_grants_p2 import (ATT, IN, IN_N, ME, MESH, OUT, PEER_AID, PEER_HEX, PEER_IID,  # noqa: E402,F401
                                      FakeLink, _host_sync, grants_proxy, ipc, rules, short_tmp)

RELAY = [{"kind": "relay"}]


@pytest.fixture
def cell(short_tmp):
    """A proxy whose mesh lets it message «new», which the registry lists; no link, no route yet."""
    q, m, _ = grants_proxy(short_tmp, {PEER_HEX: OUT | IN | IN_N}, launch=ATT)
    q.harness_present = True
    q.told = []
    q._say_from = lambda target, text, nid: q.told.append(text) or True
    q.routes.clear()
    q.by_name.clear()
    q.cells = {}
    q.mesh_aids.clear()
    m.host, m.relay_up, m.relay_on_demand, m.relay_od_seen, m.dormant = q, True, True, {}, {}
    m.direct, m.vias = {}, {}
    m.peers = {PEER_IID: {"instance_id": PEER_IID, "aid": PEER_AID, "name": "new", "mesh_id": MESH, "candidates": RELAY}}
    m.asked = []
    m.refresh_for_send = lambda: m.asked.append(1) and False
    m.relay_demand = lambda aid: None
    return q, m


def refused(q):
    return [r["reason"] for r in q.deliveries if r["status"] == "refused"]


def queued(q):
    return [i["mid"] for i in q.queues.get("new", ())]


def test_link_up_then_the_message_then_the_route(cell):
    """The order of the report, exactly."""
    q, m = cell
    link = FakeLink(PEER_IID, PEER_AID, "mbr_bob")
    link.path = "relay"
    m.direct[PEER_IID] = q.links[PEER_IID] = link              # 11:29:00.404 link up, no announcement yet
    assert m.on_demand_aid("new") is None and "new" not in q.by_name
    q._send_out("new", "hello", "M1")                          # 11:29:00.427 the agent's message
    assert refused(q) == [] and queued(q) == ["M1"] and m.asked == []
    assert q.told == []                                        # nothing alarming: the route is a moment away
    q.routes[PEER_AID] = {"name": "new", "origin": PEER_IID, "slots": {"s1": {"launch": "x"}}, "link": link}
    q.by_name["new"] = PEER_AID                                # 11:29:00.467 the route
    sent = []
    q._send_out = lambda name, body, mid, **kw: sent.append((name, body, mid))
    q.drain_queue("new")
    assert sent == [("new", "hello", "M1")] and not queued(q)


@pytest.mark.parametrize("why, change", [
    ("its record names no way yet", lambda m: m.peers[PEER_IID].update(candidates=[])),
    ("our own relay listen is coming up", lambda m: setattr(m, "relay_up", False))])
def test_a_listed_cell_without_a_way_yet_gets_its_messages_later(cell, why, change):
    q, m = cell
    change(m)
    q._send_out("new", "hello", "M1")
    assert refused(q) == [] and queued(q) == ["M1"], why


def test_the_mesh_rules_and_a_local_deny_still_refuse(cell):
    q, m = cell
    m.rules = ipc.mesh_rules_ok(rules({PEER_HEX: IN | IN_N}), ME)       # no `out`
    q._send_out("new", "hello", "M1")
    assert refused(q) == ["not_granted"] and not queued(q) and len(m.asked) == 1
    m.rules = ipc.mesh_rules_ok(rules({PEER_HEX: OUT | IN | IN_N}), ME)
    q.flows.denied = lambda a, b: True
    q._send_out("new", "hello", "M2")
    assert refused(q) == ["not_granted", "denied_sender_side"] and not queued(q)
    assert len(m.asked) == 1                                            # a local deny never asks the registry


def test_a_name_nobody_has_is_offline_never_a_matter_of_rules(cell):
    q, m = cell
    q._send_out("nobody", "hello", "M1")
    assert refused(q) == ["offline"]
    m.peers["ins_" + "3" * 32] = dict(m.peers[PEER_IID], instance_id="ins_" + "3" * 32, aid="I" + "Q" * 43)
    m.relay_up = False                                                  # two cells of one name: never a guess
    assert m.record_aid("new") is None
    q._send_out("new", "hello", "M2")
    assert refused(q) == ["offline", "offline"] and not queued(q)


def test_old_rules_are_fetched_once_before_the_refusal(cell):
    q, m = cell
    m.rules = ipc.mesh_rules_ok(rules({}), ME)

    def fresh():
        m.asked.append(1)
        m.rules = ipc.mesh_rules_ok(rules({PEER_HEX: OUT | IN | IN_N}, rev=2), ME)
        return True
    m.refresh_for_send = fresh
    q._send_out("new", "hello", "M1")
    assert refused(q) == [] and queued(q) == ["M1"] and len(m.asked) == 1
    q._send_out("new", "again", "M2")
    assert len(m.asked) == 1                                            # allowed: nothing to ask


def _refresher(answers):
    m = types.SimpleNamespace(events=[], polls=[])
    import threading
    m.lock = threading.RLock()
    m.event = lambda ev, **k: m.events.append((ev, k))

    def poll(name):
        def go(**kw):
            m.polls.append((name, kw))
            if isinstance(answers.get(name), Exception):
                raise answers[name]
        return go
    m.poll_revocations, m.poll_peers = poll("rules"), poll("peers")
    m.refresh_for_send = types.MethodType(ipc.MeshMode.refresh_for_send, m)
    return m


def test_the_fetch_is_rare_short_and_survives_a_registry_that_fails(monkeypatch):
    m = _refresher({})
    assert m.refresh_for_send() is True and m.polls == [("rules", {"wait": 0}), ("peers", {"wait": 0, "diff": True})]
    assert m.refresh_for_send() is False and len(m.polls) == 2          # not again within SEND_REFRESH_EVERY_S
    m.send_refresh_at -= ipc.SEND_REFRESH_EVERY_S
    assert m.refresh_for_send() is True and len(m.polls) == 4
    bad = _refresher({"rules": ipc.MeshError("x", "no"), "peers": OSError("no")})
    assert bad.refresh_for_send() is False and [e for e, _k in bad.events] == ["send_refresh_failed"] * 2
    slow = _refresher({})
    slow.poll_revocations = lambda **k: time.sleep(5)
    monkeypatch.setattr(ipc, "SEND_REFRESH_WAIT_S", 0.05)
    t = time.monotonic()
    assert slow.refresh_for_send() is False and time.monotonic() - t < 2


def test_may_now_message_waits_until_the_cell_can_be_reached(cell):
    q, m = cell
    notes = []
    q.mesh_local_notice = lambda key, text, **k: notes.append(text)
    m.rules = ipc.mesh_rules_ok(rules({}), ME)
    m.reach_key = m.current_reach_key()
    m.peers[PEER_IID]["candidates"] = []                                # it has just joined: listed, no way yet
    prev = m.reach_key
    m.rules = ipc.mesh_rules_ok(rules({PEER_HEX: OUT | IN | IN_N}, rev=2), ME)
    m.policy_changed_notice(prev)
    m.release_held_opens()
    assert notes == []
    m.peers[PEER_IID]["candidates"] = RELAY
    m.release_held_opens()
    m.release_held_opens()
    assert len(notes) == 1 and "may now message" in notes[0]


def test_a_name_that_moves_during_the_fetch_gets_nothing(cell):
    q, m = cell
    m.rules = ipc.mesh_rules_ok(rules({}), ME)
    other = "I" + "Z" * 43

    def fresh():   # a cell of this computer takes the name while the newer rules are fetched
        m.asked.append(1)
        m.rules = ipc.mesh_rules_ok(rules({PEER_HEX: OUT | IN | IN_N}, rev=2), ME)
        q.routes[other] = {"name": "new", "origin": "p-new", "slots": {}, "link": None, "caps": frozenset()}
        q.by_name["new"] = other
        return True
    m.refresh_for_send = fresh
    q._send_out("new", "hello", "M1")
    assert refused(q) == ["offline"] and not queued(q) and len(m.asked) == 1
