"""A message sent right after a cell started, while the other cell isn't fully known here yet.

The order, set by hand: the other cell's row is there (the registry lists it), the link to it comes up, the agent writes,
and only then the other cell's announcement (which makes the route) arrives. In between the name led nowhere, and the
check answered "not allowed by your flow policy", though nobody's rules forbade it. The same for the moment between the
end of a link and the end of its route. The message now waits in the queue every offline cell has, and is judged again
when it goes. The Go proxy's cases with the same names: ipcproxy-go/internal/proxy/first_message_test.go.
"""
from __future__ import annotations

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_grants_p2 import (ATT, IN, IN_N, ME, MESH, OUT, PEER_AID, PEER_HEX, PEER_IID,  # noqa: E402,F401
                                      FakeLink, _host_sync, grants_proxy, ipc, rules, short_tmp, wait_for)

OTHER_IID, OTHER_AID = "ins_" + "3" * 32, "I" + "Q" * 43


class Case:
    def __init__(self, tmp, mode):
        self.q, self.m, _ = grants_proxy(tmp, {PEER_HEX: OUT | IN | IN_N}, launch=ATT)
        q, m, self.told, self.sent = self.q, self.m, [], []
        q._say_from = lambda target, text, nid: self.told.append(text) or True
        q.drain_soon = lambda name: None              # each test drains by hand
        q.harness_present = True                      # its session is found and signed on; without it everything waits
        q.routes.clear()
        q.by_name.clear()
        q.mesh_aids.clear()
        m.gate = lambda link: None                     # the link's own check (its token, its list) has its own tests
        m.relay_up, m.relay_demand = True, lambda aid: None
        m.peers = {PEER_IID: {"instance_id": PEER_IID, "aid": PEER_AID, "name": "new", "mesh_id": MESH,
                              "candidates": [{"kind": "relay"}]}}
        if mode != "grants":
            m.lists[MESH].update(policy_mode="preset", traffic=mode)
        self.link = self.new_link()

    def new_link(self):
        link = FakeLink(PEER_IID, PEER_AID, "mbr_bob")
        link.path, link.kind = "relay", "relay"
        link.info = dict(link.info, aud=MESH, sub=PEER_IID)
        link.send = lambda fr: self.sent.append((fr["msg_id"], fr["body"])) or True
        return link

    def link_up(self, link=None):
        link = link or self.link
        self.m.direct[PEER_IID] = self.q.links[PEER_IID] = link
        self.q.mesh_aids.add(PEER_AID)

    def route(self):
        """What the announcement makes (on_announce), and the drain it starts."""
        with self.q.lock:
            self.q.routes[PEER_AID] = {"name": "new", "origin": PEER_IID, "slots": {"s1": {"launch": "x"}},
                                       "link": self.link}
            self.q.by_name["new"] = PEER_AID
            self.q._remember_cell("new", PEER_AID, self.link)

    def drain(self):
        """The queue's own pass, without its pace and without waiting for the other cell's receipt."""
        self.q._drain_wait = lambda mid, slot: None
        self.q.drain_queue("new")

    def forbid(self):
        self.m.rules = ipc.mesh_rules_ok(rules({PEER_HEX: IN | IN_N}, rev=2), ME)      # no `out`
        self.m.lists[MESH]["traffic"] = "closed"

    def block(self):
        self.q.flows.denied = lambda a, b: b[0] == PEER_AID or b[1] == "new"

    def refused(self):
        return [r["reason"] for r in self.q.deliveries if r["status"] == "refused"]

    def queued(self):
        return [i["mid"] for i in self.q.queues.get("new", ())]


@pytest.fixture(params=["grants", "open"])
def cell(short_tmp, request):
    c = Case(short_tmp, request.param)
    c.mode = request.param
    return c


def test_allowed_and_known_late(cell):
    assert cell.q.want_mirror("new")                                    # the harness has its row before any link
    cell.link_up()
    assert cell.q.want_mirror("new")                                    # and keeps it until the route is there
    cell.q._send_out("new", "hello", "M1")
    assert cell.refused() == [] and cell.queued() == ["M1"] and cell.sent == []
    assert not [t for t in cell.told if "NOT delivered" in t or "offline" in t]
    cell.route()
    cell.drain()
    assert cell.sent == [("M1", "hello")] and not cell.queued()
    cell.drain()
    assert cell.sent == [("M1", "hello")]                               # never twice


def test_forbidden_and_known_late(cell):
    cell.forbid()
    cell.link_up()
    cell.q._send_out("new", "hello", "M1")
    assert cell.refused() == (["not_granted"] if cell.mode == "grants" else ["denied_sender_side"])
    assert not cell.queued() and cell.sent == []


def test_blocked_before_and_known_late(cell):
    cell.q.flows.denied = lambda a, b: b[0] == PEER_AID                 # by its address: known from the record only
    cell.link_up()
    cell.q._send_out("new", "hello", "M1")
    assert cell.refused() == ["denied_sender_side"] and not cell.queued() and cell.sent == []


@pytest.mark.parametrize("change, why", [("block", ["denied_sender_side"]), ("forbid", None)])
def test_blocked_while_it_waits(cell, change, why):
    cell.link_up()
    cell.q._send_out("new", "hello", "M1")
    getattr(cell, change)()
    cell.route()
    cell.drain()
    assert cell.sent == [] and not cell.queued()
    assert cell.refused() == (why or (["not_granted"] if cell.mode == "grants" else ["denied_sender_side"]))


def test_a_name_nobody_has(cell):
    cell.q._send_out("nobody", "hello", "M1")
    assert cell.refused() == ["offline"] and not cell.q.queues and cell.sent == []
    # two cells of that name: never a guess
    cell.m.peers[OTHER_IID] = dict(cell.m.peers[PEER_IID], instance_id=OTHER_IID, aid=OTHER_AID, candidates=[])
    cell.link_up()
    cell.q._send_out("new", "hello", "M2")
    assert cell.refused() == ["offline", "offline"] and not cell.queued() and cell.sent == []


def test_another_cell_takes_the_name_while_it_waits(cell):
    cell.link_up()
    cell.q._send_out("new", "hello", "M1")
    cell.q.by_name["new"] = OTHER_AID
    cell.drain()
    assert cell.sent == [] and cell.refused() == ["other_cell"]


def test_another_cell_takes_the_name_between_the_queues_look_and_the_send(cell):
    """The other cell is allowed, linked and has its route: without the address the message would go to it."""
    cell.link_up()
    cell.q._send_out("new", "hello", "M1")
    cell.m.peers[OTHER_IID] = dict(cell.m.peers[PEER_IID], instance_id=OTHER_IID, aid=OTHER_AID)
    if cell.mode == "grants":
        cell.q.grants_mesh = lambda aid: None
    cell.q._sender_may = lambda *a: True
    cell.route()
    cell.q.routes[OTHER_AID] = dict(cell.q.routes[PEER_AID])
    real, looks = cell.q.cell_aid, []

    def looked(name):
        got = real(name)
        looks.append(got)
        cell.q.by_name["new"] = OTHER_AID                               # right after the queue's look
        return got

    cell.q.cell_aid = looked
    cell.drain()
    assert looks[:2] == [PEER_AID, OTHER_AID]
    assert cell.sent == [] and cell.refused() == ["other_cell"] and not cell.queued()
    assert len(cell.told) == 1 and not cell.q.draining and not cell.q.drain_waits
    cell.q._send_out("new", "hi", "M2")                                 # a new message is for the cell that has the name
    assert cell.sent == [("M2", "hi")]


@pytest.mark.parametrize("change", ["block", "forbid"])
def test_a_signed_off_cells_forbidden_message_is_refused_not_kept(cell, change):
    """The rules are asked before a signed-off cell keeps its message."""
    cell.link_up()
    cell.route()
    cell.q.harness_present = False
    cell.q._send_out("new", "hello", "M0")                              # allowed: it waits for the sign-on
    assert cell.queued() == ["M0"] and cell.refused() == []
    getattr(cell, change)()
    cell.q._send_out("new", "hello", "M1")
    assert cell.refused() == ["not_granted" if change == "forbid" and cell.mode == "grants" else "denied_sender_side"]
    assert cell.queued() == ["M0"] and cell.sent == []


def test_two_early_messages_keep_their_order(cell):
    cell.link_up()
    cell.q._send_out("new", "one", "M1")
    cell.q._send_out("new", "two", "M2")
    assert cell.queued() == ["M1", "M2"]
    cell.route()
    cell.drain()
    assert cell.sent == [("M1", "one"), ("M2", "two")]


def test_stopped_while_it_waits(cell):
    cell.link_up()
    cell.q._send_out("new", "hello", "M1")
    assert cell.queued() == ["M1"]
    cell.m.stopped = True
    cell.link.alive = False                                             # what stop() does to every link
    cell.route()
    cell.drain()
    assert cell.sent == []
    state = pathlib.Path(cell.q.state)
    assert not [f for f in state.rglob("*") if f.is_file() and b"hello" in f.read_bytes()]      # nothing kept on disk


def test_with_the_route_it_goes_at_once_as_before(cell):
    cell.link_up()
    cell.route()
    cell.q._send_out("new", "hello", "M1")
    assert cell.sent == [("M1", "hello")] and not cell.queued() and cell.refused() == []
    cell.forbid()
    cell.q._send_out("new", "hello", "M2")
    assert len(cell.sent) == 1 and len(cell.refused()) == 1 and not cell.queued()


def test_the_link_ended_and_its_route_not_yet(cell):
    """close() marks the link dead; its reader takes the route away a moment later (_link_gone)."""
    cell.link_up()
    cell.route()
    cell.link.alive = False
    cell.q._send_out("new", "hello", "M1")
    assert cell.refused() == [] and cell.queued() == ["M1"] and cell.sent == []
    cell.block()
    cell.q._send_out("new", "hello", "M2")
    assert cell.refused() == ["denied_sender_side"] and cell.queued() == ["M1"]


def test_the_link_ended_and_the_rules_forbid_it(cell):
    cell.link_up()
    cell.route()
    cell.link.alive = False
    cell.forbid()
    cell.q._send_out("new", "hello", "M1")
    assert cell.refused() and not cell.queued() and cell.sent == []


def test_a_listed_cell_without_any_link_is_judged_as_a_mesh_cell(cell):
    """Its address comes from the record alone: the mesh's rules decide, never a flow for "any agent" of this computer."""
    cell.m.peers[PEER_IID]["candidates"] = []
    cell.q._send_out("new", "hello", "M1")
    assert cell.queued() == ["M1"] and cell.refused() == []
    cell.q.mesh_aids.clear()
    cell.forbid()
    cell.q._from_side = lambda who: [{"from_aid": "*", "to_aid": "*", "direction": "one-way", "replies": "allowed"}]
    cell.q._send_out("new", "hello", "M2")
    assert cell.refused() == (["not_granted"] if cell.mode == "grants" else ["denied_sender_side"])
    assert cell.queued() == ["M1"] and cell.sent == []


@pytest.mark.parametrize("second", [False, True])
def test_a_live_links_own_token_decides_never_the_remembered_one(short_tmp, second):
    """"Your own cells" mesh: remembered as the person's own, but the live link's token names another member."""
    c = Case(short_tmp, "own")
    c.link.info["mbr"] = "mbr_me"
    c.link_up()
    c.route()                                                           # remembered: the person's own
    live = c.link
    if second:                                                          # the route's link ended, another one is up
        c.link.alive = False
        live = c.new_link()
        c.link_up(live)
    live.info = dict(live.info, mbr="mbr_other")
    c.q._send_out("new", "hello", "M1")
    assert c.refused() == ["denied_sender_side"] and not c.queued() and c.sent == []


LOCAL_AID = "I" + "L" * 43


@pytest.mark.parametrize("marker", [False, True])
def test_a_message_for_the_cell_that_had_the_name_never_goes_to_the_next_one(cell, marker):
    """The harness wrote to the row of a session of this computer that has just gone; a listed cell has the same name."""
    if not marker:
        cell.m.peers[PEER_IID]["candidates"] = []
        cell.link_up()
    cell.q.mirrors["new"] = {"aid": LOCAL_AID}
    cell.q._send_out("new", "hello", "M1")
    assert cell.refused() == ["offline"] and not cell.queued()
    cell.link_up()
    cell.route()
    cell.drain()
    assert cell.sent == []
    cell.q.mirrors["new"] = {"aid": PEER_AID}                           # its own row: it goes
    cell.q._send_out("new", "hello", "M2")
    assert cell.sent == [("M2", "hello")]


def test_a_live_links_own_token_decides_before_its_route_too(short_tmp):
    c = Case(short_tmp, "own")
    c.m.peers[PEER_IID]["own"] = True                                   # the record says the person's own, the link doesn't
    c.link.info["mbr"] = "mbr_other"
    c.link_up()
    c.q._send_out("new", "hello", "M1")
    assert c.refused() == ["denied_sender_side"] and not c.queued() and c.sent == []


def test_the_link_comes_back_between_the_two_looks(short_tmp):
    c = Case(short_tmp, "open")
    c.link_up()
    c.route()
    c.link.alive = False
    real, seen = c.q._route_ended, []

    def looked(aid):
        got = real(aid)
        if not seen:
            seen.append(1)
            c.link_up(c.new_link())
        return got

    c.q._route_ended = looked
    c.q._send_out("new", "hello", "M1")
    assert c.refused() == [] and (c.sent or c.queued())


@pytest.mark.parametrize("how", ["dormant", "two of one name"])
@pytest.mark.parametrize("why", ["blocked", "forbidden"])
def test_a_blocked_or_forbidden_name_isnt_called_offline(short_tmp, how, why):
    c = Case(short_tmp, "closed" if why == "forbidden" else "open")
    if how == "dormant":
        c.m.peers = {}
        c.m.dormant = {PEER_IID: {"instance_id": PEER_IID, "aid": PEER_AID, "name": "new"}}
    else:
        c.m.peers[OTHER_IID] = dict(c.m.peers[PEER_IID], instance_id=OTHER_IID, aid=OTHER_AID)
    if why == "blocked":
        c.q.flows.denied = lambda a, b: b[0] in (PEER_AID, OTHER_AID)
    c.q._send_out("new", "hello", "M1")
    assert c.refused() == ["denied_sender_side"] and not c.queued()
    if how != "dormant" and why == "blocked":                           # one of the two is allowed: not a matter of rules
        c.q.flows.denied = lambda a, b: b[0] == PEER_AID
        c.q._send_out("new", "hello", "M2")
        assert "offline" in c.refused() and not c.queued()
