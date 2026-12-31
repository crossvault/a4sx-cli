"""Two cells with two connections, one on this computer and one through a mesh: which of the two counts for a name.

Both cells must end on the same one, whichever came first, and no other cell may take the name of a live cell of this
computer. Two proxies that aren't started, joined by links that hand over a frame only when the test says so."""
from __future__ import annotations

import json
import pathlib
import types

import pytest

from tests.test_ipc_proxy_delivery_2130 import _stub, ipc

IDS = {"alice": "ins_a", "bob": "ins_b", "carol": "ins_c"}
MAID = {n: "M" + n[0] * 43 for n in IDS}


class Way:
    """One end of a connection."""

    def __init__(self, owner, name, peer_name, mesh):
        self.owner, self.mesh_link, self.alive, self.other = owner, mesh, True, None
        self.peer = IDS[peer_name] if mesh else f"p-{peer_name}"
        self.entry = {"aid": MAID[peer_name], "name": name} if mesh else None
        self.info, self.kind, self.wire = {"aud": "msh_1", "sub": self.peer, "mbr": None}, "relay", []

    def send(self, fr):
        if self.alive:
            self.wire.append(json.loads(json.dumps(fr)))   # what the other end hasn't read yet
        return self.alive

    def take(self):
        return True


class Mesh:
    def __init__(self, me):
        self.iid, self.mesh_id = IDS[me], "msh_1"
        self.ident, self.peers = types.SimpleNamespace(aid=MAID[me], dir=None), {}

    def policy_covers(self, aid, rt):
        return aid in MAID.values()         # the mesh allows its cells; it knows nobody's local address

    def gate(self, link):
        return None

    def delivery(self, local=True):
        return {"ttl_s": 60, "offline": "refuse", "queue_max": 1, "overflow": "drop_newest"}

    def mesh_label(self):
        return "home"

    def local_fault(self):
        return None


class Older(ipc.Proxy):
    """The other end speaks the earlier announcement format, without `mesh_cell`; the registry's list decides."""

    def _announce_now(self, link, op):
        mesh, self_mesh = getattr(link, "mesh_link", False), self.mesh
        if mesh:
            return super()._announce_now(link, op)
        self.mesh = None
        try:
            return super()._announce_now(link, op)
        finally:
            self.mesh = self_mesh

    def _route_stale(self, rt, new_link):
        if not rt or not rt["link"].alive or self.links.get(rt["origin"]) is not rt["link"]:
            return True
        return bool(new_link.mesh_link and self.mesh.peers) and (
            rt["origin"] not in self.mesh.peers and new_link.peer in self.mesh.peers)

    def _hush(self, name, link, local):
        pass

    def _keep_waiting(self, name, link, fr):
        pass

    def _local_before(self, link, name, src):
        return False


def cell(tmp, name, older=False):
    p, said = _stub(tmp)
    if older:
        p.__class__ = Older
    p.agent, p.id, p.said, p.got, p.mesh = name, f"p-{name}", said, [], Mesh(name)
    p.homes = {n: f"p-{n}" for n in IDS}
    p.request_sync, p.harness_present = (lambda: None), True
    p.harness = lambda: {"pid": 1}
    p._on_msg_hand = lambda link, fr, mid, name, body, *a: p.got.append((name, body, link.mesh_link))
    path = pathlib.Path(p.state) / "flows.json"
    p.flows_path = path
    rules(p)
    return p


def rules(p, denies=(), flows=None):
    """Every cell of this computer may write to p and hear from it (a `*` never means a mesh cell)."""
    if flows is None:
        flows = [{"id": "f-1", "from_aid": p.aid, "to_aid": "*", "direction": "both", "replies": "none"}]
    p.flows_path.write_text(json.dumps({"version": 1, "rev": 1, "flows": list(flows), "denies": list(denies)}))
    p.flows = ipc.FlowSource(p, path=str(p.flows_path))
    p.flows.poll()


def join(a, b, mesh, name_a=None, name_b=None):
    """Both ends up; each announces itself, nothing is read yet."""
    x, y = Way(a, name_b or b.agent, b.agent, mesh), Way(b, name_a or a.agent, a.agent, mesh)
    x.other, y.other = y, x
    for p, w in ((a, x), (b, y)):
        p.links[w.peer] = w
        if mesh:
            p.mesh_aids.add(w.entry["aid"])
        p.announce(w)
    return x, y


def read(way, n=None):
    """`way`'s owner reads what the other end sent (n frames, else all)."""
    wire = way.other.wire
    while wire and n != 0 and way.alive:
        way.owner.on_frame(way, wire.pop(0))
        n = None if n is None else n - 1


def settle(*ways):
    for _ in range(50):
        if not any(w.other.wire for w in ways):
            return
        for w in ways:
            read(w)
    raise AssertionError("the two never come to rest")


def later(p, monkeypatch, s):
    now = ipc.time.monotonic() + s
    with monkeypatch.context() as m:
        m.setattr(ipc.time, "monotonic", lambda: now)
        p._local_again()


def over(p, name):
    rt = p.routes.get(p.by_name.get(name))
    return None if rt is None else "mesh" if rt["link"].mesh_link else "local"


def say(p, to, text):
    p._send_out(to, text, f"m-{p.agent}-{text}.{p.launch}")


def works(a, b, *ways):
    n = len(a.got) + len(b.got)
    say(a, b.agent, f"hi {n}")
    say(b, a.agent, f"ho {n}")
    settle(*ways)
    assert (b.got[-1][:2], a.got[-1][:2]) == ((a.agent, f"hi {n}"), (b.agent, f"ho {n}")), (a.said, b.said)


def events(p, ev):
    return [e for e in map(json.loads, (pathlib.Path(p.state) / "proxy.log").read_text().splitlines()) if e["ev"] == ev]


ORDERS = [(0, 1, 2, 3), (2, 3, 0, 1), (0, 2, 3, 1), (2, 0, 1, 3), (0, 3, 1, 2), (3, 0, 2, 1), (1, 2, 0, 3), (3, 2, 1, 0)]


@pytest.mark.parametrize("listed", (False, True))
@pytest.mark.parametrize("older", ("none", "b"))
@pytest.mark.parametrize("order", ORDERS)
def test_both_cells_end_on_the_same_connection(tmp_path, monkeypatch, order, older, listed):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob", older == "b")
    if listed:
        a.mesh.peers, b.mesh.peers = {"ins_b": {}}, {"ins_a": {}}
    ways = [*join(a, b, False), *join(a, b, True)]
    for i in order:
        read(ways[i])
    settle(*ways)
    later(a, monkeypatch, 1.1), settle(*ways)
    later(a, monkeypatch, 5.1), settle(*ways)
    assert over(a, "bob") == over(b, "alice") == ("mesh" if older == "none" else "local")
    works(a, b, *ways)
    for p in (a, b):                       # what comes every two minutes changes nothing
        for w in list(p.links.values()):
            p.announce(w)
    settle(*ways)
    assert over(a, "bob") == over(b, "alice") == ("mesh" if older == "none" else "local")
    works(a, b, *ways)


@pytest.mark.parametrize("first", ("withdraw", "local"))
def test_an_older_cell_gets_its_local_route_back_in_either_order(tmp_path, monkeypatch, first):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob", older=True)
    b.mesh.peers = {"ins_a": {}}
    la, lb = join(a, b, False)
    settle(la, lb)
    ma, mb = join(a, b, True)
    read(mb)
    assert over(b, "alice") == "mesh"       # it went over
    read(ma)                                # alice hears of the other name holder: she withdraws there
    assert ma.quiet == "bob" and over(a, "bob") == "local"
    for w in ((mb, lb) if first == "withdraw" else (lb, mb)):
        read(w)
    if first == "local":
        assert over(b, "alice") is None     # refused, then its only route went
    later(a, monkeypatch, 1.1)
    settle(la, lb, ma, mb)
    assert over(b, "alice") == "local"
    works(a, b, la, lb, ma, mb)
    later(a, monkeypatch, 5.1)
    assert len(la.wire) == 1 and not a.local_again   # the second and last repeat


def test_when_the_local_connection_ends_the_mesh_one_is_taken_at_once(tmp_path):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob", older=True)
    b.mesh.peers = {"ins_a": {}}
    ways = [*join(a, b, False), *join(a, b, True)]
    settle(*ways)
    for w in ways[:2]:
        w.alive = False
        w.owner._link_gone(w)
    settle(*ways[2:])
    assert over(a, "bob") == over(b, "alice") == "mesh" and ways[2].quiet is None and not a.route_waits
    works(a, b, *ways[2:])


def test_a_message_sent_locally_during_the_change_still_counts(tmp_path):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    la, lb = join(a, b, False)
    settle(la, lb)
    ma, mb = join(a, b, True)
    read(ma)                                # alice is on the mesh way, bob isn't yet
    assert (over(a, "bob"), over(b, "alice")) == ("mesh", "local")
    say(b, "alice", "under way")
    read(la)
    assert a.got == [("bob", "under way", False)]
    settle(la, lb, ma, mb)
    works(a, b, la, lb, ma, mb)


def test_it_counts_too_when_the_mesh_was_first_here(tmp_path):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    la, lb = join(a, b, False)
    ma, mb = join(a, b, True)
    read(ma), read(la), read(lb)
    say(b, "alice", "first")
    read(la)
    assert a.got == [("bob", "first", False)] and over(a, "bob") == "mesh"


@pytest.mark.parametrize("side", ("local", "mesh"))
def test_that_message_is_judged_by_its_local_address_and_by_every_deny(tmp_path, side):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    ways = [*join(a, b, False), *join(a, b, True)]
    settle(*ways)
    src = b.aid if side == "local" else MAID["bob"]
    rules(a, denies=[{"id": "d-1", "from_aid": src, "to_aid": a.aid}])
    fr = {"v": 1, "op": "msg", "msg_id": f"m-1.{b.launch}", "origin_proxy": "p-bob", "to": {"aid": a.aid},
          "from": {"aid": b.aid, "name": "bob", "launch": b.launch}, "body": "x", "hop": {"count": 1, "path": ["p-bob"]}}
    a.on_frame(ways[0], fr)
    assert a.got == [] and ways[0].wire[-1]["reason"] == "denied"
    rules(a, flows=())                      # the mesh allows bob; that gives his local address nothing
    a.on_frame(ways[0], {**fr, "msg_id": f"m-2.{b.launch}"})
    assert a.got == [] and ways[0].wire[-1]["reason"] == "denied"
    rules(a)
    a.on_frame(ways[0], {**fr, "msg_id": f"m-3.{b.launch}", "from": {**fr["from"], "launch": "another"}})
    assert a.got == [] and ways[0].wire[-1]["reason"] == "unknown_sender"
    a.on_frame(ways[0], {**fr, "msg_id": f"m-4.{b.launch}"})
    assert len(a.got) == 1


def stranger(tmp_path, a, name="bob"):
    """carol, a cell on another computer that is called `name` in the mesh."""
    c = cell(tmp_path, "carol")
    x, y = Way(a, name, "carol", True), Way(c, "alice", "alice", True)
    x.other, y.other, c.agent = y, x, name
    a.links["ins_c"], c.links["ins_a"] = x, y
    a.mesh_aids.add(MAID["carol"]), c.mesh_aids.add(MAID["alice"])
    a.mesh.peers = {"ins_c": {}}            # the list has the stranger, never the cell of this computer
    a.announce(x), c.announce(y)
    return c, x, y


@pytest.mark.parametrize("in_mesh", (False, True))
@pytest.mark.parametrize("first", ("local", "stranger"))
def test_a_stranger_never_has_the_name_of_a_live_local_cell(tmp_path, first, in_mesh):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    if not in_mesh:
        b.mesh = None
    if first == "local":
        la, lb = join(a, b, False)
        settle(la, lb)
        c, x, y = stranger(tmp_path, a)
        settle(x, y)
    else:
        c, x, y = stranger(tmp_path, a)
        settle(x, y)
        assert over(a, "bob") == "mesh"
        a.mirrors = {"bob": {"aid": MAID["carol"], "sock": "s"}}   # the session has seen her
        la, lb = join(a, b, False)
        settle(la, lb, x, y)
        assert [t for _, t in a.said if "now go to the cell «bob» on this computer" in t] and len(a.said) == 1
        say(a, "bob", "for carol")          # written in her row, before that one is gone
        settle(la, lb, x, y)
        assert b.got == [] and c.got == []
        a.mirrors = {}
    assert over(a, "bob") == "local" and over(c, "alice") is None
    say(a, "bob", "for bob")
    say(c, "alice", "from carol")
    settle(la, lb, x, y)
    assert b.got == [("alice", "for bob", False)] and a.got == [] and c.got == []
    la.alive = False
    a._link_gone(la)                        # bob is gone: now the name is free
    settle(x, y)
    assert over(a, "bob") == "mesh" and over(c, "alice") == "mesh"


def test_nothing_is_said_about_a_cell_the_session_never_saw(tmp_path):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    c, x, y = stranger(tmp_path, a)
    settle(x, y)
    la, lb = join(a, b, False)
    settle(la, lb, x, y)
    assert over(a, "bob") == "local" and a.said == []


def test_a_local_cell_that_claims_to_be_the_stranger_gives_only_its_own_name_away(tmp_path):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    b.mesh.iid, b.mesh.ident.aid = IDS["carol"], MAID["carol"]     # not true
    la, lb = join(a, b, False)
    c, x, y = stranger(tmp_path, a)
    settle(la, lb, x, y)
    assert over(a, "bob") == "mesh"
    rules(a, flows=())                      # what the mesh allows carol isn't his
    say(b, "alice", "as carol")
    read(la)
    assert a.got == [] and [e for e in events(a, "drop") if e["reason"] == "denied"]


@pytest.mark.parametrize("wrong", ("id", "aid", "none", "text"))
def test_only_both_the_id_and_the_address_are_proof(tmp_path, wrong):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    la, _ = join(a, b, False)
    ma, _ = join(a, b, True)
    fr = la.other.wire[0]
    ann = json.loads(fr["ann"])
    assert ann["mesh_cell"] == {"id": "ins_b", "aid": MAID["bob"]}
    assert "mesh_cell" not in json.loads(ma.other.wire[0]["ann"])
    ann["mesh_cell"] = {"id": {"id": "ins_x", "aid": MAID["bob"]}, "aid": {"id": "ins_b", "aid": MAID["carol"]},
                        "none": None, "text": "ins_b"}[wrong]
    fr["ann"] = json.dumps(ann)
    read(la), read(ma)
    assert over(a, "bob") == "local"


def test_the_local_links_hear_the_id_of_a_first_registration_at_once(tmp_path):
    """A cell's very first start: its local links are up before the registration gives it an id."""
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    b.mesh.iid = None
    la, lb = join(a, b, False)
    assert "mesh_cell" not in json.loads(la.other.wire[0]["ann"])
    settle(la, lb)
    b.mesh.iid = IDS["bob"]
    ma, mb = join(a, b, True)
    read(ma)
    assert over(a, "bob") == "local"
    b.mesh_cell_known()                     # MeshMode.register, not the next repeat
    settle(la, lb, ma, mb)
    assert over(a, "bob") == "mesh" and a.by_name["bob"] == MAID["bob"]


def test_strangers_cant_push_out_the_announcement_that_waits(tmp_path, monkeypatch):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    b.mesh, mesh = None, b.mesh             # bob's mesh isn't up yet: nobody knows which session he is
    la, lb = join(a, b, False)
    settle(la, lb)
    b.mesh = mesh
    ma, mb = join(a, b, True)
    read(ma)
    assert over(a, "bob") == "local" and list(a.route_waits) == [("bob", "ins_b")]
    for i in range(40):
        IDS[f"x{i}"], MAID[f"x{i}"] = f"ins_x{i}", f"X{i:043d}"
        w = Way(a, "bob", f"x{i}", True)
        a.links[w.peer] = w
        blob = {"kind": "announce", "aid": w.entry["aid"], "name": "bob", "slot": "s1", "launch": "L", "epoch": 1,
                "seq": 1, "origin_proxy": w.peer}
        a.on_frame(w, {"v": 1, "op": "announce", "ann": json.dumps(blob)})
    assert len(a.route_waits) == ipc.ROUTE_WAIT_NAME_MAX and ("bob", "ins_b") in a.route_waits
    b.announce(lb)                          # now he says it
    read(la)
    assert over(a, "bob") == "mesh" and a.by_name["bob"] == MAID["bob"]
    for i in range(40):
        del IDS[f"x{i}"], MAID[f"x{i}"]


@pytest.mark.parametrize("how", ("link", "withdraw"))
def test_what_waits_goes_with_its_link_or_a_withdrawal(tmp_path, how):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    la, lb = join(a, b, False)
    settle(la, lb)
    c, x, y = stranger(tmp_path, a)
    settle(x, y)
    assert a.route_waits
    if how == "link":
        x.alive = False
        a._link_gone(x)
    else:
        c.announce(y, "withdraw")
        read(x)
    assert not a.route_waits
    la.alive = False
    a._link_gone(la)
    assert over(a, "bob") is None


def test_a_message_that_waits_for_the_mesh_cell_never_goes_to_the_local_one(tmp_path):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    la, lb = join(a, b, False)
    settle(la, lb)
    got = a._send_out("bob", "for carol", f"m-9.{a.launch}", from_queue=True, for_aid=MAID["carol"])
    settle(la, lb)
    assert got == "other_cell" and b.got == []


def test_a_real_restart_of_the_same_cell(tmp_path):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    ways = [*join(a, b, False), *join(a, b, True)]
    settle(*ways)
    for w in ways:
        w.alive = False
        w.owner._link_gone(w)
    b = cell(tmp_path, "bob")
    ways = [*join(a, b, True), *join(a, b, False)]
    settle(*ways)
    assert over(a, "bob") == over(b, "alice") == "mesh"
    works(a, b, *ways)


def test_an_announcement_with_a_field_it_doesnt_know_is_taken_as_before(tmp_path):
    a = cell(tmp_path, "alice", older=True)
    b = cell(tmp_path, "bob")
    la, lb = join(a, b, False)
    settle(la, lb)
    assert over(a, "bob") == "local"
    works(a, b, la, lb)


def write(a, row, text):
    """alice's session writes to a row it has (Claude Code: the mirror `row`), whatever the name means by now."""
    a._send_out("bob", text, f"m-{text}.{a.launch}", row=row)


def leave(how, way):
    """bob's end of his local connection: he signs off, or the connection ends."""
    if how == "withdraw":
        way.owner.harness_present = False
        way.owner.announce(way, "withdraw")
        settle(way.other)
    else:
        way.other.alive = way.alive = False
        way.other.owner._link_gone(way.other)


@pytest.mark.parametrize("in_mesh", (False, True))
@pytest.mark.parametrize("how", ("withdraw", "link end"))
def test_a_reply_to_a_local_cell_never_goes_to_the_stranger_who_gets_its_name(tmp_path, how, in_mesh):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    if not in_mesh:
        b.mesh = None
    la, lb = join(a, b, False)
    settle(la, lb)
    row = {"aid": a.by_name["bob"], "sock": "s"}
    a.mirrors = {"bob": row}
    c, x, y = stranger(tmp_path, a)
    settle(x, y)
    leave(how, lb)
    settle(x, y)
    assert over(a, "bob") == "mesh"
    write(a, row, "one")
    a.mirrors = {"bob": {"aid": MAID["carol"], "sock": "s"}}   # the row is hers by now, but this one was written before
    write(a, row, "two")
    settle(x, y)
    assert c.got == [] and b.got == [] and [e["reason"] for e in events(a, "drop")] == ["offline"] * 2
    write(a, a.mirrors["bob"], "three")   # in her own row: a message for her
    settle(x, y)
    assert [t for _, t, _ in c.got] == ["three"]


def test_the_name_goes_to_a_stranger_while_the_rules_are_fetched(tmp_path):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    la, lb = join(a, b, False)
    settle(la, lb)
    row = {"aid": a.by_name["bob"], "sock": "s"}
    leave("link end", lb)
    a.cells = {}
    assert a.cell_aid("bob") is None
    c, x, y = stranger(tmp_path, a)
    a._refused_by_old_rules = lambda target, aid: settle(x, y) or True
    write(a, row, "for bob")
    settle(x, y)
    assert over(a, "bob") == "mesh" and c.got == []


@pytest.mark.parametrize("known", (False, True))
def test_a_message_for_one_stranger_never_goes_to_the_next(tmp_path, known):
    """The row is a mesh cell's; another one gets the name, at once or while newer rules are fetched."""
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    x, y = join(a, b, True)
    settle(x, y)
    hers = {"aid": MAID["bob"], "sock": "s"}
    for w in (x, y):
        w.alive = False
        w.owner._link_gone(w)
    a.cells = {}
    c, x, y = stranger(tmp_path, a)
    if known:
        settle(x, y)
    else:
        a._refused_by_old_rules = lambda target, aid: aid is None and (settle(x, y) or True)
    write(a, hers, "for bob")
    settle(x, y)
    assert a.by_name["bob"] == MAID["carol"] and c.got == [] and b.got == []
    assert [e["reason"] for e in events(a, "drop")] == ["offline"]


def test_the_own_cell_still_gets_what_was_written_to_its_old_row(tmp_path):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    la, lb = join(a, b, False)
    settle(la, lb)
    row = {"aid": a.by_name["bob"], "sock": "s"}
    leave("link end", lb)
    b = cell(tmp_path, "bob")                # it starts again: another address on this computer
    la, lb = join(a, b, False)
    settle(la, lb)
    assert a.by_name["bob"] == b.aid != row["aid"]
    write(a, row, "after the restart")
    row = {"aid": b.aid, "sock": "s"}
    ways = join(a, b, True)                  # and goes on over the mesh: the same cell
    settle(la, lb, *ways)
    assert over(a, "bob") == "mesh" and a.by_name["bob"] != row["aid"]
    write(a, row, "over the mesh")
    settle(la, lb, *ways)
    row = {"aid": MAID["bob"], "sock": "s"}
    for w in ways:                           # and back
        w.alive = False
        w.owner._link_gone(w)
    a.queues.clear()                         # (this bench confirms nothing, so what was sent over them waits here)
    a.announce(la), b.announce(lb)
    settle(la, lb)
    assert over(a, "bob") == "local"
    write(a, row, "local again")
    settle(la, lb)
    assert [t for _, t, _ in b.got] == ["after the restart", "over the mesh", "local again"]


def test_the_name_comes_back_to_the_own_cell(tmp_path):
    a, b = cell(tmp_path, "alice"), cell(tmp_path, "bob")
    la, lb = join(a, b, False)
    settle(la, lb)
    first = {"aid": b.aid, "sock": "s"}
    c, x, y = stranger(tmp_path, a)
    settle(x, y)
    leave("link end", lb)
    settle(x, y)
    hers = {"aid": MAID["carol"], "sock": "s"}
    b = cell(tmp_path, "bob")
    la, lb = join(a, b, False)
    settle(la, lb, x, y)
    assert over(a, "bob") == "local"
    write(a, hers, "for carol")
    write(a, first, "for bob")
    settle(la, lb, x, y)
    assert c.got == [] and [t for _, t, _ in b.got] == ["for bob"]


def test_at_any_moment_a_message_reaches_only_the_cell_it_was_written_to(tmp_path):
    """200 changes of the name while the session writes, each at another moment."""
    import random
    import threading
    rnd = random.Random(20261229)
    a = cell(tmp_path, "alice")
    c, x, y = stranger(tmp_path, a)
    settle(x, y)
    b = cell(tmp_path, "bob")
    lost, good = [], 0
    for i in range(200):
        la, lb = join(a, b, False)
        settle(la, lb, x, y)
        assert over(a, "bob") == "local"
        row, b.got, wait = {"aid": a.by_name["bob"], "sock": "s"}, [], rnd.random() / 500
        t = threading.Thread(target=lambda: (ipc.time.sleep(wait), write(a, row, f"bob-{i}")))
        t.start()
        ipc.time.sleep(rnd.random() / 500)
        la.alive = False
        a._link_gone(la)
        t.join()
        lb.owner._link_gone(lb)
        settle(x, y)
        assert over(a, "bob") == "mesh"
        for item in list(a.queues.get("bob") or ()):   # written when the connection had just ended: it waited for him
            item["next_try"] = 0
        a.drain_pace.clear()
        a.drain_queue("bob")
        settle(x, y)
        assert not a.queues.get("bob")
        lost += [t for _, t, _ in c.got if t.startswith("bob-")]
        c.inbound = ipc.Bucket(9, 9)          # her limit for messages from everybody isn't what this is about
        write(a, {"aid": MAID["carol"], "sock": "s"}, f"carol-{i}")   # the row is renewed: a good message
        settle(x, y)
        good += (c.got[-1:] or [("", "", 0)])[0][1] == f"carol-{i}"
    assert (lost, good) == ([], 200)
