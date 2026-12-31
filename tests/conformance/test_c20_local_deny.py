"""C20 a local deny (`a4sx mesh deny`; spec mesh-registry v0.4 §23.2, v0.7 §26.6) in a mesh: it beats the mesh's rules and
its traffic policy, for what the cell sends and for what it gets, in every kind of mesh and for every implementation.

A cell has two aids: its own local one, which `mesh deny NAME …` writes, and the one it has in its mesh, which
`mesh deny NAME@MESH …` writes. An entry for either is meant for this cell. Two real proxies on a real mesh link; the deny is
in the flows file of alice's computer only."""
from __future__ import annotations

import json
import os
import time

import pytest

from ._proc import Cell, wait_for
from .conftest import ALL_BITS

MESHES, ME = ("grants", "open", "own"), ("local", "mesh", "any")
OTHER = "py"                    # the other cell's proxy never decides anything here


def _flows(path, denies=()):
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump({"version": 1, "rev": 1, "flows": [], "denies": list(denies)}, f)
    os.replace(tmp, path)


def _pair(net, impl, kind, other=OTHER, **kw):
    flows = net.root / "alice-flows.json"
    _flows(flows)
    if kind != "grants":
        net.reg.set_traffic(net.mesh_id, kind)
    a = net.cell("alice", impl, extra_conf={"flows_file": str(flows)}, **kw)
    b = net.cell("bob", other)
    if kind == "grants":
        net.grants(1, {(a, b): ALL_BITS, (b, a): ALL_BITS})
    if kind == "own":            # both cells belong to one person: only then does this mesh let them message
        net.registered(a, b)
        net.reg.instances[b.iid()]["member_id"] = net.reg.instances[a.iid()]["member_id"]
        for c in (a, b):         # with tokens and lists that say so from the start
            c.stop()
            c.start()
    net.linked(a, b)
    a.flows = flows
    return a, b


def _mesh_aid(net, c):
    return net.reg.instances[c.iid()]["aid"]


def _deny(net, a, b, me, way):
    mine = {"local": a.aid, "mesh": _mesh_aid(net, a), "any": "*"}[me]
    other = _mesh_aid(net, b)
    x, y = (mine, other) if way == "out" else (other, mine)
    _flows(a.flows, [{"id": "d-1", "from_aid": x, "to_aid": y}])


def _push(c, sock, body):
    """As the harness would, also when the proxy has just taken the row away."""
    try:
        c.cc.send(sock, body)
    except OSError:
        pass


@pytest.mark.parametrize("me", ME)
@pytest.mark.parametrize("kind", MESHES)
def test_a_deny_stops_what_the_cell_sends(net, impl, kind, me):
    a, b = _pair(net, impl, kind)
    a.send("bob", "before")
    assert wait_for(lambda: b.cc.got("before"))
    sock = a.mirror("bob")["messagingSocketPath"]
    _deny(net, a, b, me, "out")
    _push(a, sock, "right after")                                # before the row is gone: the check on the way out
    assert wait_for(lambda: a.mirror("bob") is None, timeout=15), ("the harness still gets a row for a blocked cell", [{k: v for k, v in e.items() if k in ("ev", "op", "name", "state", "n", "reason")} for e in a.events()[-14:]])
    assert not wait_for(lambda: b.cc.got("right after"), timeout=1.5)
    b.send("alice", "the other way is open")
    assert wait_for(lambda: a.cc.got("the other way is open"))


@pytest.mark.parametrize("me", ME)
@pytest.mark.parametrize("kind", MESHES)
def test_a_deny_stops_what_the_cell_gets(net, impl, kind, me):
    a, b = _pair(net, impl, kind)
    b.send("alice", "before")
    assert wait_for(lambda: a.cc.got("before"))
    _deny(net, a, b, me, "in")
    time.sleep(1.0)
    b.send("alice", "blocked")
    assert not wait_for(lambda: a.cc.got("blocked"), timeout=2.5)
    mid = b.events("sent")[-1]["msg_id"]
    assert wait_for(lambda: b.outcomes(msg_id=mid, status="refused")), b.outcomes(msg_id=mid)
    a.send("bob", "the other way is open")
    assert wait_for(lambda: b.cc.got("the other way is open"))


@pytest.mark.parametrize("me", ME)
@pytest.mark.parametrize("kind", MESHES)
def test_a_deny_stops_a_message_that_waits_for_the_cell_to_come_back(net, impl, kind, me):
    net.reg.set_delivery(net.mesh_id, {"ttl_s": 120, "offline": "queue", "queue_max": 50, "overflow": "drop_newest"})
    a, b = _pair(net, impl, kind)
    a.send("bob", "before")
    assert wait_for(lambda: b.cc.got("before"))
    b.stop()
    wait_for(lambda: a.events("mesh_link_down") or a.events("link_down"), timeout=3)     # Go logs neither
    a.send("bob", "waits")
    assert wait_for(lambda: a.events("queued") or [e for e in a.events("outcome") if e.get("status") == "queued"]), a.events()[-15:]
    _deny(net, a, b, me, "out")
    time.sleep(1.0)
    b.start()
    b.send("alice", "back", timeout=40)                          # the link and the routes are up again
    assert wait_for(lambda: a.cc.got("back"))
    assert not wait_for(lambda: b.cc.got("waits"), timeout=3)


@pytest.mark.parametrize("way", ("out", "in"))
def test_a_deny_stops_a_reply(net, impl, way):
    """Access rules under which one cell may only answer the other one."""
    out, in_, reply_to, reply_from = 1, 2 | 4, 8, 16 | 32
    a, b = _pair(net, impl, "grants", other=impl)
    starts, answers = (b, a) if way == "out" else (a, b)
    net.grants(2, {(starts, answers): out | reply_from, (answers, starts): in_ | reply_to})
    assert wait_for(lambda: all([e for e in c.events("access_rules") if e.get("policy_rev") == 2] for c in (a, b)))
    starts.send(answers.name, "question")
    assert wait_for(lambda: answers.cc.got("question"))
    answers.send(starts.name, "answer 1")
    assert wait_for(lambda: starts.cc.got("answer 1"))
    sock = answers.mirror(starts.name)["messagingSocketPath"]
    _deny(net, a, b, "local", way)
    if way == "in":
        time.sleep(1.0)
    _push(answers, sock, "answer 2")
    assert not wait_for(lambda: starts.cc.got("answer 2"), timeout=2.5)


def _computer(net):
    """One computer's folders, as `a4sx launch` uses them: (its base, the flows file)."""
    base = net.root / "pc"
    for d in ("isl/registry", "agents", "keys"):
        (base / d).mkdir(parents=True, exist_ok=True)
    for d in (base, base / "isl", base / "isl/registry", base / "agents", base / "keys"):
        os.chmod(d, 0o700)
    return base, base / "isl" / "flows.json"


def _neighbour(net, base, name, impl, start=True):
    """A cell with both connections: to the other cells of its computer, and to its mesh."""
    c = Cell(net.root, name, impl, island_reg=base / "isl/registry", computer=base,
             mesh={"mesh_id": net.mesh_id, "registry": net.reg.origin})
    net.cells.append(c)
    if start:
        c.start()
    return c


def _write(path, a=None, b=None, allow=False, deny=None):
    """`a4sx mesh allow --both` / `a4sx mesh deny` for two names of one computer: both local aids."""
    doc = {"version": 1, "rev": 1, "flows": [], "denies": []}
    if allow:
        doc["flows"] = [{"id": "f-1", "from_aid": a.aid, "to_aid": b.aid, "direction": "both", "replies": "none"}]
    if deny:
        x, y = (a, b) if deny == "out" else (b, a)
        doc["denies"] = [{"id": "d-1", "from_aid": x.aid, "to_aid": y.aid, "from_name": x.name, "to_name": y.name}]
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(doc, f)
    os.replace(tmp, path)


@pytest.mark.parametrize("way", ("out", "in"))
@pytest.mark.parametrize("kind", ("open", "grants"))
@pytest.mark.parametrize("first", ("mesh_only", "together", "mesh_first", "restart"))
def test_a_deny_between_two_cells_of_this_computer(net, impl, first, kind, way):
    """`mesh deny NAME NAME` for two cells of one computer writes both local aids; in the mesh they meet by their mesh aids,
    whichever of their two connections came first."""
    base, flows = _computer(net)
    if kind == "open":
        net.open()
    a, b = (_neighbour(net, base, n, impl, start=False) for n in ("alice", "bob"))
    _write(flows, a, b, allow=first == "together")
    a.start(), b.start()
    if kind == "grants":
        net.grants(1, {(a, b): ALL_BITS, (b, a): ALL_BITS})
    net.linked(a, b)
    if first == "mesh_first":
        _write(flows, a, b, allow=True)
        time.sleep(3)
    x, y = (a, b) if way == "out" else (b, a)
    x.send(y.name, "before")
    assert wait_for(lambda: y.cc.got("before"))
    sock = x.mirror(y.name)["messagingSocketPath"]
    _write(flows, a, b, allow=first in ("together", "mesh_first"), deny=way)
    if first == "restart":
        x.stop()
        x.start()
        y.send(x.name, "the other way is open", timeout=40)      # the mesh connection is up again, the local one never was
        assert wait_for(lambda: x.cc.got("the other way is open"))
        m = x.mirror(y.name)                                     # kept for the answer's receipt, if at all
        if m:
            _push(x, m["messagingSocketPath"], "blocked")
        assert not wait_for(lambda: y.cc.got("blocked"), timeout=2.5)
        return
    _push(x, sock, "blocked")
    assert not wait_for(lambda: y.cc.got("blocked"), timeout=2.5)
    y.send(x.name, "the other way is open")
    assert wait_for(lambda: x.cc.got("the other way is open"))


@pytest.mark.parametrize("way", ("out", "in"))
def test_a_deny_holds_while_the_connection_changes_from_local_to_mesh(net, impl, way):
    """Messages all the time while the mesh connection takes over from the local one: none gets through after the deny."""
    base, flows = _computer(net)
    net.open()
    a, b = (_neighbour(net, base, n, impl, start=False) for n in ("alice", "bob"))
    _write(flows, a, b, allow=True)
    a.start(), b.start()
    x, y = (a, b) if way == "out" else (b, a)
    assert wait_for(lambda: x.mirror(y.name) and y.mirror(x.name), timeout=30)
    sock = x.mirror(y.name)["messagingSocketPath"]
    _write(flows, a, b, deny=way)              # the allow goes too: the local connection closes, the mesh one stays or comes
    end, n = time.monotonic() + 8, 0
    time.sleep(0.05)
    while time.monotonic() < end:
        _push(x, sock, f"blocked {n}")
        n += 1
        m = x.mirror(y.name)
        sock = m["messagingSocketPath"] if m else sock
        time.sleep(0.2)
    time.sleep(1)
    assert not [i for i in range(n) if y.cc.got(f"blocked {i}")]


def test_a_deny_never_hits_another_cell(net, impl):
    """bob is blocked. carol, and another person's cell with a neighbour's name, get through."""
    base, flows = _computer(net)
    net.open()
    a, b = (_neighbour(net, base, n, impl) for n in ("alice", "bob"))
    c = net.cell("carol", OTHER)
    _write(flows, a, b, deny="out")
    net.linked(a, c)
    a.send("carol", "for carol")
    assert wait_for(lambda: c.cc.got("for carol"))
    assert wait_for(lambda: a.mirror("bob") is None)


@pytest.mark.parametrize("me", ME)
@pytest.mark.parametrize("kind", ("open", "grants"))
def test_a_deny_stops_a_message_that_is_held(net, impl, kind, me):
    """It waits for the person's yes in the agent host: a deny set meanwhile wins over that yes."""
    a, b = _pair(net, impl, kind, host=True)
    b.send("alice", "held")
    held = wait_for(lambda: a.host.held())
    assert held, a.stderr()[-1500:]
    _deny(net, a, b, me, "in")
    a.host.ask("deliver", id=held[0]["id"])
    assert not wait_for(lambda: a.cc.got("held"), timeout=2.5)
    mid = b.events("sent")[-1]["msg_id"]
    assert wait_for(lambda: b.outcomes(msg_id=mid, status="refused")), b.outcomes(msg_id=mid)


def test_a_damaged_file_refuses_everything_and_a_repaired_one_works_again(net, impl):
    a, b = _pair(net, impl, "open")
    a.send("bob", "before")
    assert wait_for(lambda: b.cc.got("before"))
    sock = a.mirror("bob")["messagingSocketPath"]
    a.flows.write_text('{"version": 1,\nGEHEIMWORT')
    _push(a, sock, "out")
    b.send("alice", "in")
    assert not wait_for(lambda: b.cc.got("out") or a.cc.got("in"), timeout=3)
    notes = wait_for(lambda: a.state.joinpath("blocks.json").exists() and json.loads(a.state.joinpath("blocks.json").read_text()))
    assert notes and "it isn't valid JSON, line 2" in notes["lines"][0]
    assert "GEHEIMWORT" not in a.state.joinpath("proxy.log").read_text() + json.dumps(notes)
    assert not any("GEHEIMWORT" in str(o) or "flows.json" in str(o) for o in b.events())     # the other side learns nothing of it
    _flows(a.flows)
    assert wait_for(lambda: not a.state.joinpath("blocks.json").exists())
    net.linked(a, b)
    b.send("alice", "works again")
    assert wait_for(lambda: a.cc.got("works again"))
