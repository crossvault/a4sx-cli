"""The file with this computer's blocks (flows.json) when it can't be used, and which addresses belong to one cell
The Go proxy has the same tests: ipcproxy-go/internal/proxy/block_file_test.go."""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import sys
import threading
import types
from unittest import mock

import pytest

from cli import ipc_proxy as ipc

A, B, C = ("I" + x * 43 for x in "ABC")
ME, BOB = (A, "alice"), (B, "bob")
VECTORS = json.loads((pathlib.Path(__file__).parent / "fixtures" / "flows_file_vectors.json").read_text())


class Clock:
    def __init__(self, mp):
        self.t = 1000.0
        mp.setattr(ipc.time, "monotonic", lambda: self.t)


class Host:
    """The parts of the proxy a FlowSource asks."""

    def __init__(self, **kw):
        self.log, self.agent, self.aid, self.mesh, self.mesh_aids = [], "alice", A, None, set()
        self.mine, self.names = set(), {}
        self.__dict__.update(kw)

    def event(self, ev, **kw):
        self.log.append((ev, kw))

    def said(self):
        return [kw["text"] for ev, kw in self.log if ev == "blocks_file"]

    def same_person(self, aid):
        return aid in self.mine

    def peer_label(self, aid):
        return self.names.get(aid)


def doc(*pairs, **names):
    return json.dumps({"version": 1, "rev": 1, "flows": [],
                       "denies": [{"id": f"d-{i}", "from_aid": x, "to_aid": y, **names} for i, (x, y) in enumerate(pairs)]})


def put(path, text):
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(text if isinstance(text, bytes) else text.encode())
    tmp.chmod(0o600)
    os.replace(tmp, path)


@pytest.fixture
def clock(monkeypatch):
    return Clock(monkeypatch)


class Second:
    """The second rules file of a proxy, whose own file only has a permission."""

    def __init__(self, first):
        self.first = first

    def __getattr__(self, k):
        return getattr(self.first if k in ("denied", "poll", "notes", "rev") else self.first.other, k)


@pytest.fixture(params=("our file", "the second file"))
def src(tmp_path, clock, request):
    path, ours = tmp_path / "flows.json", tmp_path / "ours.json"

    def make(text=None, host=None):
        if text is not None:
            put(path, text)
        if request.param == "our file":
            return path, ipc.FlowSource(host or Host(), path=str(path))
        put(ours, json.dumps({"version": 1, "rev": 1, "flows": [{"from_aid": A, "to_aid": B}]}))
        return path, Second(ipc.FlowSource(host or Host(), path=str(ours), other=str(path)))
    return make


def broken_read(monkeypatch, on):
    real = ipc.pf_open_regular

    def opn(path, *a, **kw):
        if on["fail"] and str(path).endswith("flows.json"):
            raise PermissionError(13, "GEHEIMWORT")
        return real(path, *a, **kw)
    monkeypatch.setattr(ipc, "pf_open_regular", opn)


@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_what_the_proxy_takes_and_what_it_says(src, v):
    path, fs = src(bytes.fromhex(v["hex"]))
    assert (fs.state, fs.why) == (v["state"], v["why"])
    assert fs.denied((C, "carol"), ME) is (v["state"] != "ok")
    assert "GEHEIMWORT" not in repr(fs.p.log) + repr(fs.notes())


@pytest.mark.skipif(not hasattr(sys, "set_int_max_str_digits"), reason="this Python has no limit of its own")
def test_a_very_long_number_is_refused_whatever_limit_python_has(src):
    was = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(0)
    try:
        path, fs = src('{"version": 1, "rev": ' + "7" * 4301 + ', "flows": []}')
    finally:
        sys.set_int_max_str_digits(was)
    assert (fs.state, fs.why) == ("invalid", ipc.BLOCKS_WHY["invalid"])


def test_a_file_that_is_too_large_refuses_everything(src, monkeypatch):
    monkeypatch.setattr(ipc, "MAX_FLOWS_BYTES", 2 << 20)
    path, fs = src(b" " * ((2 << 20) + 1))
    assert (fs.state, fs.why) == ("too_big", "it is larger than 2 MiB")
    assert fs.denied(ME, BOB)


def test_no_file_means_no_blocks(src):
    path, fs = src()
    assert fs.state == "missing" and not fs.denied(ME, BOB) and fs.p.said() == [] and fs.notes() == []


def test_a_damaged_file_that_is_repaired_works_again(src, clock):
    path, fs = src(doc((A, B)))
    put(path, "{")
    assert fs.poll() and fs.denied(BOB, ME)
    assert fs.p.said() == [ipc.BLOCKS_TEXT_CLOSED.format(path=path, why="it isn't valid JSON, line 1")] == fs.notes()
    put(path, doc((A, B)))
    assert fs.poll() and fs.denied(ME, BOB) and not fs.denied(BOB, ME)
    assert fs.p.said()[1:] == [ipc.BLOCKS_TEXT_BACK.format(path=path)] and fs.notes() == []


def test_a_read_error_keeps_the_last_list_for_a_minute(src, clock, monkeypatch):
    path, fs = src(doc((A, B)))
    on = {"fail": False}
    broken_read(monkeypatch, on)
    on["fail"] = True
    clock.t += ipc.FLOW_FULL_S
    fs.poll()
    for _ in range(59):
        clock.t += 1
        assert not fs.poll() and fs.denied(ME, BOB) and not fs.denied(BOB, ME)
    assert fs.p.said() == []
    clock.t += 2
    assert fs.poll() and fs.state == "unreadable" and fs.denied(BOB, ME)
    assert fs.p.said() == [ipc.BLOCKS_TEXT_CLOSED.format(path=path, why="it can't be opened or read")]
    on["fail"] = False
    clock.t += 1
    assert fs.poll() and fs.denied(ME, BOB) and not fs.denied(BOB, ME)
    assert fs.p.said()[1:] == [ipc.BLOCKS_TEXT_BACK.format(path=path)]
    assert "GEHEIMWORT" not in repr(fs.p.log)


def test_a_read_that_works_again_starts_the_minute_anew(src, clock, monkeypatch):
    path, fs = src(doc((A, B)))
    on = {"fail": True}
    broken_read(monkeypatch, on)
    clock.t += ipc.FLOW_FULL_S
    fs.poll()
    for fail in (False, True):
        clock.t += 50
        on["fail"] = fail
        fs.poll()
    clock.t += 50
    fs.poll()
    assert fs.state == "ok" and fs.p.said() == []


def test_a_read_error_at_the_start_refuses_everything(src, clock, monkeypatch):
    on = {"fail": True}
    broken_read(monkeypatch, on)
    path, fs = src(doc((A, B)))
    assert fs.state == "unreadable" and fs.denied(BOB, ME) and len(fs.p.said()) == 1
    on["fail"] = False
    clock.t += 1
    assert fs.poll() and not fs.denied(BOB, ME)


def test_a_file_that_is_back_after_two_seconds_was_never_gone(src, clock):
    path, fs = src(doc((A, B)))
    path.unlink()
    for _ in range(4):
        fs.poll()
        assert fs.denied(ME, BOB)
        clock.t += 0.5
    put(path, doc((A, B)))
    assert not fs.poll() and fs.denied(ME, BOB)
    clock.t += 10
    fs.poll()
    assert fs.p.said() == [] and fs.notes() == []


@pytest.mark.parametrize("before", ("list", "damaged"))
def test_a_file_that_stays_away_is_gone_after_the_wait(src, clock, before):
    path, fs = src(doc((A, B)) if before == "list" else "{")
    said = len(fs.p.said())
    path.unlink()
    fs.poll()
    clock.t += 4.9
    fs.poll()
    assert fs.denied(ME, BOB) and fs.denied(BOB, ME) is (before == "damaged")
    clock.t += 0.2
    assert fs.poll() and not fs.denied(ME, BOB) and not fs.denied(BOB, ME)
    gone = ipc.BLOCKS_TEXT_GONE.format(path=path)
    clock.t += 30
    fs.poll()
    assert fs.p.said()[said:] == [gone] == fs.notes()
    put(path, doc((A, B)))
    fs.poll()
    assert fs.notes() == [] and fs.denied(ME, BOB)


def test_a_file_that_comes_back_damaged_refuses_everything(src, clock):
    path, fs = src(doc((A, B)))
    path.unlink()
    fs.poll()
    clock.t += 2
    put(path, "nonsense")
    assert fs.poll() and fs.denied(BOB, ME) and len(fs.p.said()) == 1


# ---- which addresses belong to one cell
def cert(aid_seed: int):
    der = ipc.mesh_cert_der(bytes([aid_seed]) * 32, bytes(range(16)))
    return der, ipc.mesh_aid_from_spki(ipc.cert_spki(der))


class Computer:
    def __init__(self, root):
        self.root = root
        for d in ("agents", "keys"):
            (root / d).mkdir(mode=0o700)

    def cell(self, name, aid=None, seed=None, mesh="msh_1"):
        d = self.root / "agents" / name
        d.mkdir(mode=0o700, exist_ok=True)
        if aid:
            (d / "identity.json").write_text(json.dumps({"v": 1, "aid": aid, "name": name}))
        if seed is None:
            return None
        k = self.root / "keys" / name / "mesh" / mesh
        k.mkdir(mode=0o700, parents=True, exist_ok=True)
        der, m = cert(seed)
        put(k / "cert.der", der)   # a new file each time, as the proxy writes it
        (k / "cert.der").chmod(0o600)
        return m

    def host(self, **kw):
        return Host(local_mode=True, conf={"state_dir": str(self.root / "agents" / "alice" / "state"),
                                           "mesh": {"key_root": str(self.root / "keys")}}, **kw)


@pytest.fixture
def pc(tmp_path):
    return Computer(tmp_path)


@pytest.mark.parametrize("entry", ("local", "mesh", "other mesh"))
@pytest.mark.parametrize("way", ("out", "in"))
def test_a_deny_means_the_cell_whatever_address_it_names(pc, src, entry, way):
    mine = {"local": A, "mesh": pc.cell("alice", A, 1), "other mesh": pc.cell("alice", A, 2, "msh_2")}
    bobs = {"local": B, "mesh": pc.cell("bob", B, 3), "other mesh": pc.cell("bob", B, 4, "msh_2")}
    h = pc.host(mesh=types.SimpleNamespace(ident=types.SimpleNamespace(aid=mine["mesh"])))
    x, y = (mine[entry], bobs[entry]) if way == "out" else (bobs[entry], mine[entry])
    path, fs = src(doc((x, y)), h)
    for me in (mine["local"], mine["mesh"]):
        for bob in (bobs["local"], bobs["mesh"]):
            s, d = ((me, "alice"), (bob, "bob"))
            assert fs.denied(s, d) is (way == "out") and fs.denied(d, s) is (way == "in")
            assert not fs.denied((me, "alice"), (C, "bob")) and not fs.denied((C, "bob"), (me, "alice"))


def test_a_neighbour_that_joins_the_mesh_later_and_one_with_a_new_key(pc, src):
    pc.cell("alice", A, 1), pc.cell("bob", B)
    path, fs = src(doc((A, B)), pc.host())
    assert fs.denied(ME, BOB)
    old = pc.cell("bob", seed=3)
    assert fs.denied(ME, (old, "bob"))
    new = pc.cell("bob", seed=4)
    assert new != old and fs.denied(ME, (new, "bob")) and fs.denied(ME, (old, "bob"))


def test_a_certificate_in_two_folders_belongs_to_both(pc, src):
    m = pc.cell("bob", B, 3)
    assert pc.cell("copy", C, 3) == m
    path, fs = src(doc((A, C)), pc.host())
    assert fs.denied(ME, (m, "bob"))


@pytest.mark.parametrize("broken", ("identity", "cert"))
def test_a_neighbour_whose_files_are_damaged(pc, src, clock, broken):
    m = pc.cell("bob", B, 3)
    f = {"identity": pc.root / "agents/bob/identity.json", "cert": pc.root / "keys/bob/mesh/msh_1/cert.der"}[broken]
    good = f.read_bytes()
    f.write_bytes(b"GEHEIMWORT")
    h = pc.host(mine={C, m}, names={C: "bob", m: "bob"}, mesh_aids={C, m, "I" + "D" * 43, "I" + "E" * 43})
    path, fs = src(doc((A, B), from_name="alice", to_name="bob"), h)
    assert fs.denied(ME, (m, "bob")) and fs.denied(ME, (m, None))
    assert not fs.denied(ME, ("I" + "D" * 43, "bob"))      # somebody else's cell of that name
    h.names["I" + "E" * 43] = "carol"
    h.mine.add("I" + "E" * 43)
    assert not fs.denied(ME, ("I" + "E" * 43, "carol")) and not fs.denied((m, "bob"), ME)
    assert len(fs.notes()) == 1 and str(f) in fs.notes()[0] and "GEHEIMWORT" not in fs.notes()[0]
    f.write_bytes(good)
    clock.t += 1
    assert fs.denied(ME, (m, "bob")) and not fs.denied(ME, (C, "bob")) and fs.notes() == []


@pytest.mark.parametrize("entry", ("local", "mesh"))
@pytest.mark.parametrize("over", ("local", "mesh"))
@pytest.mark.parametrize("broken", ("identity", "cert", "folder", "both"))
def test_a_neighbour_whose_files_cant_be_used_whatever_address_the_deny_and_the_link_have(pc, src, broken, over, entry):
    m = pc.cell("bob", B, 3)
    if broken in ("identity", "both"):
        (pc.root / "agents/bob/identity.json").write_text("x")
    if broken in ("cert", "both"):
        (pc.root / "keys/bob/mesh/msh_1/cert.der").write_bytes(b"x")
    if broken == "folder":              # it works for bob itself, but doesn't count as private for this proxy
        (pc.root / "agents/bob").chmod(0o777)
    other = "I" + "D" * 43              # another person's «bob» in the mesh
    h = pc.host(mine={m}, names={m: "bob", B: "bob", other: "bob"}, mesh_aids={m, other})
    path, fs = src(doc((A, {"local": B, "mesh": m}[entry]), from_name="alice", to_name="bob"), h)
    bob = {"local": B, "mesh": m}[over]
    assert fs.denied(ME, (bob, "bob")) and fs.denied(ME, (bob, None)) and not fs.denied((bob, "bob"), ME)
    assert not fs.denied(ME, (other, "bob")) and not fs.denied(ME, (C, "carol"))
    put(path, doc((A, other), from_name="alice", to_name="bob"))        # a deny for the other person's
    fs.poll()
    assert fs.denied(ME, (other, "bob")) and not fs.denied(ME, (bob, "bob")) and fs.notes() == []


def test_what_was_read_once_holds_when_a_file_breaks_later(pc, src, clock):
    m = pc.cell("bob", B, 3)
    path, fs = src(doc((A, B)), pc.host())
    assert fs.denied(ME, (m, "bob"))
    (pc.root / "keys/bob/mesh/msh_1/cert.der").write_bytes(b"x")
    (pc.root / "agents/bob/identity.json").write_text("x")
    clock.t += 60
    assert fs.denied(ME, (m, "bob")) and fs.notes() == []


def test_a_damaged_neighbour_no_deny_could_mean_changes_nothing(pc, src):
    pc.cell("bob", B, 3)
    (pc.root / "agents/bob/identity.json").write_text("x")
    path, fs = src(doc((A, C), to_name="carol"), pc.host(mine={B}, names={B: "bob"}))
    assert not fs.denied(ME, BOB) and fs.notes() == []


def test_files_that_are_not_ours_alone_or_links_are_not_used(pc, src):
    m = pc.cell("bob", B, 3)
    f = pc.root / "keys/bob/mesh/msh_1/cert.der"
    f.rename(f.with_name("real")), f.symlink_to(f.with_name("real"))
    path, fs = src(doc((A, B)), pc.host(mesh_aids={m}))
    assert not fs.denied(ME, (m, "bob")) and len(fs.notes()) == 1


@pytest.mark.parametrize("what", ("identity", "cert", "folder"))
def test_a_link_is_refused_where_the_system_cant_do_it_while_opening(pc, src, monkeypatch, what):
    """Windows has no O_NOFOLLOW."""
    monkeypatch.setattr(ipc, "PF_O_NOFOLLOW", 0)
    m = pc.cell("bob", B, 3)
    f = pc.root / {"identity": "agents/bob/identity.json", "cert": "keys/bob/mesh/msh_1/cert.der", "folder": "agents/bob"}[what]
    real = pc.root / "real"
    f.rename(real), f.symlink_to(real, target_is_directory=what == "folder")
    path, fs = src(doc((A, m), (A, B)), pc.host(mesh_aids={m}))
    assert fs.denied(ME, (m, "bob")) and list(fs.book.faults) == ["bob"]
    assert fs.book.local.get("bob") == (B if what == "cert" else None)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes in folders here")
@pytest.mark.parametrize("where", ("keys/bob", "keys/bob/mesh", "keys/bob/mesh/msh_1", "agents/bob"))
def test_a_named_pipe_where_a_folder_should_be_never_makes_it_wait(pc, src, where):
    p = pc.root / where
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.mkfifo(p, 0o600)
    got = []
    t = threading.Thread(target=lambda: got.append(src(doc((A, C)), pc.host())[1].denied(ME, BOB)), daemon=True)
    t.start(), t.join(10)
    assert got == [False]


def test_a_blocked_cell_that_moves_to_this_computer(pc, src):
    path, fs = src(doc((A, C)), pc.host())
    fs.book.remember("ins_1", C)
    m = pc.cell("bob", B, 3)
    fs.book.remember("ins_1", m)
    assert fs.denied(ME, (m, "bob")) and fs.denied(ME, BOB)
    assert not fs.denied(ME, ("I" + "D" * 43, "bob"))


@pytest.mark.parametrize("by", ("its address", "a neighbour's other address"))
def test_a_blocked_cell_that_moves_very_often(pc, src, by):
    first = pc.cell("bob", B, 3)
    path, fs = src(doc((A, first if by == "its address" else B)), pc.host())
    fs.book.remember("ins_1", first)
    for i in range(20):
        aid = f"I{i:043d}"
        fs.book.remember("ins_1", aid)
        assert fs.denied(ME, (aid, "bob")), i
    assert len(fs.book.seen["ins_1"]) == 8 and fs.book.seen["ins_1"][0] == first


def test_a_blocked_cell_that_moves_often_while_the_file_is_damaged(src, clock):
    path, fs = src(doc((A, B)))
    fs.book.remember("ins_1", B)
    put(path, "{")
    fs.poll()
    for i in range(20):
        fs.book.remember("ins_1", f"I{i:043d}")
    assert fs.closed
    put(path, doc((A, B)))
    fs.poll()
    assert not fs.closed and fs.denied(ME, (f"I{19:043d}", "bob")) and not fs.denied(ME, (C, "bob"))


def test_many_cells_never_push_out_a_blocked_one(src, monkeypatch):
    monkeypatch.setattr(ipc.CellAddresses, "SEEN_MAX", 4)
    path, fs = src(doc((A, B)))
    fs.book.remember("ins_0", B)
    for i in range(1, 20):
        fs.book.remember(f"ins_{i}", f"I{i:043d}")
    fs.book.remember("ins_0", C)
    assert fs.denied(ME, (C, "bob")) and len(fs.book.seen) == 4


def test_a_name_that_another_cell_gets(pc, src, clock):
    """bob becomes robert, and a new bob comes: a block of the new one isn't one of robert."""
    old = pc.cell("bob", B, 3)
    path, fs = src(doc((A, C)), pc.host())
    assert not fs.denied(ME, (old, "bob"))
    for d in ("agents", "keys"):
        (pc.root / d / "bob").rename(pc.root / d / "robert")
    new = pc.cell("bob", C, 4)
    clock.t += ipc.FLOW_FULL_S + 1
    assert not fs.denied(ME, (old, "robert")) and not fs.denied(ME, (B, "robert"))
    assert fs.denied(ME, (new, "bob")) and fs.denied(ME, (C, "bob"))


def rename(pc, old, new):
    for d in ("agents", "keys"):
        (pc.root / d / old).rename(pc.root / d / new)


def test_a_blocked_cell_with_a_new_key_that_is_renamed(pc, src, clock):
    """The block names bob's mesh address; he gets a new key (and a new instance id), becomes robert, and a new bob comes."""
    first = pc.cell("bob", B, 3)
    path, fs = src(doc((A, first)), pc.host())
    assert fs.denied(ME, (first, "bob"))
    second = pc.cell("bob", B, 4)
    clock.t += ipc.FLOW_FULL_S + 1
    assert fs.denied(ME, (second, "bob"))
    rename(pc, "bob", "robert")
    new = pc.cell("bob", C, 5)
    for _ in range(2):
        clock.t += ipc.FLOW_FULL_S + 1
        assert all(fs.denied(ME, (x, "robert")) for x in (first, second, B))
        assert not fs.denied(ME, (new, "bob")) and not fs.denied(ME, (C, "bob"))
    rename(pc, "robert", "rob")                                        # and once more, with another robert
    other = pc.cell("robert", "I" + "D" * 43, 6)
    third = pc.cell("rob", B, 7)
    clock.t += ipc.FLOW_FULL_S + 1
    assert all(fs.denied(ME, (x, "rob")) for x in (first, second, third, B))
    assert not any(fs.denied(ME, (x, "x")) for x in (new, C, other, "I" + "D" * 43))


def test_a_blocked_cell_that_leaves_a_mesh_and_gets_a_new_identity(pc, src, clock):
    first, second = pc.cell("bob", B, 3), pc.cell("bob", B, 4, "msh_2")
    path, fs = src(doc((A, first)), pc.host())
    assert fs.denied(ME, (second, "bob"))
    shutil.rmtree(pc.root / "keys/bob/mesh/msh_1")
    pc.cell("bob", C)
    clock.t += ipc.FLOW_FULL_S + 1
    assert all(fs.denied(ME, (x, "bob")) for x in (first, second, B, C))   # its key in the other mesh says it's the same cell


def test_former_cells_have_an_upper_limit_but_no_blocked_one_goes(pc, src, clock, monkeypatch):
    monkeypatch.setattr(ipc.CellAddresses, "AGENTS_MAX", 4)
    first = pc.cell("bob", B, 3)
    path, fs = src(doc((A, first)), pc.host())
    assert fs.denied(ME, (B, "bob"))
    for i in range(12):
        shutil.rmtree(pc.root / "keys/bob")
        pc.cell("bob", f"I{i:043d}", 10 + i)
        clock.t += ipc.FLOW_FULL_S + 1
        assert fs.denied(ME, (B, "x")) and not fs.denied(ME, (f"I{i:043d}", "bob"))
    assert len(fs.book.former) == 4


def test_many_ids_with_the_same_blocked_address_have_an_upper_limit(src, monkeypatch):
    monkeypatch.setattr(ipc.CellAddresses, "SEEN_MAX", 4)
    path, fs = src(doc((A, B)))
    for i in range(20):
        fs.book.remember(f"ins_{i}", B)
    assert list(fs.book.seen) == [f"ins_{i}" for i in range(16, 20)] and fs.book.by_aid == {B: "ins_19"}
    fs.book.remember("ins_19", C)
    assert fs.denied(ME, (C, "bob"))


@pytest.mark.parametrize("what", ("identity", "cert", "folder"))
def test_a_windows_junction_is_refused_like_a_link(pc, src, monkeypatch, what):
    m = pc.cell("bob", B, 3)
    f = pc.root / {"identity": "agents/bob/identity.json", "cert": "keys/bob/mesh/msh_1/cert.der", "folder": "agents/bob"}[what]
    ino = f.stat().st_ino
    monkeypatch.setattr(ipc, "_win_reparse", lambda st: st.st_ino == ino)
    path, fs = src(doc((A, m), (A, B)), pc.host(mesh_aids={m}))
    assert fs.denied(ME, (m, "bob"))
    assert list(fs.book.faults) == ["bob"] and fs.book.local.get("bob") == (B if what == "cert" else None)
    assert bool(fs.book.mesh.get("bob")) is (what != "cert")


def test_every_link_that_comes_up_names_its_address():
    p = mock.MagicMock(harness_present=False)
    link = mock.MagicMock(info={"sub": "ins_1"}, entry={"aid": C}, peer="ins_1", _mesh_seq=0)
    ipc.Proxy.mesh_link_up(p, link)
    p.mesh_link_seen.assert_called_once_with(link)


def test_a_blocked_cell_that_comes_back_with_a_new_address(src):
    h = Host(names={C: "bo\u202eb\nx"}, agent="al\nice")
    path, fs = src(doc((A, B)), h)
    fs.book.remember("ins_1", B)
    fs.book.remember("ins_1", C)
    assert fs.denied(ME, (C, None)) and fs.denied(ME, (C, None))
    text = ipc.BLOCKS_TEXT_MOVED.format(name="bo b x", own="al ice")
    assert h.said() == [text] == fs.notes()
    assert not fs.denied(ME, ("I" + "D" * 43, "bob"))


@pytest.mark.parametrize("entry", ("local", "mesh"))
@pytest.mark.parametrize("way", ("out", "in"))
def test_a_blocked_neighbour_that_moves_to_another_computer(pc, src, clock, entry, way):
    m = pc.cell("bob", B, 3)
    h = pc.host(mesh_aids={m, C})
    pair = (A, {"local": B, "mesh": m}[entry])
    path, fs = src(doc(pair if way == "out" else pair[::-1]), h)
    fs.book.remember("ins_1", m)
    fs.book.remember("ins_1", C)            # the same cell, with the key it has on the other computer
    s, d = (ME, (C, "bob")) if way == "out" else ((C, "bob"), ME)
    assert fs.denied(s, d) and not fs.denied(d, s)
    assert h.said() == [ipc.BLOCKS_TEXT_MOVED.format(name="bob", own="alice")]
    shutil.rmtree(pc.root / "agents/bob"), shutil.rmtree(pc.root / "keys/bob")      # the old folders go, and it moves again
    clock.t += ipc.FLOW_FULL_S + 1
    third = "I" + "E" * 43
    fs.book.remember("ins_1", third)
    for x in (C, third):
        s, d = (ME, (x, "bob")) if way == "out" else ((x, "bob"), ME)
        assert fs.denied(s, d) and not fs.denied(d, s)
    other = "I" + "D" * 43
    fs.book.remember("ins_2", other)
    assert not fs.denied(ME, (other, "bob")) and not fs.denied((other, "bob"), ME)


@pytest.mark.parametrize("allowed", (True, False), ids=("kept", "closed-by-the-rules"))
def test_the_first_message_on_a_link_of_a_blocked_cell_that_moved(src, allowed):
    """A link whose `start` already lets a message in: the proxy knows by then whose address it is."""
    path, fs = src(doc((B, A)))
    fs.book.remember("ins_1", B)
    got = []
    m = mock.MagicMock(stopped=False, asleep=None, paused=None, direct={}, vias={}, host=mock.MagicMock(mesh_aids=set()))
    m.host.mesh_link_seen = lambda link: ipc.Proxy.mesh_link_seen(types.SimpleNamespace(flows=fs), link)
    m.grants_link_ok.return_value = allowed
    link = mock.MagicMock(info={"aud": "msh_1", "sub": "ins_1"}, peer="ins_1", kind="island", entry={"aid": C, "name": "bob"})
    link.start = lambda: got.append(fs.denied((C, "bob"), ME))
    ipc.MeshMode._link_up(m, link)
    assert got == [True]


def test_the_first_message_through_another_cell_from_a_blocked_cell_that_moved(src):
    """A session through another cell takes messages as soon as it is in `vias`."""
    path, fs = src(doc((B, A)))
    fs.book.remember("ins_1", B)
    got = []

    class Vias(dict):
        def __setitem__(self, k, v):
            got.append(fs.denied((C, "bob"), ME))
            super().__setitem__(k, v)
    m = mock.MagicMock(stopped=False, asleep=False, paused=None, direct={}, vias=Vias(), relay_defer={},
                       lock=threading.RLock(), host=mock.MagicMock(mesh_aids=set()))
    m.host.mesh_link_seen = lambda link: ipc.Proxy.mesh_link_seen(types.SimpleNamespace(flows=fs), link)
    m.grants_link_ok.return_value = True
    sess = mock.MagicMock(info={"aud": "msh_1", "sub": "ins_1"}, peer="ins_1", entry={"aid": C, "name": "bob"})
    assert ipc.MeshMode._via_up(m, sess) and got == [True]


def test_a_name_with_hidden_characters_in_the_neighbour_text():
    b = ipc.CellAddresses(Host())
    b.local["bob"], b.faults = B, {"bob": ("/x/\u202ebob\ny", "it can't be opened or read")}
    (t,) = b.notes([{"from_aid": A, "to_aid": B}])
    assert t == ipc.BLOCKS_TEXT_NEIGHBOUR.format(name="bob", path="/x/ bob y", why="it can't be opened or read")


def test_a_change_another_poll_took_still_updates_the_rows(src):
    path, fs = src(doc())
    was = fs.rev
    put(path, doc((A, B)))
    assert fs.poll() and not fs.poll() and fs.rev != was


def test_two_threads_that_ask_about_a_damaged_neighbour_never_wait_for_each_other(pc, src):
    """`same_person` needs the proxy's lock, and check_flows asks `denied` while it holds that lock."""
    m = pc.cell("bob", B, 3)
    (pc.root / "agents/bob/identity.json").write_text("x")
    asked, h = threading.Event(), pc.host(names={m: "bob"})
    h.lock = threading.RLock()

    def same_person(aid):
        asked.set()
        with h.lock:
            return True
    h.same_person = same_person
    path, fs = src(doc((A, B), from_name="alice", to_name="bob"), h)
    fs.book.mesh.clear()                # its certificate wasn't read either: only the name is left
    got = []

    def under_the_proxys_lock():
        with h.lock:
            held.set()
            asked.wait(5)
            got.append(fs.denied(ME, (m, "bob")))
    held = threading.Event()
    (pc.root / "keys/bob/mesh/msh_1/cert.der").write_bytes(b"x")
    ts = [threading.Thread(target=under_the_proxys_lock, daemon=True),
          threading.Thread(target=lambda: (held.wait(5), got.append(fs.denied(ME, (m, "bob")))), daemon=True)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    assert got == [True, True]


def _counted(b):
    n, scan = [0], b.scan

    def counted():
        n[0] += 1
        scan()
    b.scan = counted
    return n


@pytest.mark.parametrize("seen", (True, False), ids=("in-the-mesh", "never-seen"))
def test_cells_elsewhere_dont_make_it_read_the_folders_again_and_again(pc, src, seen, monkeypatch):
    pc.cell("bob", B, 3)
    path, fs = src(doc((A, B)), pc.host())
    aids = [f"I{i:043d}" for i in range(40)]
    if seen:
        for i, a in enumerate(aids):
            fs.book.remember(f"ins_{i}", a)
    n, rounds = _counted(fs.book), []
    for _ in range(5):
        before = n[0]
        assert not any(fs.denied(ME, (a, "x")) for a in aids)
        rounds.append(n[0] - before)
    assert rounds[0] <= (1 if seen else 41) and rounds[1:] == [0] * 4
    # a new neighbour is still seen at once, and the list of unknown ones stays small
    new = pc.cell("bob", seed=9)
    assert fs.denied(ME, (new, "bob"))
    monkeypatch.setattr(fs.book, "SEEN_MAX", 50)
    for i in range(200):
        fs.denied(ME, (f"I{i + 1000:043d}", "x"))
    assert len(fs.book.unknown) <= 50 + 41
