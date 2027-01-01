"""An unexpected error in one part of a cell's mesh connection: a4sx starts exactly that part again, and never gives up.
Until 1.1.1 such an error ended the whole mesh mode until somebody started the cell again, and a relay part ended without a
word: the cell still looked connected (1 January 2027)."""
from __future__ import annotations

import json
import os
import pathlib
import sys
import threading
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import clean_store, ipc, link_between, nodes, reg, short_tmp, wait_for  # noqa: E402,F401

LOOPS = {"lists": "_revocations_loop", "peers": "_peers_loop", "control": "_control_loop", "clock": "_clock_watch_loop"}


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(ipc, "MESH_PART_WAITS_S", (0.05,) * 5, raising=False)
    monkeypatch.setattr(ipc, "MESH_PART_SLOW_S", 0.05, raising=False)
    monkeypatch.setattr(ipc, "MESH_PART_SETTLED_S", 0.3, raising=False)


def fail_first(monkeypatch, name, times=1, when=lambda m: True):
    """MeshMode.<name> raises an error nobody expects the first `times` times."""
    real, left, calls = getattr(ipc.MeshMode, name), [times], []

    def fn(self, *a, **k):
        calls.append(time.monotonic())
        if left[0] > 0 and when(self):
            left[0] -= 1
            raise KeyError("unexpected")
        return real(self, *a, **k)
    fn.__name__ = name
    monkeypatch.setattr(ipc.MeshMode, name, fn)
    return calls


def parts(m, kind):
    return [e["reason"] for e in m.host.ev(kind)]


def listeners():
    return sorted(t.name for t in threading.enumerate() if t.name.startswith("a4sx-mesh") and t.name.endswith("accept"))


@pytest.mark.parametrize("part", sorted(LOOPS))
def test_one_error_restarts_that_part_only(nodes, quick, monkeypatch, part):
    calls = fail_first(monkeypatch, LOOPS[part])
    a = nodes("alice")
    assert wait_for(lambda: len(calls) == 2), "the part never ran again"
    assert not a.stopped and parts(a, "mesh_part_failed") == parts(a, "mesh_part_restarted") == [part]
    assert a.host.ev("mesh_part_failed")[0]["code"] == "KeyError" and a.host.ev("mesh_stopped") == []
    assert link_between(a, nodes("bob")) is not None      # and the cell works


@pytest.mark.parametrize("step", ["register", "mint", "_open_listeners", "_relay_first", "publish_if_due"])
def test_an_error_while_it_starts_is_tried_again_without_a_second_listener(nodes, quick, monkeypatch, step):
    before = listeners()
    fail_first(monkeypatch, step)
    a = nodes("alice", start=False)
    a.start()
    assert a.started.wait(20), a.host.events
    assert not a.stopped and parts(a, "mesh_part_failed") == ["start"]
    assert len(listeners()) == len(before) + 1
    assert wait_for(lambda: set(LOOPS) <= a.parts_started)
    assert link_between(a, nodes("bob")) is not None


def test_a_full_disk_while_the_id_is_saved_is_tried_again(nodes, quick, monkeypatch):
    real, left = ipc.MeshIdentity.save_instance, [2]

    def save(self, iid):
        if left[0]:
            left[0] -= 1
            raise OSError(28, "No space left on device")
        return real(self, iid)
    monkeypatch.setattr(ipc.MeshIdentity, "save_instance", save)
    a = nodes("alice", start=False)
    a.start()
    assert a.started.wait(20) and [e["count"] for e in a.host.ev("mesh_part_failed")] == [1, 2]


def test_the_listener_goes_on_with_the_same_port(nodes, quick, monkeypatch):
    fail_first(monkeypatch, "_accept_loop")
    a = nodes("alice")
    assert wait_for(lambda: "listen" in parts(a, "mesh_part_restarted"))
    port = a.listen_sock.getsockname()[1]
    b = nodes("bob")
    assert link_between(a, b) is not None and a.listen_sock.getsockname()[1] == port


def test_messages_under_way_arrive_once_each(nodes, quick, monkeypatch):
    a, b = nodes("alice"), nodes("bob")
    link = link_between(a, b)
    assert link is not None
    real, hit = ipc.MeshMode.control_tick, {a: 3, b: 3}

    def tick(self):
        if hit.get(self, 0) > 0:
            hit[self] -= 1
            raise KeyError("unexpected")
        return real(self)
    monkeypatch.setattr(ipc.MeshMode, "control_tick", tick)
    # the loop's own guard is stepped over too: what it reports with fails as well, as on 1 January
    ev, broken = type(a.host).event, {a.host: 3, b.host: 3}

    def event(self, kind, **kw):
        if kind == "mesh_control_error" and broken.get(self, 0) > 0:
            broken[self] -= 1
            raise OSError(22, "Invalid argument")
        return ev(self, kind, **kw)
    monkeypatch.setattr(type(a.host), "event", event)
    for i in range(300):
        link.send({"v": 1, "op": "msg", "msg_id": f"m-{i}", "body": "x"})
        time.sleep(0.01)
    assert wait_for(lambda: "control" in parts(a, "mesh_part_restarted") and "control" in parts(b, "mesh_part_restarted"))
    assert wait_for(lambda: len([1 for _p, f in b.host.frames if f.get("op") == "msg"]) >= 300)
    got = [f["msg_id"] for _p, f in b.host.frames if f.get("op") == "msg"]
    assert got == [f"m-{i}" for i in range(300)] and a.direct.get(b.iid) is link and link.alive


# ---- the guard itself ------------------------------------------------------------------------------------------------
class BareHost:
    """Only what the guard asks of a host."""
    _shutting_down, attach_ep = False, None

    def __init__(self):
        self.told = []

    def mesh_local_notice(self, key, text, **kw):
        self.told.append((key, text))


class Bare(ipc.MeshMode):
    """A mode without a registry: only what the guard needs; its waits are written down, not waited. `answers`: what asking
    anew gives, in order (then always yes)."""

    def __init__(self, answers=()):
        self.stopped, self.events, self.waits, self.views, self.asked = False, [], [], 0, 0
        self.lock, self.end_lock, self.host, self.answers = threading.RLock(), threading.RLock(), BareHost(), list(answers)
        self.on_wait = lambda: None

    def event(self, kind, **kw):
        self.events.append((kind, kw))

    def _sleep(self, s, wake=None):
        self.waits.append(s)
        self.on_wait()

    def write_peer_view(self):
        self.views += 1

    def _ask_anew(self, part):
        self.asked += 1
        return self.answers.pop(0) if self.answers else None


def test_ten_in_a_row_wait_longer_then_slowly_and_never_give_up(capsys):
    m, runs = Bare(), []

    def part():
        runs.append(1)
        if len(runs) <= 25:
            raise KeyError("unexpected")
    m._guarded(part, "relay")()
    assert len(runs) == 26 and not m.stopped and m.asked == 25
    for n, w in enumerate(m.waits, 1):
        full = (1, 2, 5, 15, 60)[n - 1] if n <= 5 else 300
        assert full * 0.75 <= w <= full * 1.25, (n, w)
    failed = [kw for k, kw in m.events if k == "mesh_part_failed"]
    assert [kw["count"] for kw in failed] == list(range(1, 26)) and {kw["reason"] for kw in failed} == {"relay"}
    assert m.views >= 25
    assert capsys.readouterr().err.count("it's started again by itself") == 5   # the 1st, 2nd, 4th, 8th and 16th
    hhmm = time.strftime("%H:%M")
    assert [k for k, _ in m.host.told] == ["mesh-part-down"], "told once, from the third failure on"
    assert m.host.told[0][1].startswith("This cell hasn't been fully connected to its mesh since ") and hhmm[:2] in m.host.told[0][1]


def test_a_stop_on_purpose_while_it_waits_stays_a_stop():
    m, runs = Bare(), []

    def part():
        runs.append(1)
        raise KeyError("unexpected")
    m.on_wait = lambda: setattr(m, "stopped", True)
    m._guarded(part, "control")()
    assert len(runs) == 1 and [k for k, _ in m.events] == ["mesh_part_failed"]


def test_an_error_out_of_a_stop_says_nothing_and_starts_nothing():
    m, runs = Bare(), []

    def part():
        runs.append(1)
        m.stopped = True          # the stop closed what the part was using
        raise OSError(9, "Bad file descriptor")
    m._guarded(part, "relay")()
    assert len(runs) == 1 and m.events == [] and m.waits == []


def test_a_part_that_ends_by_itself_is_not_started_again():
    """Signed out, revoked, removed: the loops return then."""
    m, runs = Bare(), []
    m._guarded(lambda: runs.append(1), "peers")()
    assert runs == [1] and m.waits == []


@pytest.mark.parametrize("code", ["instance_revoked", "auth_invalid", "member_inactive", "cell_moved"])
def test_a_revoked_or_removed_cell_is_not_started_again(nodes, quick, reg, code):
    a = nodes("alice")
    a.stop_mode(code=code, source="registry")
    n = len(a.host.events)
    time.sleep(1.0)
    assert a.stopped and a.stopped_code == code
    assert not [k for k, _kw in a.host.events[n:] if k.startswith("mesh_part")]


def test_an_ssl_that_can_never_work_still_ends_mesh_mode():
    m, ended = Bare(), []
    m.fail_mode = ended.append

    def part():
        raise ValueError("Unsupported protocol version 0x304")
    m._guarded(part, "start")()
    assert len(ended) == 1 and m.waits == []


# ---- the relay -------------------------------------------------------------------------------------------------------
class Conn:
    open_now = most = 0

    def __init__(self):
        self.done, self.remote_close, self.closed = threading.Event(), None, None
        Conn.open_now += 1
        Conn.most = max(Conn.most, Conn.open_now)

    def close(self, code=1000, reason=""):
        if self.closed is None:
            self.closed = (code, reason)
            Conn.open_now -= 1
        self.done.set()


def test_the_relay_is_down_before_anything_else_and_never_twice(monkeypatch):
    Conn.open_now = Conn.most = 0
    m, conns, seen = Bare(), [], []
    m.timing = {"backoff_start_s": 1.0, "backoff_max_s": 60.0, "relay_missing_s": 300.0}
    m.relay_settled, m.relay_conn, m.relay_up, m.relay_was_down = threading.Event(), None, False, False
    m.asleep, m.paused, m.token, left = False, None, "t", [3]
    m.own_ok = lambda: None

    def claim():
        if m.relay_up and left[0]:
            left[0] -= 1
            raise KeyError("unexpected")      # inside the loop, with its connection open
        return {"v": 1}
    m.relay_claim = claim

    def ws(query, **kw):
        c = Conn()
        conns.append(c)
        if len(conns) == 4:
            m.stopped = True                  # enough seen
        else:
            m.relay_up = True                 # the relay said `ready`
        return c
    m._relay_ws = ws
    m.on_wait = lambda: seen.append((m.relay_up, m.relay_conn, m.restarting(), conns[-1].closed is not None))
    m._guarded(m._relay_loop)()
    assert len(conns) == 4 and Conn.most == 1, "a second connection beside the old one"
    assert seen[:3] == [(False, None, ["relay"], True)] * 3, "it looked connected while it wasn't"


def test_an_old_connection_that_never_says_it_is_over_does_not_keep_the_relay_away(monkeypatch):
    """Its thread is gone without a word: after a while it's shut from here, said once, and the relay comes back."""
    import socket
    monkeypatch.setattr(ipc, "MESH_RELAY_END_S", 0.6, raising=False)
    m, conns, ends = Bare(), [], []
    m.timing = {"backoff_start_s": 1.0, "backoff_max_s": 60.0, "relay_missing_s": 300.0}
    m.relay_settled, m.relay_conn, m.relay_up, m.relay_was_down = threading.Event(), None, False, False
    m.asleep, m.paused, m.token = False, None, "t"
    m.own_ok = lambda: None

    class Mute:
        def __init__(self):
            self.sock, self.far = socket.socketpair()
            self.done, self.remote_close = threading.Event(), None

        def close(self, code=1000, reason=""):
            pass                                  # nobody left to do it, and `done` is never set

    def claim():
        if m.relay_up and len(conns) == 1:
            raise KeyError("unexpected")
        return {"v": 1}
    m.relay_claim = claim

    def ws(query, **kw):
        if conns:
            conns[0].far.settimeout(2)
            ends.append(conns[0].far.recv(1))     # the old one is shut before a new one is opened
            m.stopped = True
        conns.append(Mute())
        m.relay_up = True
        return conns[-1]
    m._relay_ws = ws
    t = threading.Thread(target=m._guarded(m._relay_loop), daemon=True)
    t.start()
    t.join(10)
    assert not t.is_alive(), "the relay part waits for ever"
    assert len(conns) == 2 and ends == [b""] and [k for k, _ in m.events].count("relay_close_late") == 1


def test_a_relay_connection_that_gets_no_thread_leaves_nothing_open(monkeypatch):
    import socket
    a, b = socket.socketpair()
    c = ipc.MeshRelayConn(type("M", (), {"timing": {}})(), a)

    def no_thread(self):
        raise RuntimeError("can't start new thread")
    monkeypatch.setattr(ipc.threading.Thread, "start", no_thread)
    with pytest.raises(RuntimeError):
        c.start()
    monkeypatch.undo()
    b.settimeout(2)
    assert b.recv(1) == b"" and not c.alive
    b.close()


# ---- how it shows ----------------------------------------------------------------------------------------------------
def test_the_peer_view_names_the_part_while_it_is_down(nodes, monkeypatch):
    monkeypatch.setattr(ipc, "MESH_PART_WAITS_S", (1.5,) * 5, raising=False)
    monkeypatch.setattr(ipc, "MESH_PART_SETTLED_S", 0.3, raising=False)
    fail_first(monkeypatch, "_peers_loop")
    a = nodes("alice")
    path = os.path.join(a.ident.dir, "peers.json")

    def view():
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)["publish"].get("restarting")
        except FileNotFoundError:
            return None
    assert wait_for(lambda: view() == ["peers"], 3)
    assert wait_for(lambda: view() is None, 15), "still shown long after it ran again"


@pytest.mark.parametrize("error", [OSError(28, "No space left on device"), ValueError("I/O operation on closed file")])
def test_a_second_log_that_cannot_be_written_ends_nothing(monkeypatch, error):
    class Full:
        def write(self, s):
            raise error
        flush = write
    m, runs = Bare(), []
    monkeypatch.setattr(ipc.sys, "stderr", Full())
    m.say("one line")

    def part():
        runs.append(1)
        if len(runs) < 3:
            raise KeyError("unexpected")
    m._guarded(part, "lists")()
    assert len(runs) == 3


def test_diagnose_says_what_is_down_and_never_that_messages_flow():
    from test_ipc_proxy_warming_backoff import _doc, amdx
    rep = lambda **kw: "\n".join(amdx._cell_diag_report(_doc(**kw), None, True))  # noqa: E731
    ok = {"list_fresh": True, "list_at": 1, "registry": "ok", "registered": True}
    assert "messages flow" in rep(**ok)
    down = rep(**ok, publish={"published": True, "restarting": ["relay"], "restarting_since": 38520, "restarting_why": "disk_full"})
    assert "messages flow" not in down and "not fully connected to the mesh since 10:42Z (relay: disk full)" in down
    off = rep(**ok, publish={"published": False, "mesh_stopped": "instance_revoked", "restarting": ["relay"]})
    assert "fully connected" not in off
    assert amdx._cell_diag_publish({"restarting": ["lists", "relay"]}) == {"restarting": ["lists", "relay"]}
    assert "mesh_part_failed" in amdx.CELL_DIAG_ERROR_EVENTS
    ev = amdx._cell_diag_event({"t": 1, "ev": "mesh_part_failed", "reason": "relay", "code": "KeyError", "count": 3, "wait_s": 8.1})
    assert ev["reason"] == "relay" and ev["code"] == "KeyError"


# ---- who may come back (builder-clients af97e72f) ---------------------------------------------------------------------
def waits_for_the_test(monkeypatch, part="_peers_loop"):
    """The part falls once and waits until the test lets it go on."""
    monkeypatch.setattr(ipc, "MESH_PART_WAITS_S", (0.05,) * 5, raising=False)
    monkeypatch.setattr(ipc, "MESH_PART_SLOW_S", 0.05, raising=False)
    go, real = threading.Event(), ipc.MeshMode._sleep

    def sleep(self, s, wake=None):
        if threading.current_thread() in waiting:
            while not go.wait(0.02) and not self.stopped:
                pass
        return real(self, s, wake)
    waiting, down = set(), ipc.MeshMode._part_down

    def part_down(self, *a, **k):
        waiting.add(threading.current_thread())
        return down(self, *a, **k)
    monkeypatch.setattr(ipc.MeshMode, "_sleep", sleep)
    monkeypatch.setattr(ipc.MeshMode, "_part_down", part_down)
    return go, fail_first(monkeypatch, part)


@pytest.mark.parametrize("part", ["_peers_loop", "_revocations_loop", "_clock_watch_loop"])
def test_revoked_between_the_fall_and_the_restart(nodes, reg, monkeypatch, part):
    go, calls = waits_for_the_test(monkeypatch, part)
    a = nodes("alice", timing={"revocations_every_s": 60, "token_refresh_s": 600})
    assert wait_for(lambda: a.host.ev("mesh_part_failed"))
    reg.revoke(a.mesh_id, "instance", a.iid)
    reg.mint_refuse, reg.mint_refuse_only = (403, "instance_revoked"), {a.iid}
    go.set()
    assert wait_for(lambda: a.stopped, 15), a.host.events[-5:]
    time.sleep(0.5)
    assert len(calls) == 1 and a.host.ev("mesh_part_restarted") == [] and a.host.ev("mesh_stopped")[0]["source"] == "registry"


def test_stopped_by_hand_in_the_same_moment():
    """The stop comes while the cell asks whether it may come back, and right after the yes."""
    for when in ("before the answer", "after the answer"):
        m, runs = Bare(), []

        def part():
            runs.append(1)
            raise KeyError("unexpected")
        ask = m._ask_anew

        def asked(p):
            if when == "before the answer":
                m._end()
            got = ask(p)
            m._end()
            return got
        m._ask_anew = asked
        m._guarded(part, "relay")()
        assert len(runs) == 1 and "mesh_part_restarted" not in [k for k, _ in m.events], when


def test_the_app_closing_is_an_end_too():
    m, runs = Bare(), []

    def part():
        runs.append(1)
        m.host._shutting_down = True
        raise ConnectionResetError("closed")
    m._guarded(part, "relay")()
    assert len(runs) == 1 and m.events == []


def test_a_server_that_can_not_be_asked_is_neither_a_yes_nor_a_no(nodes, reg, quick, monkeypatch):
    calls = fail_first(monkeypatch, "_peers_loop")
    real, away = ipc.MeshMode._mint_call, [True]

    def mint(self, path):
        if away[0] and calls:
            raise ipc.MeshError("unreachable", "no answer")
        return real(self, path)
    monkeypatch.setattr(ipc.MeshMode, "_mint_call", mint)
    a = nodes("alice")
    assert wait_for(lambda: [e for e in a.host.ev("mesh_part_failed") if e["code"] == "no_answer" and e["count"] >= 4], 15)
    assert len(calls) == 1 and not a.stopped and a.restarting() == ["peers"]
    assert [t for k, t in a.host.local if k == "mesh-part-down"]
    away[0] = False
    assert wait_for(lambda: len(calls) == 2, 15), a.host.events[-5:]
    assert link_between(a, nodes("bob")) is not None
    assert wait_for(lambda: [1 for k, _t in a.host.local if k == "mesh-part-back"], 10), "never said that it's back"


def test_two_falls_within_a_second_wait_longer_and_start_once_each(nodes, quick, monkeypatch):
    calls = fail_first(monkeypatch, "_control_loop", times=2)
    a = nodes("alice")
    assert wait_for(lambda: len(calls) == 3)
    time.sleep(0.5)
    assert len(calls) == 3 and [e["count"] for e in a.host.ev("mesh_part_failed")] == [1, 2]
    assert sum(t.name == "a4sx-mesh-accept" for t in threading.enumerate()) >= 1


def test_a_message_accepted_right_before_the_fall_arrives_exactly_once(short_tmp, reg, monkeypatch):
    """Two whole proxies: the queue belongs to the proxy, a fallen part doesn't touch it."""
    from test_ipc_proxy_mesh import FAST, MESH, make_proxy
    monkeypatch.setattr(ipc, "MESH_PART_WAITS_S", (0.05,) * 5, raising=False)
    ids = {n: ipc.MeshIdentity(ipc.mesh_key_dir(str(short_tmp / "keys"), n, MESH)) for n in ("alice", "bob")}
    px = {}
    for n, o in (("alice", "bob"), ("bob", "alice")):
        d = short_tmp / f"px-{n}" / "state"
        d.mkdir(parents=True, exist_ok=True)
        own = ipc.ensure_identity(str(d / "identity.json"), n, None)["aid"]
        p = px[n] = make_proxy(short_tmp, n, [{"from_aid": own, "to_aid": ids[o].aid, "direction": "both"}])
        p.harness_present = True
        p.conf["mesh"] = {"mesh_id": MESH, "tier": "reduced", "registry": reg.origin, "key": "a4sx_lib_" + "t" * 32,
                          "key_root": str(short_tmp / "keys"), "listen": ("127.0.0.1", 0), "allow_loopback": True, "timing": FAST}
        p.start_mesh()
    a, b = px["alice"], px["bob"]
    got, on_msg = [], type(b).on_frame

    def on_frame(self, link, fr):
        if self is b and fr.get("op") == "msg":
            got.append(fr["msg_id"])
        return on_msg(self, link, fr)
    monkeypatch.setattr(type(b), "on_frame", on_frame)
    tick, left = ipc.MeshMode._peers_step, {a.mesh: 1, b.mesh: 1}

    def step(self):
        if left.get(self, 0) and fell.is_set():
            left[self] -= 1
            raise SystemError("unexpected")      # past the loop's own guard: see `turn`
        return tick(self)

    def turn(self, step_, errs, kind):           # the loop's guard, whose own report fails as on 1 January
        try:
            return real_turn(self, step_, errs, kind)
        finally:
            if fell.is_set() and left.get(self, 1) == 0:
                left[self] = -1
                raise OSError(22, "Invalid argument")
    fell, real_turn = threading.Event(), ipc.MeshMode._loop_turn
    monkeypatch.setattr(ipc.MeshMode, "_peers_step", step)
    monkeypatch.setattr(ipc.MeshMode, "_loop_turn", turn)
    try:
        assert wait_for(lambda: a.by_name.get("bob") == ids["bob"].aid and b.by_name.get("alice") == ids["alice"].aid, 15)
        link = a.links[b.mesh.iid]
        for i in range(40):
            if i == 20:
                fell.set()
            link.send({"v": 1, "op": "msg", "msg_id": f"fall-{i}", "origin_proxy": a.mesh.iid, "delivery": "any",
                       "to": {"aid": ids["bob"].aid, "slot": "s1", "launch": "x", "name": "bob"},
                       "from": {"aid": ids["alice"].aid, "slot": "s1", "launch": a.launch, "name": "alice"},
                       "seq": i + 1, "epoch": 1, "ts": 0, "body": "hello", "sig": "", "hop": {"ttl": 16, "count": 1, "path": [a.mesh.iid]}})
            time.sleep(0.02)

        def log(p):
            return [json.loads(x) for x in (pathlib.Path(p.state) / "proxy.log").read_text().splitlines() if x.strip()]
        assert wait_for(lambda: [e for e in log(b) if e["ev"] == "mesh_part_restarted"], 15), "nothing fell"
        assert wait_for(lambda: len(got) >= 40)
        assert sorted(got) == sorted(f"fall-{i}" for i in range(40))
    finally:
        for p in (a, b):
            p.mesh.stop()


def test_ten_minutes_without_a_log_neither_fill_it_nor_stay_silent(tmp_path, monkeypatch):
    """The log's folder refuses every write, and the same error comes back at once each time: few tries, few lines once it
    works again, and the person hears of it all the same."""
    now = [1000.0]
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.state, p.id = str(tmp_path), "p-AAAAAAAAAA"
    p.log_lock, p.log_fh, p.log_size, p.log_rotate_at, p.log_rotor = threading.Lock(), None, 0, 0.0, None
    monkeypatch.setattr(ipc, "_log_clock", lambda: now[0])
    real, opens = p._open_log, []

    def refused():
        opens.append(now[0])
        raise OSError(28, "No space left on device")
    p._open_log = refused
    m, runs = Bare(), []
    m.event = lambda kind, **kw: p.event(kind, **kw)

    def sleep(s, wake=None):
        m.waits.append(s)
        now[0] += s
    m._sleep = sleep

    def part():
        runs.append(now[0])
        if now[0] < 1600:
            raise OSError(28, "No space left on device")
        p._open_log = real
        now[0] += ipc.PROXY_LOG_REOPEN_S + 1
        m.event("mesh_up")
    m._guarded(part, "control")()
    assert len(runs) <= 9 and len(opens) <= 40, (len(runs), len(opens))
    with open(tmp_path / "proxy.log", encoding="utf-8") as f:
        assert len(f.read().splitlines()) <= 3
    assert m.host.told and m.host.told[0][1].endswith(": the disk is full. a4sx keeps trying by itself.")


# ---- what is asked ---------------------------------------------------------------------------------------------------
def test_asking_anew_gets_a_token_the_keys_and_the_list_and_judges_the_links(nodes, reg):
    a, b = nodes("alice"), nodes("bob")
    assert link_between(a, b) is not None
    n, seen = len(reg.calls), []
    a.recheck_links = lambda: seen.append(1)
    assert a._ask_anew("relay") is None and seen
    asked = " ".join(str(c) for c in reg.calls[n:])
    assert "/credential" in asked and "revocations" in asked and "jwks" in asked


def test_what_is_missing_on_this_computer_keeps_it_waiting(nodes, tmp_path):
    a = nodes("alice")
    os.rename(a.ident.key, a.ident.key + ".away")
    assert a._ask_anew("relay") == "key_missing" and not a.stopped
    os.rename(a.ident.key + ".away", a.ident.key)
    d = tmp_path / "attach"
    (d / "cells").mkdir(parents=True)
    ep = a.host.attach_ep = type("Ep", (), {"dir": str(d), "iid": a.iid})()
    ep.bound_elsewhere = lambda: ipc.AttachEndpoint.bound_elsewhere(ep)
    assert a._ask_anew("relay") == "not_bound"
    (d / "bindings.json").write_text(json.dumps({"sessions": {"s1": {"instance_id": a.iid}}}))
    os.chmod(d / "bindings.json", 0o600)
    # the cell's own requests that failed while the key was away may keep every request back for a moment: asked again, as the program does
    assert wait_for(lambda: a._ask_anew("relay") is None, 10)
    (d / "bindings.json").write_text(json.dumps({"sessions": {"s1": {"instance_id": "ins_" + "9" * 32}}}))
    assert a._ask_anew("relay") == "not_bound" and not a.stopped


@pytest.mark.skipif(sys.platform == "win32", reason="Windows doesn't let anybody rename a lock file that is held open, so the case can't be made there")
def test_another_proxy_of_this_cell_ends_this_one(nodes, tmp_path, monkeypatch):
    a = nodes("alice")
    d = tmp_path / "attach"
    (d / "cells").mkdir(parents=True)
    path = ipc.attach_run_lock_path(str(d), a.iid)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    monkeypatch.setattr(ipc, "ATTACH_RUN_LOCKS", [fd])
    a.host.attach_ep = type("Ep", (), {"dir": str(d), "iid": a.iid, "bound_elsewhere": lambda self: True})()
    (d / "bindings.json").write_text("{}")
    os.chmod(d / "bindings.json", 0o600)
    assert a._ask_anew("relay") is None and not a.stopped
    os.rename(path, path + ".old")
    other = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    a._ask_anew("relay")
    assert a.stopped and a.stopped_code == "cell_in_use"
    os.close(fd)
    os.close(other)
