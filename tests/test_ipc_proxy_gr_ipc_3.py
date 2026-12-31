"""Tests for cli/ipc_proxy.py, repairs of 1.1.1: third quarter."""
import collections
import importlib.util
import json
import pathlib
import socket
import threading
import time
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ipc_proxy_gr3", ROOT / "cli" / "ipc_proxy.py")
ipc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipc)


def _fake_mesh():
    m = types.SimpleNamespace(out_total=0, out_lock=threading.Lock(), relay_recent={})

    def out_reserve(n, force=False):
        with m.out_lock:
            if not force and m.out_total + n > ipc.MESH_OUT_TOTAL_MAX:
                return False
            m.out_total += n
            return True

    def out_release(n):
        with m.out_lock:
            m.out_total = max(0, m.out_total - n)

    m.out_reserve = out_reserve
    m.out_release = out_release
    return m


def _fake_mesh_link(mesh):
    lk = ipc.MeshLink.__new__(ipc.MeshLink)
    lk.peer = "ins_" + "b" * 32
    lk.alive = True
    lk.closing = None
    lk.entry = None
    lk.mesh_link = True
    lk.path = "direct"
    lk.active_at = 0.0
    lk.q = collections.deque()
    lk.q_lock = threading.Lock()
    lk.buffered = 0
    lk.over_since = None
    lk.over_noticed = False
    lk.mesh = mesh
    lk.proxy = types.SimpleNamespace(event=lambda *a, **k: None)
    lk.qseq = 0
    lk.pings = collections.deque()
    lk.pings_lost = False
    lk.acked_seq = None
    lk.wakes = 0
    lk._wake = lambda: setattr(lk, "wakes", lk.wakes + 1)
    return lk


def _proxy_stub():
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.lock = threading.Lock()
    p.seen_ann = collections.OrderedDict()
    p.routes = {}
    p.links = {}
    p.by_name = {}
    p.dstate = {}
    p.queues = {}
    p.cells = collections.OrderedDict()
    p.agent = "self.agent"
    p.aid = "A_SELF"
    p.id = "P_SELF"
    p.events = []
    p._me = lambda _link: ("A_SELF", "P_SELF")
    p.home_ok = lambda *_a: True
    p.event = lambda ev, **kw: p.events.append((ev, kw))
    p.request_sync = lambda: None
    p.drain_soon = lambda _name: None
    p.native_in = {}
    p.held_aged = []
    p.host_hold = None
    return p


def _ann_frame(name, aid, origin, slot="s1", launch="L1", epoch=1, seq=1, op="announce"):
    ann = {
        "v": ipc.V,
        "kind": op,
        "aid": aid,
        "name": name,
        "slot": slot,
        "launch": launch,
        "epoch": epoch,
        "seq": seq,
        "origin_proxy": origin,
    }
    return {"v": ipc.V, "op": op, "ann": json.dumps(ann)}


# ---------------------------------------------------------------- Fault 1: MeshLink / ViaSession close races

def test_mesh_link_send_t_after_io_finally_does_not_leak_out_total_or_queue(monkeypatch):
    mesh = _fake_mesh()
    lk = _fake_mesh_link(mesh)
    orig_frame_bytes = ipc.mesh_frame_bytes

    def racing_frame_bytes(fr):
        data = orig_frame_bytes(fr)
        if fr.get("t") == "msg":
            # Simulate _io()'s finally completing after send_t read self.alive == True
            # and before send_t acquired self.q_lock.
            lk.close("leaving")
            with lk.q_lock:
                left, lk.buffered = lk.buffered, 0
                lk.q.clear()
            mesh.out_release(left)
            lk.wakes = 0
        return data

    monkeypatch.setattr(ipc, "mesh_frame_bytes", racing_frame_bytes)
    assert lk.send_t({"t": "msg", "m": {"op": "ping"}}) is False
    assert mesh.out_total == 0
    assert lk.buffered == 0
    assert list(lk.q) == []
    assert lk.wakes == 0


def test_mesh_link_send_t_racing_close_does_not_queue_after_close(monkeypatch):
    mesh = _fake_mesh()
    lk = _fake_mesh_link(mesh)
    orig_frame_bytes = ipc.mesh_frame_bytes

    def racing_frame_bytes(fr):
        data = orig_frame_bytes(fr)
        if fr.get("t") == "msg":
            lk.close("leaving")
        return data

    monkeypatch.setattr(ipc, "mesh_frame_bytes", racing_frame_bytes)
    assert lk.send_t({"t": "msg", "m": {"op": "ping"}}) is False
    assert lk.qseq == 0
    assert [json.loads(raw[4:])["t"] for raw in lk.q] == ["close"]


def test_via_session_send_inner_racing_close_does_not_send_after_via_close():
    sent = []
    signed = []
    relay_link = types.SimpleNamespace(alive=True, send_t=lambda fr: sent.append(fr) or True)
    mesh = types.SimpleNamespace(
        mesh_id="msh_" + "a" * 32,
        iid="ins_" + "a" * 32,
        ident=types.SimpleNamespace(sign=lambda _b: signed.append(True) or b"\x00" * 64),
        host=types.SimpleNamespace(rate=ipc.RATE_DEFAULT),
        via_gone=lambda *_a: None,
    )
    vs = ipc.ViaSession(mesh, relay_link, "vs1234", {"aud": mesh.mesh_id, "sub": "ins_" + "b" * 32, "aid": "A2"}, b"")
    real_lock = threading.Lock()

    class RacingLock:
        def __enter__(self):
            # Simulate close() completing between line `if not self.alive` and `with self.lock:`
            vs.alive = False
            sent.append({"t": "via-close", "vs": "vs1234", "code": "leaving"})
            real_lock.acquire()
            return self

        def __exit__(self, *exc):
            real_lock.release()

    vs.lock = RacingLock()
    assert vs.send_inner({"op": "msg"}) is False
    assert signed == []
    assert vs.ctr_out == 0
    assert [fr["t"] for fr in sent] == ["via-close"]


def test_mesh_link_wake_never_called_after_io_finally_releases_lock():
    # _io()'s finally must flip self.alive = False while holding self.q_lock so
    # send_t()/close() (which check self.alive and wake under self.q_lock) cannot
    # race with pf_wake_close().
    mesh = _fake_mesh()
    a, b = socket.socketpair()
    lk = ipc.MeshLink.__new__(ipc.MeshLink)
    lk.peer = "ins_" + "c" * 32
    lk.alive = True
    lk.closing = None
    lk.entry = None
    lk.mesh_link = True
    lk.path = "direct"
    lk.active_at = 0.0
    lk.q = collections.deque()
    lk.q_lock = threading.Lock()
    lk.buffered = 0
    lk.over_since = None
    lk.over_noticed = False
    lk.mesh = mesh
    lk.mesh.timing = dict(ipc.MESH_TIMING)
    lk.mesh.link_gone = lambda _l: None
    lk.mesh.link_tick = lambda _l: None
    lk.proxy = types.SimpleNamespace(event=lambda *a, **k: None)
    lk.qseq = 0
    lk.pings = collections.deque()
    lk.pings_lost = False
    lk.acked_seq = None
    lk.sock = a
    lk.wake_r, lk.wake_w = ipc.pf_wake_pair()
    a.setblocking(False)
    b.close()
    t = threading.Thread(target=lk._io, daemon=True)
    t.start()
    t.join(timeout=2.0)
    assert not t.is_alive()
    assert lk.alive is False
    assert lk.send_t({"t": "ping"}) is False
    assert mesh.out_total == 0
    assert lk.buffered == 0
    # Verify source invariant directly for the exact finally block ordering.
    src = (ROOT / "cli" / "ipc_proxy.py").read_text(encoding="utf-8")
    fin_idx = src.index("        finally:\n            with self.q_lock:\n                self.alive = False\n                left, self.buffered = self.buffered, 0")
    assert fin_idx > 0


# ---------------------------------------------------------------- Fault 2: Proxy.on_announce ordering & seen_ann

def test_on_announce_stale_seq_does_not_drop_existing_stale_route():
    p = _proxy_stub()
    dead_link = types.SimpleNamespace(peer="P1", entry={"name": "alice", "aid": "A_OLD"}, alive=False)
    new_link = types.SimpleNamespace(peer="P2", entry={"name": "alice", "aid": "A_NEW"}, alive=True)
    p.routes["A_OLD"] = {"name": "alice", "origin": "P1", "link": dead_link, "slots": {"s1": {"launch": "L0", "seq": 1, "epoch": 1}}}
    p.by_name["alice"] = "A_OLD"
    p.routes["A_NEW"] = {"name": "bob", "origin": "P2", "link": new_link, "slots": {"s1": {"launch": "L1", "seq": 10, "epoch": 1}}}
    p._route_stale = lambda rt, _lk: rt is not None and rt.get("origin") == "P1"

    p.on_announce(new_link, _ann_frame("alice", "A_NEW", "P2", slot="s1", launch="L1", seq=5), "announce")

    assert p.by_name.get("alice") == "A_OLD"
    assert "A_OLD" in p.routes
    assert not any(ev == "route_replaced" for ev, _ in p.events)


def test_on_announce_name_conflict_does_not_poison_seen_ann():
    p = _proxy_stub()
    live_link = types.SimpleNamespace(peer="P1", entry={"name": "alice", "aid": "A_OLD"}, alive=True)
    new_link = types.SimpleNamespace(peer="P2", entry={"name": "alice", "aid": "A_NEW"}, alive=True)
    p.routes["A_OLD"] = {"name": "alice", "origin": "P1", "link": live_link, "slots": {"s1": {"launch": "L0", "seq": 1, "epoch": 1}}}
    p.by_name["alice"] = "A_OLD"
    stale = {"flag": False}
    p._route_stale = lambda _rt, _lk: stale["flag"]
    fr = _ann_frame("alice", "A_NEW", "P2", slot="s1", launch="L1", seq=1)

    p.on_announce(new_link, fr, "announce")
    assert p.by_name["alice"] == "A_OLD"
    assert any(ev == "ann_refused" and kw.get("reason") == "name_conflict" for ev, kw in p.events)

    stale["flag"] = True
    p.on_announce(new_link, fr, "announce")
    assert p.by_name["alice"] == "A_NEW"
    assert "A_NEW" in p.routes


def test_on_announce_second_origin_does_not_poison_seen_ann():
    p = _proxy_stub()
    live_link = types.SimpleNamespace(peer="P1", entry={"name": "alice", "aid": "A1"}, alive=True)
    new_link = types.SimpleNamespace(peer="P2", entry={"name": "alice", "aid": "A1"}, alive=True)
    p.routes["A1"] = {"name": "alice", "origin": "P1", "link": live_link, "slots": {"s1": {"launch": "L0", "seq": 1, "epoch": 1}}}
    p.by_name["alice"] = "A1"
    stale = {"flag": False}
    p._route_stale = lambda _rt, _lk: stale["flag"]
    fr = _ann_frame("alice", "A1", "P2", slot="s1", launch="L1", seq=1)

    p.on_announce(new_link, fr, "announce")
    assert p.routes["A1"]["origin"] == "P1"
    assert any(ev == "ann_refused" and kw.get("reason") == "second_origin" for ev, kw in p.events)

    stale["flag"] = True
    p.on_announce(new_link, fr, "announce")
    assert p.routes["A1"]["origin"] == "P2"


# ---------------------------------------------------------------- Fault 3: Proxy.held_summary transient error

def test_held_summary_preserves_held_aged_on_transient_harness_error():
    p = _proxy_stub()
    p.held_aged = [(1700000000, (1234, 999), time.monotonic())]

    def boom():
        raise OSError("transient read failure")

    p.harness = boom
    assert p.held_summary() == (1, 1700000000)
    assert len(p.held_aged) == 1

    # When harness() cleanly reports no running harness, stale aged entries are cleared.
    p.harness = lambda: None
    assert p.held_summary() is None
    assert p.held_aged == []


# ---------------------------------------------------------------- Fault 4: MeshPreAuth lock discipline

def test_mesh_preauth_admit_and_shut_all_mark_and_shutdown_under_lock(monkeypatch):
    seen = []

    def spy_shutdown(sock):
        locked = pre.lock.acquire(blocking=False)
        if locked:
            pre.lock.release()
        seen.append((sock, not locked, ipc.MeshPreAuth.evicted(held1 if sock is x else held2)))

    monkeypatch.setattr(ipc, "_shutdown_only", spy_shutdown)
    x, y = socket.socketpair()
    try:
        held1, held2 = [x], [y]
        pre = ipc.MeshPreAuth(1, 1)
        assert pre.admit("a", held1) is not None
        assert pre.admit("b", held2) is not None
        assert seen == [(x, True, True)]
        pre.shut_all()
        assert seen == [(x, True, True), (y, True, True)]
    finally:
        x.close()
        y.close()


# ---------------------------------------------------------------- Fault 5: trailing newline regex anchors

@pytest.mark.parametrize("rx_name,good,bad", [
    ("MESH_OBJ_RE", "msh_" + "a" * 16, "msh_" + "a" * 16 + "\n"),
    ("MESH_OBJ_RE", "ins_" + "0" * 32, "ins_" + "0" * 32 + "\n"),
    ("MESH_MSG_ID_RE", "msg-1.abc:2_3", "msg-1.abc:2_3\n"),
    ("MESH_RULE_PEER_RE", "a" * 32, "a" * 32 + "\n"),
    ("MESH_CONV_RE", "AbCdEf0123456789", "AbCdEf0123456789\n"),
    ("ACP_PIPE_RX", r"\\.\pipe\LOCAL\a4sx-acp-" + "0" * 32, r"\\.\pipe\LOCAL\a4sx-acp-" + "0" * 32 + "\n"),
])
def test_mesh_id_and_pipe_regexes_reject_trailing_newline(rx_name, good, bad):
    rx = getattr(ipc, rx_name)
    assert rx.match(good) is not None
    assert rx.match(bad) is None


def test_mesh_echo_id_and_acp_endpoint_ok_reject_trailing_newline():
    assert ipc.mesh_echo_id("msg-1") == "msg-1"
    assert ipc.mesh_echo_id("msg-1\n") is None
    good_pipe = r"\\.\pipe\LOCAL\a4sx-acp-" + "0" * 32
    assert ipc.acp_endpoint_ok(good_pipe, win=True) is True
    assert ipc.acp_endpoint_ok(good_pipe + "\n", win=True) is False
