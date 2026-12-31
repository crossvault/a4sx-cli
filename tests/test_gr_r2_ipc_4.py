"""Tests for cli/ipc_proxy.py, more repairs of 1.1.1: last quarter."""
from __future__ import annotations

import collections
import json
import os
import pathlib
import socket
import threading
import time
import types

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_gr_r2_4_t", cache=False)

MESH = "msh_" + "a" * 32
IID_A = "ins_" + "1" * 32
IID_B = "ins_" + "2" * 32
IID_C = "ins_" + "3" * 32
PEER = (MESH, IID_B)


class _Clock:
    def __init__(self, t: float = 100.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class _FakeHost:
    def __init__(self) -> None:
        self.events = []
        self.links = {}
        self.local = []
        self.mesh_aids = set()
        self.harness_present = True
        self.dstate = {}
        self.queues = {}

    def event(self, kind, **kw):
        self.events.append((kind, kw))

    def mesh_link_up(self, link):
        self.links[link.peer] = link

    def mesh_link_down(self, link):
        if self.links.get(link.peer) is link:
            del self.links[link.peer]

    def mesh_link_notice(self, link, code, presence=False):
        pass

    def mesh_local_notice(self, key, text):
        self.local.append((key, text))

    def mesh_wants(self, aid):
        return True

    def on_frame(self, link, frame):
        pass


class _FakeLink:
    mesh_link, via = True, False

    def __init__(self, peer, kind="relay", alive=True, opened_by=IID_A):
        self.peer = peer
        self.kind = kind
        self.path = kind
        self.alive = alive
        self.opened_by = opened_by
        self.closed = None
        self.closing = None
        self.remote_code = None
        self.sent = []
        self.rx_clk = object()
        self.info = {"aud": MESH, "sub": peer, "mbr": "mbr_1", "exp": time.time() + 3600}
        self.entry = {"aid": "I" + "b" * 43, "name": "peer"}
        self.lock = threading.Lock()
        self.q_lock = threading.Lock()

    def send_t(self, fr):
        self.sent.append(fr)
        return True

    def close(self, code=None):
        self.alive = False
        self.closed = code or "leaving"
        self.closing = self.closed


def _bare_mode():
    m = object.__new__(ipc.MeshMode)
    m.host = _FakeHost()
    m.mesh_id = MESH
    m.iid = IID_A
    m.timing = dict(ipc.MESH_TIMING)
    m.lock = threading.RLock()
    m.state_lock = threading.Lock()
    m.publish_lock = threading.Lock()
    m.stopped = False
    m.asleep = False
    m.paused = None
    m.direct = {}
    m.vias = {}
    m.via_resp = {}
    m.via_pipes = {}
    m.via_pending = {}
    m.via_tls_wait = set()
    m.relays = {}
    m.retiring = {}
    m.relay_defer = {}
    m.relay_fast = {}
    m.fresh_demand = {}
    m.relay_asked = {}
    m.relay_recent = {}
    m.relay_refused_said = {}
    m.relay_ok = False
    m.relay = False
    m.via_ok = True
    m.peers = {}
    m.link_tokens = {}
    m.lists = {}
    m.token = "tok"
    m.token_claims = {"sub": IID_A, "aud": MESH, "mbr": "mbr_1", "iat": int(time.time()), "exp": int(time.time()) + 3600}
    m.out_total = 0
    m.out_lock = threading.Lock()
    m.ident = types.SimpleNamespace(spki=b"\x00" * 44, s256="a" * 43, aid="I" + "a" * 43)
    return m


# ---------------------------------------------------------------------------
# 1. MeshLink.send_t vs MeshLink._io finally: out_total leak
# ---------------------------------------------------------------------------
def test_mesh_link_send_t_after_io_exit_does_not_leak_out_total(monkeypatch):
    m = _bare_mode()
    a, b = socket.socketpair()
    try:
        link = ipc.MeshLink(m, a, "tls", {"sub": IID_B, "aud": MESH, "aid": "I" + "b" * 43}, b"", opened_by=IID_A)
        in_encode = threading.Event()
        release_encode = threading.Event()
        real_bytes = ipc.mesh_frame_bytes

        def slow_bytes(fr):
            if fr.get("t") == "ping":
                in_encode.set()
                assert release_encode.wait(5.0)
            return real_bytes(fr)

        monkeypatch.setattr(ipc, "mesh_frame_bytes", slow_bytes)
        res = []
        t_send = threading.Thread(target=lambda: res.append(link.send_t({"t": "ping"})), daemon=True)
        t_send.start()
        assert in_encode.wait(5.0)

        # Simulate _io() hitting its finally block before send_t acquires q_lock.
        b.close()
        link._io()
        assert not link.alive
        assert m.out_total == 0

        release_encode.set()
        t_send.join(5.0)
        assert res == [False]
        assert m.out_total == 0
        assert link.buffered == 0
        assert not link.q
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# 2. MeshMode._unretire and _retire never leak superseded retiring relayed links
# ---------------------------------------------------------------------------
def test_unretire_closes_relayed_link_when_another_direct_link_replaced_new(monkeypatch):
    m = _bare_mode()
    monkeypatch.setattr(m, "_relink_refusal", lambda _l: None)
    relayed = _FakeLink(IID_B, kind="relay", alive=True)
    d1 = _FakeLink(IID_B, kind="tls", alive=False)
    d2 = _FakeLink(IID_B, kind="tls", alive=True)
    m.direct[IID_B] = d2
    m.retiring[IID_B] = (relayed, d1)

    assert m._unretire(d1) is None
    assert IID_B not in m.retiring
    assert m.direct[IID_B] is d2
    assert not relayed.alive and relayed.closed == "leaving"


def test_retire_closes_previous_retiring_relayed_link_if_overwritten(monkeypatch):
    m = _bare_mode()
    monkeypatch.setattr(ipc, "RELAY_RETIRE_SEEN_S", 0.0)
    monkeypatch.setattr(ipc, "RELAY_RETIRE_MIN_S", 0.0)
    monkeypatch.setattr(ipc, "RELAY_RETIRE_MAX_S", 0.0)
    monkeypatch.setattr(ipc, "RELAY_RETIRE_ORPHAN_S", 0.0)
    old_relay = _FakeLink(IID_B, kind="relay", alive=True, opened_by=IID_B)
    new_relay = _FakeLink(IID_B, kind="relay", alive=True, opened_by=IID_B)
    d1 = _FakeLink(IID_B, kind="tls", alive=True)
    d2 = _FakeLink(IID_B, kind="tls", alive=True)
    m.retiring[IID_B] = (old_relay, d1)
    m.direct[IID_B] = d2

    m._retire(new_relay, d2)
    assert not old_relay.alive and old_relay.closed == "leaving"


# ---------------------------------------------------------------------------
# 3. MeshMode.via_resp expiry and link_gone cleanup
# ---------------------------------------------------------------------------
def test_via_resp_expires_and_clears_on_link_gone(monkeypatch):
    m = _bare_mode()
    m.timing["handshake_s"] = 10.0
    m.peers[IID_B] = {"relay_for_mesh": True, "mesh_id": MESH, "instance_id": IID_B}
    monkeypatch.setattr(m, "gate", lambda _l: None)
    l2 = _FakeLink(IID_B, kind="tls", alive=True)

    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    # Fill MESH_VIA_PER_LINK slots with incomplete plaintext offers.
    for i in range(ipc.MESH_VIA_PER_LINK):
        vs = f"v{i:021d}"
        m._resp_offer(l2, {"t": "via-offer", "vs": vs, "from_mesh": MESH, "from_instance": IID_C,
                           "relay": IID_B}, vs)
    assert len(m.via_resp) == ipc.MESH_VIA_PER_LINK

    # Before expiry, link_gone must clear entries for l2.peer so a reconnect can accept offers again.
    m.link_gone(l2)
    assert not m.via_resp

    # Also test handshake_s expiry without link_gone: an expired offer must not block a fresh TLS offer.
    for i in range(ipc.MESH_VIA_PER_LINK):
        vs = f"e{i:021d}"
        m._resp_offer(l2, {"t": "via-offer", "vs": vs, "from_mesh": MESH, "from_instance": IID_C,
                           "relay": IID_B}, vs)
    assert len(m.via_resp) == ipc.MESH_VIA_PER_LINK
    now[0] += 11.0
    declined = []
    monkeypatch.setattr(m, "_resp_offer_tls", lambda _l, vs, _fm, _fi: declined.append(("accepted", vs)))
    m._resp_offer(l2, {"t": "via-offer", "vs": "t" + "0" * 21, "from_mesh": MESH, "from_instance": IID_C,
                       "relay": IID_B, "tls": True}, "t" + "0" * 21)
    assert declined == [("accepted", "t" + "0" * 21)]
    assert len(m.via_resp) == 0


# ---------------------------------------------------------------------------
# 4. MeshConvs._give_back does not resurrect conversations ended by clear() / end_where()
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("end", ["end_where", "clear"])
def test_mesh_convs_give_back_after_last_reply_respects_clear_and_end_where(end):
    clk = _Clock()
    c = ipc.MeshConvs(clk)
    conv = c.start(PEER)
    took = [c.reply_ok(PEER, conv, consume=True) for _ in range(20)]
    assert all(took)
    assert not c.reply_ok(PEER, conv, consume=False)

    # Rules tighten/clear BEFORE the failed 20th reply calls give_back.
    if end == "end_where":
        c.end_where(lambda _p: True, lambda _p: False)
    else:
        c.clear()

    took[-1]()
    assert not c.reply_ok(PEER, conv, consume=False)
    assert (PEER, conv) not in c.started


# ---------------------------------------------------------------------------
# 5. AttachHandler._watch does not overwrite a newer session watcher on recheck
# ---------------------------------------------------------------------------
@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="POSIX socketpair")
def test_attach_watch_recheck_yields_to_newer_watcher(tmp_path, monkeypatch):
    sid1 = "11111111-1111-1111-1111-111111111111"
    sid2 = "22222222-2222-2222-2222-222222222222"
    proxy = _FakeHost()
    proxy.agent = "erin"
    proxy.conf = {}
    ep = ipc.AttachEndpoint(proxy, str(tmp_path), IID_A)

    s1_srv, s1_cli = socket.socketpair()
    s2_srv, s2_cli = socket.socketpair()
    try:
        w2 = ipc.AttachWatcher(sid2, (123, "1"), s2_srv, "msh")
        w2.t = 20.0
        ep.add_watcher(w2)

        # Handler running the old watcher w1 (started earlier for sid1)
        h = object.__new__(ipc.AttachHandler)
        h.endpoint = ep
        h.connection = s1_srv
        h.headers = {"X-A4sx-Watch-Origin": "plugin"}
        h.wfile = types.SimpleNamespace(flush=lambda: None)
        h.send_response = lambda _c: None
        h.send_header = lambda _k, _v: None
        h.end_headers = lambda: None

        # Make w1 older than w2 and return sid2 on first identify recheck.
        real_aw = ipc.AttachWatcher

        def old_watcher(sid, host, sock, mesh, origin="unknown"):
            w = real_aw(sid, host, sock, mesh, origin)
            w.t = 10.0
            return w

        monkeypatch.setattr(ipc, "AttachWatcher", old_watcher)
        monkeypatch.setattr(ipc, "ATTACH_RECHECK_S", 0.01)
        monkeypatch.setattr(ep, "identify", lambda _hdr: (sid2, {"instance_id": IID_A}))
        monkeypatch.setattr(ep, "host_of", lambda _hdr: (123, "1"))

        t = threading.Thread(target=h._watch, args=("123:1", (sid1, {"mesh_id": MESH})), daemon=True)
        t.start()
        t.join(5.0)
        assert not t.is_alive()

        # Newer watcher w2 must remain the active watcher for sid2 and stay open.
        assert ep.watcher(sid2) is w2
        assert not w2.is_closed()

        # Older watcher w1 must have been told it was replaced.
        s1_cli.settimeout(1.0)
        line = json.loads(s1_cli.recv(4096).decode("ascii").strip())
        assert line == {"type": "a4sx.ctl", "code": "replaced"}
    finally:
        for s in (s1_srv, s1_cli, s2_srv, s2_cli):
            try:
                s.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# 6. MeshMode._publish sets person_mode_note when chat+prompts+questions is refused
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("more,expected", [
    ({"not_let_in": ["chat"]}, ipc.HC_TEXT_NOT_LET_IN),
    ({}, ipc.HC_TEXT_OLD_SERVER),
])
def test_publish_refused_chat_prompts_questions_sets_person_mode_note(monkeypatch, more, expected):
    m = _bare_mode()
    m.timing["publish_gap_s"] = 0.0
    m.seq = 0
    m.published = None
    m.published_at = None
    m.published_endpoints = None
    m.publish_error = None
    m.publish_backoff = 0.0
    m.publish_said_code = None
    m.next_publish = 0.0
    m.report_at = None
    m.peers_route_missing = False
    m.rate_limited_in_row = 0
    m.rate_limited_said = False
    m.listen_sock = None
    m.island_id = None
    m.island_sock = None
    m.echo_port = None
    m.relay_up = False
    m.lan_share = False
    m.lan_share_refused = False
    m.pq_tls = False
    m.pq_tls_refused_until = float("inf")
    m.held_accepted = False
    m.held_off_until = 0.0
    m.tool_answers_accepted = False
    m.tool_answers_off_until = 0.0
    m.asks_accepted = False
    m.ask_ref_accepted = False
    m.asks_off_until = 0.0
    m.person_mode_accepted = True
    m.person_mode_refused = False
    m.person_mode_note = None
    m.human_miss = None
    m.refusals = {}
    m.direct_refused = set()
    m.public_refused = False
    m.site_refused = False
    m.public_unverified_noticed = False
    m.no_public_noticed = False
    m.say = lambda _t: None
    m.host.harness_present = True
    m.host.human = types.SimpleNamespace(
        questions_only=True,
        signed_lines=True,
        prompts_on=True,
        asks_summary=lambda: None,
        check_open=lambda: None,
    )

    seen = []

    def call(_method, _path, **kw):
        pm = kw["body"].get("person_mode")
        seen.append(pm)
        if pm:
            e = ipc.MeshError("bad_field")
            e.status, e.details = 400, {"field": "person_mode", **more}
            raise e
        return 200, {"accepts": []}

    monkeypatch.setattr(m, "_call", call)
    m.publish_if_due()
    m.publish_if_due()
    assert seen[0] == "chat+prompts+questions"
    assert [t for k, t in m.host.local if k == "person_mode_off"] == [expected]
