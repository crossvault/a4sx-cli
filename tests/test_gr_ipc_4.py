"""Tests for cli/ipc_proxy.py, repairs of 1.1.1: last quarter."""
from __future__ import annotations

import json
import pathlib
import socket
import time
import types

import pytest

from tests.test_cli_mesh_registry import MESH
from tests.test_client_resilience_fixes import _make_mode, ipc
from tests.test_ipc_pop_skew_race import _relay_mode
from tests.test_ipc_proxy_mesh import StubHost


def _real_mode(ipc, tmp_path):
    host = StubHost("alice")
    mc = {
        "mesh_id": MESH,
        "tier": "reduced",
        "registry": "https://reg.example.test",
        "key": "a4sx_lib_" + "t" * 32,
        "key_root": str(tmp_path / "keys"),
        "agent": "alice",
        "listen": None,
        "relay": False,
    }
    m = ipc.MeshMode(host, mc)
    host.mesh = m
    return m


def test_pong_clears_resume_probe_so_link_tick_keeps_live_link(ipc, tmp_path):
    """If a peer's pong arrives before link_tick consumes probe_at, link_tick must not
    overwrite unanswered back to pong_misses and close a healthy link with keepalive_timeout."""
    m = _real_mode(ipc, tmp_path)
    m.timing = dict(ipc.MESH_TIMING, ping_s=60.0, pong_misses=3, resume_probe_s=0.5)
    closed = []
    notices = []
    m.host.mesh_link_notice = lambda link, code, presence=False: notices.append((link.peer, code))

    link = types.SimpleNamespace(
        peer="ins_" + "b" * 32,
        alive=True,
        unanswered=0,
        next_ping=time.monotonic() + 60.0,
        probe_at=time.monotonic() + 0.5,
        info={"exp": time.time() + 3600},
        send_t=lambda fr: True,
        close=lambda code=None: closed.append(code),
    )

    m.on_link_frame(link, {"t": "pong"})
    m.link_tick(link)
    link.next_ping = time.monotonic() - 1.0  # simulate deadline passing with no further ping
    m.link_tick(link)

    assert link.probe_at is None
    assert closed == []
    assert notices == []


def test_relay_ws_pop_invalid_with_aligned_offset_records_pop_invalid_not_clock_skew(ipc, monkeypatch):
    """When clock_offset_s already aligns with server_date, a 401 pop_invalid on _relay_ws
    has another cause and must record auth_error='pop_invalid' (matching _call), not 'clock_skew'."""
    def connect(reg, path, hdr, timeout, port=None):
        e = ipc.MeshError("pop_invalid", "bad signature")
        e.status = 401
        e.server_date = time.time() + 200
        raise e

    m = _relay_mode(ipc, monkeypatch, connect)
    m.clock_skew_s = 200
    m.clock_offset_s = 200
    m.reg.clock_offset_s = 200

    with pytest.raises(ipc.MeshError) as ei:
        m._relay_ws("op=listen")

    assert ei.value.code == "pop_invalid"
    assert m.auth_error == "pop_invalid"
    assert m.local_fault() == "mesh_auth_failed"


def test_punch_server_failure_does_not_return_existing_link_or_clear_backoff(ipc, tmp_path, monkeypatch):
    """On the server branch of _punch, a failed _serve_tls must return None even when an older
    alive link (e.g. a relayed link during upgrade) already sits in self.direct[iid]."""
    m = _real_mode(ipc, tmp_path)
    m.allow_loopback = True
    m.timing = dict(ipc.MESH_TIMING, punch_window_s=1.0, punch_every_s=0.1, punch_backoff_s=30.0)
    iid = "ins_" + "b" * 32
    old_link = types.SimpleNamespace(alive=True, kind="relay", peer=iid)
    m.direct[iid] = old_link
    m.punch_backoff[iid] = (1, time.monotonic() + 60.0)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    peer_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        peer_sock.connect(("127.0.0.1", srv.getsockname()[1]))
        peer_port = peer_sock.getsockname()[1]
        served = []
        monkeypatch.setattr(m, "_serve_tls", lambda raw, **kw: (served.append(raw), raw.close()))
        rec = {"instance_id": iid, "mesh_id": MESH}
        got = m._punch(rec, srv, [{"addr": "127.0.0.1", "port": peer_port}], 0, "server")
        assert len(served) == 1
        assert got is None
    finally:
        for s in (srv, peer_sock):
            try:
                s.close()
            except OSError:
                pass


def test_bootstrap_fatal_stop_records_stopped_code_before_writing_peer_view(ipc, tmp_path):
    """A fatal refusal during _bootstrap must set stopped, stopped_code, and stopped_why before
    calling write_peer_view so peers.json records publish.mesh_stopped."""
    m = _real_mode(ipc, tmp_path)

    def fail_register():
        e = ipc.MeshError("instance_revoked", "This session was removed.")
        e.status = 403
        raise e

    m.register = fail_register
    m._bootstrap()

    assert m.stopped is True
    assert m.stopped_code == "instance_revoked"
    assert m.stopped_why == "This session was removed."
    doc = json.loads((pathlib.Path(m.ident.dir) / "peers.json").read_text(encoding="utf-8"))
    assert doc["publish"]["mesh_stopped"] == "instance_revoked"


def test_publish_excludes_punch_marker_from_endpoint_count_and_warns_all_refused(ipc, tmp_path):
    """An addressless punch marker ({kind: tls, reach: punch}) is not a listener endpoint; when
    every listener address is refused, published_endpoints must be 0 and all_endpoints_refused fired."""
    m = _real_mode(ipc, tmp_path)
    m.refusals = {"direct": "bad_endpoint"}
    m.no_public_noticed = True
    m.listen_sock = socket.socket()
    try:
        m.listen_sock.bind(("127.0.0.1", 0))
        m.candidates = lambda seq, sign=True: [{"kind": "tls", "reach": "punch"}]
        m._call = lambda method, path, body=None, **kw: (200, {"record": {}, "unverified": []})
        assert m.publish() is True
    finally:
        m.listen_sock.close()
        m.listen_sock = None

    assert m.published_endpoints == 0
    assert m.host.ev("all_endpoints_refused")


def test_open_via_plain_timeout_sends_via_close(ipc, tmp_path):
    """When plaintext open_via times out before via-accept, it must send via-close (matching
    tls=True) so the relay and target do not leak the pending slot until the link drops."""
    m = _real_mode(ipc, tmp_path)
    m.via_ok = True
    m.timing = dict(ipc.MESH_TIMING, handshake_s=0.05)
    sent = []
    relay_link = types.SimpleNamespace(
        alive=True,
        via=False,
        peer="ins_" + "r" * 32,
        send_t=lambda fr: (sent.append(fr), True)[1],
    )
    relay_iid = relay_link.peer
    m.direct[relay_iid] = relay_link
    m.peers[relay_iid] = {"instance_id": relay_iid, "relay_for_mesh": True}
    rec = {
        "mesh_id": MESH,
        "instance_id": "ins_" + "t" * 32,
        "pop_spki_s256": "A" * 43,
        "name": "target",
    }

    assert m.open_via(rec, relay_iid, tls=False) is None
    assert len(sent) == 2
    assert sent[0]["t"] == "via-open"
    assert sent[1] == {"t": "via-close", "vs": sent[0]["vs"], "code": "leaving"}
