"""N1 (CLI 1.0.8): deterministic forced-order tests for:
1. Stuck-pair link race (MeshMode._link_up / Proxy.mesh_link_up / Proxy._link_gone).
2. Mirror drop/recreate race (Proxy.want_mirror + mirror_serve graceful drain on ctl EOF).
3. Orderly shutdown with queued / unconfirmed outbound messages (bounded drain + loud sender notice).
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import types

import pytest

from tests.test_ipc_proxy_delivery_2130 import FakeLink, ipc
from tests.test_ipc_proxy_delivery_queue import _qstub

AID = "I" + "b" * 43
PEER = "ins_" + "b" * 32


def _make_mesh_link(peer=PEER, aid=AID, kind="relay", opened_by="a"):
    l = FakeLink(peer)
    l.mesh_link = True
    l.kind = kind
    l.entry = {"aid": aid, "name": "bob"}
    l.info = {"sub": peer, "aud": "msh_" + "a" * 32}
    l.opened_by = opened_by
    l.start = lambda: None
    l.close = lambda code="leaving": setattr(l, "alive", False)
    return l


def test_stuck_pair_forced_race_order_keeps_link_b_and_sends(tmp_path):
    """Force the exact stuck-pair race:
    1. Link A is installed in direct (seq=1) and pauses before host.mesh_link_up(A).
    2. Link B replaces A in direct (seq=2), registers in host.links[peer] = B, and closes A.
    3. Slower thread invokes host.mesh_link_up(A) (even tested while A.alive=True AND after A closes).
    4. Link A triggers host.mesh_link_down(A).
    Assert: host.links[peer] is still B and sending to bob succeeds immediately over B.
    """
    p, said = _qstub(tmp_path)
    p.request_sync = lambda: None
    p.harness_present = True
    p.announce = lambda link, op="announce": None
    p.replay_rcpts = lambda link: None
    p.mesh.policy_covers = lambda peer, rt: True
    p.mesh.gate = lambda link: None
    p.mesh.ident = types.SimpleNamespace(aid=p.aid)
    p.mesh.iid = p.id

    link_a = _make_mesh_link(opened_by="z_slower")
    link_b = _make_mesh_link(opened_by="a_winner")

    # Simulate MeshMode._link_up assigning monotonic _mesh_seq under lock:
    # A gets seq=1, then B replaces A in direct and gets seq=2.
    link_a._mesh_seq = 1
    link_b._mesh_seq = 2

    # B reaches host.mesh_link_up(B) FIRST
    p.mesh_link_up(link_b)
    assert p.links.get(PEER) is link_b

    # Slower thread now invokes host.mesh_link_up(A) — even before A is marked dead!
    p.mesh_link_up(link_a)
    assert p.links.get(PEER) is link_b, "stale link A must NOT overwrite newer link B in host.links"

    # Now A closes as the duplicate and triggers mesh_link_down(A)
    link_a.alive = False
    p.mesh_link_down(link_a)
    assert p.links.get(PEER) is link_b, "closing stale link A must NOT remove link B from host.links"

    # Register bob's route on B and verify sending succeeds immediately (not stuck queued)
    p.by_name["bob"] = AID
    p.routes[AID] = {
        "name": "bob",
        "caps": frozenset(("rcpt", "ttl", "duprcpt")),
        "link": link_b,
        "slots": {"s1": {"launch": "L1"}},
        "origin": PEER,
    }
    p._send_out("bob", "hello after race", "mid-race-1")
    assert len(link_b.sent) == 1
    assert link_b.sent[0]["body"] == "hello after race"
    assert not p.queues.get("bob")


def test_mirror_drop_recreate_forced_race_keeps_mirror(tmp_path):
    """Force the exact mirror race:
    by_name['bob'] is present at the start of want_mirror('bob'), then removed right before flow() runs.
    want_mirror('bob') MUST fall back to offline_flow and return True instead of dropping the mirror.
    """
    p, _said = _qstub(tmp_path)
    p.sender_checks = True
    p.by_name["bob"] = AID
    p.routes[AID] = {"name": "bob", "caps": frozenset(), "link": _make_mesh_link(), "slots": {"s1": {"launch": "L1"}}, "origin": PEER}
    p.cells["bob"] = {"aid": AID, "t": time.monotonic(), "ident": ("msh_" + "a" * 32, PEER, "mbr_1")}
    p.mesh.policy_covers_ident = lambda ident: True
    p.mesh.grants_on = lambda: False

    # Force by_name['bob'] to vanish right when flow() is called (simulating _link_gone mid-want_mirror)
    orig_flow = p.flow
    def racing_flow(src, dst):
        with p.lock:
            p.by_name.pop(dst, None)
            p.routes.pop(AID, None)
        return orig_flow(src, dst)
    p.flow = racing_flow

    assert p.want_mirror("bob") is True, "want_mirror must not transiently return False when route drops mid-check"


@pytest.mark.skipif(sys.platform == "win32", reason="Unix socket mirror test")
def test_mirror_serve_drains_queued_connection_on_ctl_eof(tmp_path):
    """When a mirror genuinely closes (ctl EOF), a connection already queued on its socket is still
    accepted and reported to stdout instead of failing with ECONNRESET."""
    sessions = tmp_path / "sessions"
    sockdir = tmp_path / "socks"
    sessions.mkdir()
    sockdir.mkdir()
    proc = subprocess.Popen(
        [sys.executable, str(ipc.__file__), "mirror", "bob", str(sessions), str(sockdir)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = json.loads(proc.stdout.readline())
        assert ready["ready"] is True
        sock_path = ready["sock"]

        # Connect and write a payload right as we close stdin (ctl EOF)
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(sock_path)
        payload = json.dumps({"msg": "in-flight-on-close"}) + "\n"
        c.sendall(payload.encode())
        # Immediately signal graceful mirror close via stdin EOF
        proc.stdin.close()
        # Mirror must read our payload and report it on stdout before exiting
        lines = proc.stdout.read().splitlines()
        c.close()
        proc.wait(timeout=5)
        reported = [json.loads(l) for l in lines if l.strip()]
        assert any("in-flight-on-close" in r.get("data", "") for r in reported), f"missed queued conn: {reported}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_shutdown_drains_queued_messages_before_stop(tmp_path):
    """Orderly shutdown drains queued messages when the peer reconnects within the bounded drain window."""
    p, said = _qstub(tmp_path)
    p.shutdown_drain_max_s = 1.5
    p.request_sync = lambda: None
    p.mesh.policy_covers = lambda peer, rt: True
    p.mesh.gate = lambda link: None
    p.mesh.ident = types.SimpleNamespace(aid=p.aid)
    p.mesh.iid = p.id
    p.mesh.dial_wanted = lambda: None
    p.cells["bob"] = {"aid": AID, "t": time.monotonic(), "ident": ("msh_" + "a" * 32, PEER, "mbr_1")}

    # Queue a message while bob is offline
    assert p.queue_offline("bob", AID, "flush-me", "mid-drain-1")
    assert len(p.queues["bob"]) == 1

    # Simulate bob reconnecting 100ms after shutdown starts and immediately confirming inbox
    link_b = _make_mesh_link()
    orig_send = link_b.send
    def send_and_confirm(frame):
        ok = orig_send(frame)
        if ok and frame.get("op") == "msg":
            with p.lock:
                st = p.dstate.get(frame["msg_id"])
                if st:
                    st["state"] = "inbox"
        return ok
    link_b.send = send_and_confirm

    def bring_bob_back():
        time.sleep(0.1)
        with p.lock:
            p.links[PEER] = link_b
            p.by_name["bob"] = AID
            p.routes[AID] = {
                "name": "bob",
                "caps": frozenset(("rcpt", "ttl", "duprcpt")),
                "link": link_b,
                "slots": {"s1": {"launch": "L1"}},
                "origin": PEER,
            }

    t = threading.Thread(target=bring_bob_back, daemon=True)
    t.start()
    p._drain_before_stop()
    t.join(timeout=2)

    assert len(link_b.sent) == 1
    assert link_b.sent[0]["body"] == "flush-me"
    assert not p.queues.get("bob")


def test_shutdown_reports_unsent_queued_and_unconfirmed_on_timeout(tmp_path):
    """When peer stays offline past the bounded drain window, shutdown reports both queued and
    unconfirmed messages clearly to the sender (never silent drop, never requeued during stop)."""
    p, said = _qstub(tmp_path)
    p.shutdown_drain_max_s = 0.15
    p.request_sync = lambda: None
    p.mesh.dial_wanted = lambda: None
    p.cells["bob"] = {"aid": AID, "t": time.monotonic(), "ident": ("msh_" + "a" * 32, PEER, "mbr_1")}

    # 1. A queued message that cannot be sent because bob is offline
    assert p.queue_offline("bob", AID, "still-queued", "mid-q-1")
    # 2. An in-flight sent message that was never confirmed
    link_old = _make_mesh_link()
    with p.lock:
        p.dstate["mid-s-1"] = {"to": "bob", "peer": PEER, "link": link_old, "state": "sent", "caps": True, "t": time.monotonic()}

    t0 = time.monotonic()
    p._drain_before_stop()
    elapsed = time.monotonic() - t0
    assert elapsed < 1.0, f"bounded drain took too long: {elapsed:.2f}s"

    p._stopping = True
    p._fail_queued_on_stop()
    # sweep_link while _stopping=True must NOT requeue
    p.sweep_link(link_old)
    p._fail_unconfirmed_on_stop()

    assert not p.queues
    assert "mid-s-1" not in p.dstate
    texts = [t for _n, t in said]
    assert any("not delivered" in t and "bob" in t for t in texts), f"missing queued failure notice: {texts}"
    assert any("the connection to bob dropped" in t for t in texts), f"missing unconfirmed failure notice: {texts}"


def test_shutdown_whole_writes_deliveries_json_and_uses_shared_text(tmp_path, monkeypatch):
    """Whole Proxy.shutdown() persists dropped status to deliveries.json (not stale 'queued')
    and uses the shared DELIVERY_TEXTS['queue_stopped'] text."""
    p, said = _qstub(tmp_path)
    p.shutdown_drain_max_s = 0.1
    p.mesh.dial_wanted = lambda: None
    p.mesh.stop = lambda: None
    p.mesh.ident = types.SimpleNamespace(dir=str(tmp_path), aid=p.aid)
    p.mesh.iid = p.id
    p.cells["bob"] = {"aid": AID, "t": time.monotonic(), "ident": ("msh_" + "a" * 32, PEER, "mbr_1")}

    assert p.queue_offline("bob", AID, "x", "mid-stop-1")
    p.write_deliveries(True)

    class _Exited(BaseException):
        pass

    monkeypatch.setattr(ipc.os, "_exit", lambda code: (_ for _ in ()).throw(_Exited()))
    for attr, val in (("mirrors", {}), ("reg", None), ("harness_present", False),
                      ("note_sock", None), ("listen_path", None)):
        setattr(p, attr, val)

    with pytest.raises(_Exited):
        p.shutdown()

    rows = json.loads((tmp_path / "deliveries.json").read_text(encoding="utf-8"))["rows"]
    assert [r["status"] for r in rows] == [r["status"] for r in p.deliveries], f"file != memory: {rows}"
    assert rows[-1]["status"] == "dropped" and rows[-1].get("reason") == "proxy_stopping", f"deliveries.json missing dropped row: {rows}"
    assert any("this cell's a4sx stopped before your queued message" in t for _n, t in said), f"bad notice: {said}"


def test_shutdown_skips_old_peer_without_caps(tmp_path):
    """An unconfirmed message to an old peer (caps=False) does not make shutdown wait the full 5s."""
    p, _said = _qstub(tmp_path)
    p.shutdown_drain_max_s = 2.0
    p.mesh.dial_wanted = lambda: None
    with p.lock:
        p.dstate["m-nocaps"] = {"to": "bob", "peer": PEER, "link": _make_mesh_link(),
                                "state": "sent", "caps": False, "t": time.monotonic()}
    t0 = time.monotonic()
    p._drain_before_stop()
    elapsed = time.monotonic() - t0
    assert elapsed < 0.2, f"_drain_before_stop waited {elapsed:.2f}s for caps=False peer"
