"""ipc-proxy rendezvous across a federation (specs/mesh-registry v0.3 §4.5, §9.2, §10.3, §10.5, §10.6; Mesh W0 Lane B
F1, plan #1692).

Real sockets on loopback only: two MeshMode nodes in two FEDERATED meshes, neither dialable cold, and the fake
registry (tests/_mesh_fake_registry.py) serving link tokens, both meshes' revocation lists and the partner's
records without candidates. The offer names the partner mesh and carries our link token; the target consents
only for a mesh it holds a link token for; the hello carries the link token both ways; a link that ends
cancels the waiting offer at once.
"""
from __future__ import annotations

import pathlib
import sys
import threading
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import MESH, OTHER, link_between, wait_for  # noqa: E402
from test_ipc_proxy_punch import clean_store, ev, ipc, pnodes, rreg  # noqa: E402,F401

pytestmark = pytest.mark.skipif(not ipc.mesh_punch_supported(), reason="TCP punching needs SO_REUSEPORT (Linux)")

QUICK = {"punch_backoff_s": 1.0}


def _pair(pnodes, rreg, *, federate=True, timing=QUICK, **kw):
    fid = rreg.federate(MESH, OTHER) if federate else None
    a = pnodes("alice", timing=timing, **kw)
    b = pnodes("bob", timing=timing, mesh_id=OTHER, **kw)
    return a, b, fid


def test_two_partner_proxies_punch_a_link_over_the_federation(pnodes, rreg):
    a, b, fid = _pair(pnodes, rreg)
    la = link_between(a, b, timeout=40)
    assert la is not None, (a.host.events[-15:], b.host.events[-15:])
    assert la.info["aud"] == OTHER and b.direct[a.iid].info["aud"] == MESH
    assert la.info["link"]["sub"] == fid and b.direct[a.iid].info["link"]["sub"] == fid
    la.send({"v": 1, "op": "msg", "msg_id": "f-1", "body": "across the link"})
    assert wait_for(lambda: [f for p, f in b.host.frames if f.get("msg_id") == "f-1" and p == a.iid])
    # the offers named the partner mesh (the registry checked the link token), and the partner records never
    # carried a candidate
    assert any(r["to_mesh"] != r["mesh"] for r in rreg.rdvs.values())
    assert a.peers[b.iid]["candidates"] == [] and "presence" not in a.peers[b.iid]
    assert max(rreg.peer_link_headers) == 1                    # the listing carried our one link token


def test_without_a_federation_no_partner_record_and_no_rendezvous(pnodes, rreg):
    a, b, _ = _pair(pnodes, rreg, federate=False)
    assert wait_for(lambda: a.peers_polls >= 1 and b.peers_polls >= 1, timeout=10)
    time.sleep(0.25)
    assert b.iid not in a.peers and a.iid not in b.peers
    assert not rreg.rdvs and b.iid not in a.direct


def test_an_offer_from_a_mesh_we_hold_no_link_token_for_is_declined(pnodes, rreg, monkeypatch):
    a, b, _ = _pair(pnodes, rreg, wants=False)
    assert wait_for(lambda: OTHER in a.link_tokens and b.iid in a.peers, timeout=20)
    monkeypatch.setattr(a.host, "mesh_wants", lambda aid: True)
    monkeypatch.setattr(a, "own_ok", lambda: None)
    sent = []
    monkeypatch.setattr(a, "_answer", lambda rid, body: sent.append(body))
    o = {"rdv_id": "rdv_" + "2" * 32, "mode": "punch", "from_mesh": OTHER, "from_instance": b.iid,
         "peer_addresses": [], "expires_at": "x"}
    a.link_tokens = {}                                         # the link ended: no token for OTHER any more
    a._on_offer(o)
    assert sent == [{"decline": True}]
    assert not a.punch_wanted(a.peers[b.iid])
    a._on_offer(dict(o, from_mesh=MESH))                       # a mesh that doesn't match the record's
    assert sent == [{"decline": True}] * 2


def test_the_offer_carries_the_partner_mesh_and_our_link_token(pnodes, rreg, monkeypatch):
    a, b, fid = _pair(pnodes, rreg, wants=False)
    assert wait_for(lambda: OTHER in a.link_tokens and b.iid in a.peers and a.echo_port, timeout=20)
    bodies, me = [], threading.current_thread()

    def call(method, path, body=None, **kw):
        # #2703: a's own background loops (the registry sync, the presence refresh) call _call too; under load one
        # ran inside this window and made a second entry. Only this thread's calls are the dial under test.
        if threading.current_thread() is me:
            bodies.append((method, path, body))
        raise ipc.MeshError("peer_not_found")
    monkeypatch.setattr(a, "_call", call)
    monkeypatch.setattr(a, "echo", lambda L: ("127.0.0.1", 1))
    assert a.punch_dial(a.peers[b.iid]) is None
    (method, path, body), = bodies
    assert (method, path) == ("POST", f"/meshes/{MESH}/rendezvous")
    assert body["target_instance"] == b.iid and body["target_mesh"] == OTHER
    assert body["link_token"] == a.link_tokens[OTHER][0] and ipc._jws_part(body["link_token"], 1)["sub"] == fid
    # no link token for that mesh: no offer at all
    bodies.clear()
    a.punch_backoff.pop(b.iid, None)
    a.link_tokens = {}
    assert a.punch_dial(dict(a.peers[b.iid])) is None and bodies == []


def test_a_link_that_ends_cancels_the_waiting_offer_at_once(pnodes, rreg):
    rreg.drop_offers = True                                    # the targets never see the offers
    a, b, fid = _pair(pnodes, rreg, timing=dict(QUICK, offer_wait_s=30.0))
    assert wait_for(lambda: rreg.rdvs, timeout=25), (a.host.events[-10:], b.host.events[-10:])
    t0 = time.monotonic()
    rreg.end_federation(fid)
    assert wait_for(lambda: ev(a, "rendezvous_cancelled") or ev(b, "rendezvous_cancelled"), timeout=10)
    assert time.monotonic() - t0 < 10                          # long before the 30 s offer wait
    assert not ev(a, "punch_connected") and not ev(b, "punch_connected")


def test_early_cancellation_before_rdv_wait_registration_still_cancels(pnodes, rreg, monkeypatch):
    """#3200: if poll_rendezvous processes `cancelled` before punch_dial registers rdv_wait[rid],
    punch_dial must still cancel immediately instead of waiting out offer_wait_s."""
    a, b, _ = _pair(pnodes, rreg, wants=False, timing=dict(QUICK, offer_wait_s=30.0))
    assert wait_for(lambda: OTHER in a.link_tokens and b.iid in a.peers and a.echo_port, timeout=20)
    rid = "rdv_" + "c" * 32
    me = threading.current_thread()

    def call(method, path, body=None, **kw):
        if threading.current_thread() is me and method == "POST" and path.endswith("/rendezvous"):
            # Simulate poll_rendezvous delivering `cancelled` for rid BEFORE punch_dial inserts rdv_wait[rid]
            with a.lock:
                a.rdv_early[rid] = (None, time.monotonic())
            return 200, {"rdv_id": rid}
        raise ipc.MeshError("peer_not_found")

    monkeypatch.setattr(a, "_call", call)
    monkeypatch.setattr(a, "echo", lambda L: ("127.0.0.1", 1))
    assert a.punch_dial(a.peers[b.iid]) is None
    assert ev(a, "rendezvous_cancelled")
    assert not ev(a, "punch_no_answer")
