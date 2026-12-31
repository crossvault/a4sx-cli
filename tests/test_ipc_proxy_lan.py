"""ipc-proxy LAN direct dial (specs/mesh-registry/v0.2 §8.1a; CLI 0.15.0).

Real proxies in this process (the harness of test_ipc_proxy_mesh): each listens on its own loopback address
(127.0.0.2, 127.0.0.3, ...), which stands in for a LAN address through the tests-only loopback switch, with a
stand-in for the host's attached prefixes (`MeshMode.own_prefixes`). The fake registry hands every record to
everyone, so these tests are about the proxy: what it publishes, which candidates it dials cold, in which
order, with which timeout, and that the TLS pin (and the candidate's signature against the pinned key)
refuses a wrong host at a LAN address before anything of ours is sent.
"""
from __future__ import annotations

import ipaddress
import json
import pathlib
import socket
import time

import pytest

from tests.test_ipc_proxy_mesh import (MESH, OTHER, clean_store, ipc, link_between, nodes, rec_of, reg,  # noqa: F401
                                       wait_for)
from tests._servers import Listener

NET = ipaddress.ip_network("127.0.0.0/24")


def lan_host(addr, net=NET):
    """A stand-in for mesh_own_prefixes: one attached 'LAN' prefix with our own address on it."""
    own = ipaddress.ip_address(addr)
    return lambda allowed=(): [("lan0", own, net)]


def lan_node(nodes, name, addr, net=NET, **kw):
    m = nodes(name, start=False, **kw)
    m.listen = (addr, 0)                           # its own loopback address, as a LAN address
    m.own_prefixes = lan_host(addr, net)
    m.start()
    assert m.started.wait(60), m.host.events
    return m


def sites(rec):
    return [c for c in rec["candidates"] if c.get("reach") == "site"]


def reaches(m, kind):
    return [e.get("reach") for e in m.host.ev(kind)]


# ---- publication ---------------------------------------------------------------------------------------------
def test_a_listener_publishes_its_lan_address_with_the_attached_prefix(nodes, reg):
    a = lan_node(nodes, "alice", "127.0.0.2", wants=False)
    rec = rec_of(reg, a)
    port = a.listen_sock.getsockname()[1]
    (c,) = sites(rec)
    assert (c["addr"], c["port"], c["net"]) == ("127.0.0.2", port, "127.0.0.0/24")
    assert ipc.mesh_site_sig_ok(c, MESH, a.iid, rec["seq"], a.ident.spki)
    assert any(x.get("reach") == "direct" for x in rec["candidates"])        # direct stays published


def test_at_most_two_site_candidates(nodes, reg):
    m = nodes("alice", start=False, wants=False)
    m.listen = ("0.0.0.0", 0)
    own = [("eth0", ipaddress.ip_address(f"10.9.0.{i}"), ipaddress.ip_network("10.9.0.0/24")) for i in (2, 3, 4)]
    m.own_prefixes = lambda allowed=(): own
    m.start()
    assert m.started.wait(15)
    assert len(sites(rec_of(reg, m))) == ipc.MESH_MAX_SITE


def test_overlay_and_vpn_interfaces_never_count_as_a_site():
    for name in ("tailscale0", "wg0", "tun0", "tap1", "zt3jnab4"):
        assert ipc._overlay_excluded(name, ipaddress.ip_address("192.168.1.5")) is True, name
        assert ipc._overlay_excluded(name, ipaddress.ip_address("192.168.1.5"), allowed=(name,)) is False
    assert ipc._overlay_excluded("eth0", ipaddress.ip_address("100.100.1.2")) is True
    assert ipc._overlay_excluded("eth0", ipaddress.ip_address("fd7a:115c:a1e0::5")) is True
    assert ipc._overlay_excluded("eth0", ipaddress.ip_address("192.168.1.5")) is False
    for addr in ("fd7a:115c:a1e0::5", "100.100.1.2", "127.0.0.2", "169.254.1.1", "fe80::1", "224.0.0.5"):
        assert ipc.mesh_site_addr_ok(addr, 7443) is False, addr
    # the loopback stand-in exists only behind the tests-only switch, and never for 127.0.0.1 itself
    assert ipc.mesh_site_addr_ok("127.0.0.2", 7443, allow_loopback=True)
    assert not ipc.mesh_site_addr_ok("127.0.0.1", 7443, allow_loopback=True)


def test_a_vpn_link_subnet_is_never_our_lan(nodes, reg):
    """An RFC 1918 address on wg0 (a VPN's network) is neither published as `site` nor counted as our own subnet
    for a cold LAN dial; the real code path goes through mesh_site_prefixes."""
    b = nodes("bob", start=False, wants=False)
    b.listen = ("0.0.0.0", 0)
    vpn = ("wg0", ipaddress.ip_address("10.8.0.3"), ipaddress.ip_network("10.8.0.0/24"))
    lan = ("eth0", ipaddress.ip_address("192.168.77.20"), ipaddress.ip_network("192.168.77.0/24"))
    b.own_prefixes = lambda allowed=(): [vpn, lan]
    assert b.prefixes((), site=False) == [vpn, lan] and b.prefixes((), site=True) == [lan]
    rec = {"mesh_id": MESH, "instance_id": "ins_" + "e" * 32, "seq": 7, "candidates": [
        {"kind": "tls", "addr": a, "port": 7443, "reach": "site", "sig": "x" * 86, "net": n}
        for a, n in (("10.8.0.9", "10.8.0.0/24"), ("192.168.77.10", "192.168.77.0/24"))]}
    assert [c["addr"] for c, _src in b.lan_candidates(rec)] == ["192.168.77.10"]
    b.start()
    assert b.started.wait(15)
    assert [c["addr"] for c in sites(rec_of(reg, b))] == ["192.168.77.20"]
    # and mesh_site_prefixes itself drops VPN links from the kernel's list
    import unittest.mock as um
    with um.patch.object(ipc, "mesh_own_prefixes", lambda allowed=(): [vpn, lan]):
        assert ipc.mesh_site_prefixes() == [lan]


# ---- which candidates are dialled cold -----------------------------------------------------------------------
def test_only_site_candidates_with_a_net_inside_our_own_subnet_are_dialled_cold(nodes, reg):
    b = lan_node(nodes, "bob", "127.0.0.3", wants=False)
    base = {"mesh_id": MESH, "instance_id": "ins_" + "e" * 32, "seq": 7}
    c = {"kind": "tls", "addr": "127.0.0.2", "port": 7443, "reach": "site", "sig": "x" * 86, "net": "127.0.0.0/24"}
    assert [x for x, _src in b.lan_candidates(dict(base, candidates=[c]))] == [c]
    assert b.lan_candidates(dict(base, candidates=[c]))[0][1] == ipaddress.ip_address("127.0.0.3")
    nonet = {k: v for k, v in c.items() if k != "net"}
    for rec in (dict(base, candidates=[nonet]),                              # rendezvous only (v0.1)
                dict(base, candidates=[dict(c, addr="127.0.1.9")]),          # outside our attached prefix
                dict(base, candidates=[dict(c, addr="127.0.0.3")]),          # our own address
                dict(base, mesh_id=OTHER, candidates=[c]),                   # another mesh: never
                dict({k: v for k, v in base.items() if k != "seq"}, candidates=[c]),
                dict(base, candidates=[{k: v for k, v in c.items() if k != "sig"}])):
        assert b.lan_candidates(rec) == [], rec


# ---- end to end: two proxies on one "LAN" ----------------------------------------------------------------------
#: Generous bounds for the end-to-end pair under `-n 8` load: what these tests check is WHICH path wins, never
#: how fast, so the LAN attempt's short budgets and the hello window must not expire on a loaded machine (that
#: made the dialler fall back to `direct`, or retry, in the flaky runs). The short budgets have their own tests.
E2E = {"site_connect_s": 15.0, "site_attempt_s": 20.0, "hello_s": 20.0, "handshake_s": 30.0}
E2E_WAIT_S = 60.0


def _e2e_pair(nodes, a_addr, b_addr, b_net=NET):
    a = lan_node(nodes, "alice", a_addr, timing=E2E)
    b = lan_node(nodes, "bob", b_addr, net=b_net, timing=E2E)
    la = link_between(a, b, timeout=E2E_WAIT_S)
    assert la is not None, (a.host.events[-10:], b.host.events[-10:])
    dialler = a if la.opened_by == a.iid else b
    # the link is in `direct` a moment before its dialler logs `dial_ok`: wait for the event, not a clock
    assert wait_for(lambda: reaches(dialler, "dial_ok"), timeout=E2E_WAIT_S), dialler.host.events[-10:]
    return a, b, la, dialler


def test_two_proxies_on_one_lan_connect_directly_over_it(nodes, reg):
    a, b, la, dialler = _e2e_pair(nodes, "127.0.0.2", "127.0.0.3")
    assert reaches(dialler, "dial_ok") == ["site"]                          # the LAN path, not direct
    other = b if dialler is a else a
    la.send({"v": 1, "op": "msg", "msg_id": "lan-1", "body": "hi"})
    assert wait_for(lambda: [f for p, f in b.host.frames if f.get("msg_id") == "lan-1" and p == a.iid],
                    timeout=E2E_WAIT_S)
    # the link is the real pinned TLS link: each side knows the other's instance from its token
    assert la.info["sub"] == b.iid and other.direct[dialler.iid].info["sub"] == dialler.iid
    # status: both peer views mark the other as reachable over the LAN
    for m, peer in ((a, b), (b, a)):
        assert wait_for(lambda: lan_marks(m, peer) == [True], timeout=E2E_WAIT_S), lan_marks(m, peer)


def lan_marks(m, peer):
    m.write_peer_view()
    try:
        doc = json.loads((pathlib.Path(m.ident.dir) / "peers.json").read_text())
    except (OSError, ValueError):
        return None
    return [p.get("lan") for p in doc["peers"] if p["instance_id"] == peer.iid]


def test_another_subnet_falls_back_to_direct(nodes, reg):
    a, b, la, dialler = _e2e_pair(nodes, "127.0.0.2", "127.0.1.3", ipaddress.ip_network("127.0.1.0/24"))
    assert reaches(dialler, "dial_ok") == ["direct"] and "site" not in reaches(dialler, "dial_failed")


# ---- preference, fallback and the short timeout (one dial sequence, driven by the test) ------------------------
def _dial_pair(nodes, reg):
    a = lan_node(nodes, "alice", "127.0.0.2", wants=False)        # neither side dials on its own
    b = lan_node(nodes, "bob", "127.0.0.3", wants=False)
    return a, b, dict(rec_of(reg, a))


def _with_site(rec, **over):
    return dict(rec, candidates=[dict(c, **over) if c.get("reach") == "site" else c for c in rec["candidates"]])


def test_a_dead_lan_address_falls_back_to_direct(nodes, reg):
    a, b, rec = _dial_pair(nodes, reg)
    s = socket.socket()
    s.bind(("127.0.0.2", 0))                       # a port nobody listens on
    dead = s.getsockname()[1]
    s.close()
    link = b.dial_record(_with_site(rec, port=dead))
    assert link is not None and link.info["sub"] == a.iid
    assert reaches(b, "dial_failed") == ["site"] and reaches(b, "dial_ok") == ["direct"]


def test_a_stalled_tls_server_at_the_lan_address_costs_at_most_the_site_budget(nodes, reg):
    """A host at the LAN address accepts TCP and then never answers the ClientHello: the whole LAN attempt
    (connect, TLS, hello) is bounded by site_attempt_s, then the dialler goes on to direct."""
    a, b, rec = _dial_pair(nodes, reg)
    tar = Listener()
    tar.bind(("127.0.0.4", 0))
    tar.listen(8)
    held = []
    import threading

    def accept():
        try:
            while True:
                held.append(tar.accept()[0])          # read nothing, answer nothing
        except OSError:
            pass
    threading.Thread(target=accept, daemon=True).start()
    try:
        t0 = time.monotonic()
        link = b.dial_record(_with_site(rec, addr="127.0.0.4", port=tar.getsockname()[1]))
        took = time.monotonic() - t0
        assert link is not None and link.info["sub"] == a.iid
        assert reaches(b, "dial_failed") == ["site"] and reaches(b, "dial_ok") == ["direct"]
        assert ipc.MESH_TIMING["site_attempt_s"] <= 2.0
        assert b.timing["site_attempt_s"] - 0.2 <= took < b.timing["site_attempt_s"] + 2.5, took
        assert held                                   # it really did accept the TCP connection
    finally:
        tar.close()
        for c in held:
            c.close()


def test_the_lan_connect_uses_the_short_timeout_and_our_own_source_address(nodes, reg, monkeypatch):
    a, b, rec = _dial_pair(nodes, reg)
    seen = []
    real = socket.create_connection

    def fake(address, timeout=None, source_address=None, **kw):
        seen.append((address, timeout, source_address))
        if source_address is not None:
            raise socket.timeout("timed out")       # a LAN address that doesn't answer
        return real(address, timeout=timeout, **kw)

    monkeypatch.setattr(ipc.socket, "create_connection", fake)
    t0 = time.monotonic()
    link = b.dial_record(rec)
    assert link is not None and link.info["sub"] == a.iid
    (addr, timeout, src), direct = seen[0], seen[1]
    assert addr[0] == "127.0.0.2" and src == ("127.0.0.3", 0)
    assert timeout == b.timing["site_connect_s"] == ipc.MESH_TIMING["site_connect_s"] <= 2.0
    assert direct[1] == b.timing["handshake_s"] and direct[2] is None
    assert time.monotonic() - t0 < b.timing["handshake_s"]
    assert reaches(b, "dial_failed") == ["site"] and reaches(b, "dial_ok") == ["direct"]


def test_site_is_tried_before_direct(nodes, reg):
    a, b, rec = _dial_pair(nodes, reg)
    order = []
    real = b.dial_tls

    def spy(r, addr, port, site=None, source=None):
        order.append("site" if site is not None else "direct")
        return real(r, addr, port, site=site, source=source)

    b.dial_tls = spy
    assert b.dial_record(rec) is not None
    assert order == ["site"]


# ---- a wrong host at a LAN address -----------------------------------------------------------------------------
def test_an_impostor_at_the_lan_address_fails_the_pin_and_gets_nothing(nodes, reg):
    """Mallory (another proxy of the mesh, its own key) sits at the LAN address alice's record names. Bob pins
    alice's key, so the TLS handshake with mallory fails the pin: bob sends no hello, mallory sees no link, and
    bob goes on to alice's direct candidate."""
    a, b, rec = _dial_pair(nodes, reg)
    mal = lan_node(nodes, "mallory", "127.0.0.4", wants=False)
    mport = mal.listen_sock.getsockname()[1]
    imp = _with_site(rec, addr="127.0.0.4", port=mport)
    link = b.dial_record(imp)
    assert link is not None and link.info["sub"] == a.iid
    assert [(e.get("reach"), e.get("code")) for e in b.host.ev("dial_failed")] == [("site", "pin_mismatch")]
    time.sleep(0.3)
    assert not mal.host.ev("mesh_link_up") and not mal.direct and not mal.host.frames


def test_a_lan_candidate_whose_signature_fails_against_the_pinned_key_sends_nothing(nodes, reg):
    a, b, rec = _dial_pair(nodes, reg)
    only_site = dict(rec, seq=rec["seq"] + 1, candidates=sites(rec))        # signed over another seq
    assert b.dial_record(only_site) is None
    assert [(e.get("reach"), e.get("code")) for e in b.host.ev("dial_failed")] == [("site", "pin_mismatch")]
    time.sleep(0.3)
    assert not a.host.ev("mesh_link_up") and not a.direct


@pytest.mark.parametrize("bad", ["127.0.0.1", "8.8.8.8", "192.168.1.300"])
def test_dial_tls_refuses_a_site_address_outside_the_site_filter(nodes, reg, bad):
    a, b, rec = _dial_pair(nodes, reg)
    (c,) = sites(rec)
    assert b.dial_tls(rec, bad, c["port"], site=dict(c, addr=bad), source=ipaddress.ip_address("127.0.0.3")) is None
    assert [e.get("reason") for e in b.host.ev("dial_refused")] == ["filter"]


# ---- the per-member cap: a refused LAN address never keeps the session out of the mesh --------------------------
def test_a_member_cap_refusal_drops_site_and_the_session_is_still_listed(nodes, monkeypatch, capsys):
    """v0.2 §8.1a: the registry answers 400 too_many_candidates at a `site` index once the member's LAN addresses
    across its sessions reach the cap. The proxy drops its `site` candidates (as for a bad_endpoint refusal),
    says so once and publishes the rest at once."""
    from tests._mesh_fake_registry import FakeRegistry
    r = FakeRegistry(rendezvous=False)
    r.site_code = "too_many_candidates"
    try:
        a = nodes("alice", start=False, registry=r, wants=False)
        a.listen = ("127.0.0.2", 0)
        a.own_prefixes = lan_host("127.0.0.2")
        a.start()
        assert a.started.wait(15)
        rec = rec_of(r, a)
        assert a.site_refused and a.publish_error is None and not sites(rec)
        assert any(c.get("reach") == "direct" for c in rec["candidates"])
        assert capsys.readouterr().err.count("refused the same-network (site) address 127.0.0.2 (too_many_candidates)") == 1
    finally:
        r.close()


def test_too_many_candidates_at_a_non_site_index_is_not_dropped(nodes):
    a = nodes("alice", start=False, wants=False)
    e = ipc.MeshError("too_many_candidates")
    e.details = {"index": 0}
    assert a._drop_refused(e, [{"kind": "tls", "addr": "8.8.8.8", "port": 7443, "reach": "direct"}], None) is False
    assert not a.site_refused and not a.direct_refused


# ---- lan_share: our LAN addresses go to our own account unless the owner opted in (tier (a) only) -------------
def test_lan_share_is_sent_only_when_opted_in_and_never_in_tier_c(nodes, reg):
    assert nodes("carol", start=False, lan_share="mesh").lan_share is False          # tier (c): ignored
    assert nodes("erin", start=False, lan_share="mesh", tier="sandbox").lan_share is True
    # the run flag maps to it only for tier (a)
    src = pathlib.Path(ipc.__file__).read_text()
    assert 'share = "mesh" if a.mesh_lan_share_cross_account and tier == "sandbox" else None' in src
    a = nodes("alice", start=False, wants=False)
    a.listen = ("127.0.0.2", 0)
    a.own_prefixes = lan_host("127.0.0.2")
    a.lan_share = True                       # what tier (a) with mesh.lan_share_cross_account sets
    a.start()
    assert a.started.wait(15)
    rec_of(reg, a)
    assert reg.puts[-1].get("lan_share") == "mesh"
    b = nodes("bob", start=False, wants=False)
    b.listen = ("127.0.0.3", 0)
    b.own_prefixes = lan_host("127.0.0.3")
    b.start()
    assert b.started.wait(15)
    rec_of(reg, b)
    assert not [p for p in reg.puts if "lan_share" in p and any(
        c.get("addr") == "127.0.0.3" for c in p["candidates"])]


def test_a_v0_1_registry_that_refuses_lan_share_still_lists_the_session(nodes):
    from tests._mesh_fake_registry import FakeRegistry
    r = FakeRegistry()
    r.lan_share = False
    try:
        a = nodes("alice", start=False, registry=r, wants=False)
        a.listen = ("127.0.0.2", 0)
        a.own_prefixes = lan_host("127.0.0.2")
        a.lan_share = True
        a.start()
        assert a.started.wait(15)
        rec = rec_of(r, a)
        assert a.lan_share_refused and sites(rec) and a.publish_error is None
        assert "lan_share" in r.puts[0] and "lan_share" not in r.puts[-1]
    finally:
        r.close()
