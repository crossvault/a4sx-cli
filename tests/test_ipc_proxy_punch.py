"""ipc-proxy TCP hole punching through the rendezvous (specs/mesh-registry §9, Mesh W0 PR-9, plan #1692).

Real sockets on loopback only (no outside host is ever contacted): two MeshMode nodes with NO direct listener
(so neither is dialable cold) and a fake registry (tests/_mesh_fake_registry.py) that serves the §5.9 routes and
a TLS echo listener. The echo observes 127.0.0.1:<punch port>; the loopback test switch lets the dial filter pass
it. The punch is a real TCP simultaneous open from one shared port per side, then the unchanged §8.2 handshake.
"""
from __future__ import annotations

import pathlib
import socket
import sys
import threading
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _mesh_fake_registry import FakeRegistry  # noqa: E402
from test_ipc_proxy_mesh import FAST, MESH, StubHost, ipc, link_between, wait_for  # noqa: E402

PUNCH = dict(FAST, rdv_wait_s=1, rdv_floor_s=0.2, rdv_missing_s=1.0, echo_s=3.0, offer_wait_s=6.0,
             punch_window_s=4.0, punch_every_s=0.25, punch_backoff_s=30.0, punch_backoff_max_s=600.0,
             publish_s=30.0)

pytestmark = pytest.mark.skipif(not ipc.mesh_punch_supported(), reason="TCP punching needs SO_REUSEPORT (Linux)")


@pytest.fixture(autouse=True)
def clean_store(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))


@pytest.fixture
def rreg():
    r = FakeRegistry(rdv=True)
    yield r
    r.close()


@pytest.fixture
def pnodes(tmp_path, rreg):
    made = []

    def make(name, wants=True, registry=None, start=True, timing=None, **kw):
        reg = registry or rreg
        host = StubHost(name, wants=wants)
        mc = {"mesh_id": MESH, "tier": "reduced", "registry": reg.origin, "key": "a4sx_lib_" + "t" * 32,
              "key_root": str(tmp_path / "keys" / name), "agent": name, "listen": None, "allow_loopback": True,
              "relay": False, "timing": dict(PUNCH, **(timing or {})), "echo_cafile": reg.echo_cafile, **kw}
        m = ipc.MeshMode(host, mc)
        host.mesh = m
        made.append(m)
        if start:
            m.start()
            assert m.started.wait(15), host.events
        return m

    yield make
    for m in made:
        m.stop()


def ev(m, kind):
    return m.host.ev(kind)


# ---- the happy path ------------------------------------------------------------------------------------------
def test_two_unreachable_proxies_punch_a_direct_link_and_carry_messages(pnodes, rreg):
    quick = {"punch_backoff_s": 1.0}           # a lost race (both offered at once) retries within the test
    a, b = pnodes("alice", timing=quick), pnodes("bob", timing=quick)
    la = link_between(a, b, timeout=40)
    assert la is not None, (a.host.events[-15:], b.host.events[-15:])
    lb = b.direct[a.iid]
    assert la.kind == lb.kind == "tls"
    assert ev(a, "punch_connected") and ev(b, "punch_connected")
    roles = {ev(a, "punch_connected")[-1]["role"], ev(b, "punch_connected")[-1]["role"]}
    assert roles == {"server", "client"}
    server = a if a.iid < b.iid else b                         # §9.2: the lower instance id is the TLS server
    assert ev(server, "punch_connected")[-1]["role"] == "server"
    la.send({"v": 1, "op": "msg", "msg_id": "p-1", "body": "through the punch"})
    assert wait_for(lambda: [f for p, f in b.host.frames if f.get("msg_id") == "p-1" and p == a.iid])
    # both published the participation marker (no address), and nobody ever had a `direct` candidate. Waited for,
    # not snapshotted: the offerer needs only the PEER's marker, and its own record can still be the marker-less
    # first one when the link is up (control_tick's publish_if_due is coalesced by publish_gap_s, dial_wanted isn't)
    marker = {"kind": "tls", "reach": "punch"}
    for m in (a, b):
        assert wait_for(lambda m=m: marker in rreg.records[(MESH, m.iid)]["candidates"], timeout=10), \
            (rreg.records[(MESH, m.iid)]["candidates"], m.host.events[-15:])
        rec = rreg.records[(MESH, m.iid)]
        assert not any(c.get("reach") == "direct" or "addr" in c and c.get("reach") == "punch" for c in rec["candidates"])
    assert rreg.echo_count >= 2                                # the punch port, both sides


def test_the_echo_carries_the_member_token_and_a_pop_for_echo(pnodes, rreg):
    a = pnodes("alice")
    assert wait_for(lambda: a.echo_port, timeout=15)
    L = ipc.mesh_punch_bind(socket.AF_INET, 0, listen=True)
    try:
        got = a.echo(L)
        assert got == ("127.0.0.1", L.getsockname()[1])                  # the observed address OF the punch port
    finally:
        L.close()
    assert (MESH, a.iid) in rreg.echoes
    ip, port, _at = rreg.echoes[(MESH, a.iid)]
    assert ip == "127.0.0.1" and 1024 <= port <= 65535


# ---- refusals and fallbacks ------------------------------------------------------------------------------------
def test_a_registry_without_rendezvous_means_no_echo_no_marker_no_punch(tmp_path, pnodes):
    reg = FakeRegistry(rdv=False)
    try:
        a = pnodes("alice", registry=reg)
        assert wait_for(lambda: ev(a, "rendezvous_unavailable"), timeout=10)
        assert a.echo_port is None and not ev(a, "echo_ok")
        assert wait_for(lambda: (MESH, a.iid) in reg.records, timeout=10)
        assert not any(c.get("reach") == "punch" for c in reg.records[(MESH, a.iid)]["candidates"])
    finally:
        reg.close()


def test_an_offer_from_a_peer_our_flows_dont_want_is_declined(pnodes, rreg):
    a, b = pnodes("alice"), pnodes("bob", wants=False)
    assert wait_for(lambda: ev(b, "rendezvous_declined"), timeout=25), (a.host.events[-10:], b.host.events[-10:])
    assert wait_for(lambda: ev(a, "punch_no_answer"), timeout=15)
    assert b.iid not in a.direct
    n, until = a.punch_backoff[b.iid]
    assert n >= 1 and until - time.monotonic() > PUNCH["punch_backoff_s"] - 5       # §9.3 step 5: at least 30 s
    assert not a.punch_wanted(a.peers[b.iid])


def test_no_answer_falls_back_and_backs_off(pnodes, rreg):
    rreg.drop_offers = True                                 # the target never sees the offer
    a, b = pnodes("alice"), pnodes("bob", wants=False)
    assert wait_for(lambda: ev(a, "punch_no_answer"), timeout=25)
    assert b.iid in a.punch_backoff and not a.punch_wanted(a.peers[b.iid])


def test_backoff_doubles_and_is_capped():
    host = StubHost("x")

    class M:
        timing = dict(PUNCH)
        lock = threading.RLock()
        punch_backoff = {}
    m = M()
    for i in range(12):
        ipc.MeshMode._punch_result(m, "ins_" + "a" * 32, False)
    n, until = m.punch_backoff["ins_" + "a" * 32]
    assert n == 12 and until - time.monotonic() <= PUNCH["punch_backoff_max_s"] + 1
    ipc.MeshMode._punch_result(m, "ins_" + "a" * 32, True)
    assert m.punch_backoff == {}
    del host


def test_attached_addresses_pass_the_dial_filter_and_are_capped():
    raw = [{"addr": "10.0.0.1", "port": 5000}, {"addr": "169.254.169.254", "port": 8080},
           {"addr": "8.8.8.8", "port": 80}, {"addr": "8.8.8.8", "port": 40001, "x": 1},
           {"addr": "93.184.216.34", "port": 40001}, {"addr": "93.184.216.34", "port": 40001},
           {"addr": "2a02:6b8::1:2", "port": 40002}, {"addr": "1.1.1.1", "port": 40003}, "junk", None]
    assert ipc.mesh_peer_addresses(raw) == [("93.184.216.34", 40001), ("2a02:6b8::1:2", 40002)]
    assert ipc.mesh_peer_addresses(raw, family=socket.AF_INET) == [("93.184.216.34", 40001), ("1.1.1.1", 40003)]
    assert ipc.mesh_peer_addresses([{"addr": "127.0.0.1", "port": 4000}]) == []
    assert ipc.mesh_peer_addresses([{"addr": "127.0.0.1", "port": 4000}], allow_loopback=True) == [("127.0.0.1", 4000)]
    assert ipc.mesh_peer_addresses("nope") == []


def _bare_mode(tmp_path, rreg, **timing):
    host = StubHost("solo")
    mc = {"mesh_id": MESH, "tier": "reduced", "registry": rreg.origin, "key": "a4sx_lib_" + "t" * 32,
          "key_root": str(tmp_path / "keys" / "solo"), "agent": "solo", "listen": None, "allow_loopback": True,
          "timing": dict(PUNCH, **timing), "echo_cafile": rreg.echo_cafile}
    m = ipc.MeshMode(host, mc)
    host.mesh = m
    m._contexts()
    return m


def test_a_punch_is_bounded_and_ends_without_a_link(tmp_path, rreg, monkeypatch):
    m = _bare_mode(tmp_path, rreg, punch_window_s=30.0, punch_every_s=0.01)
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()                                          # nothing listens there: every attempt is refused
    tries = []
    real = m.budget.take

    def take(addr, p, punch=False):
        tries.append((addr, p, punch))
        return real(addr, p, punch=punch)
    monkeypatch.setattr(m.budget, "take", take)
    L = ipc.mesh_punch_bind(socket.AF_INET, 0, listen=True)
    t0 = time.monotonic()
    try:
        rec = {"instance_id": "ins_" + "b" * 32, "mesh_id": MESH}
        assert m._punch(rec, L, [{"addr": "127.0.0.1", "port": port}], 0, "client") is None
    finally:
        L.close()
    assert len(tries) == ipc.MESH_PUNCH_ATTEMPTS and all(t[2] for t in tries)    # §9.4: 20 per address
    assert time.monotonic() - t0 < 10
    assert ev(m, "punch_failed")[-1]["code"] == "timeout"


def test_an_inbound_connection_from_anyone_else_is_closed(tmp_path, rreg):
    m = _bare_mode(tmp_path, rreg, punch_window_s=1.5)
    L = ipc.mesh_punch_bind(socket.AF_INET, 0, listen=True)
    port = L.getsockname()[1]
    got = {}

    def stranger():
        time.sleep(0.3)
        s = socket.socket()
        s.bind(("127.0.0.3", 0))                            # not the peer's attached address
        s.settimeout(3)
        try:
            s.connect(("127.0.0.1", port))
            got["connected"] = True
            got["data"] = s.recv(10)
        except OSError as e:
            got["data"] = e
        s.close()
    t = threading.Thread(daemon=True, target=stranger)
    t.start()
    try:
        rec = {"instance_id": "ins_" + "b" * 32, "mesh_id": MESH}
        assert m._punch(rec, L, [{"addr": "127.0.0.2", "port": 5000}], 0, "server") is None
    finally:
        L.close()
    t.join(5)
    assert got.get("connected") is True                       # the punch port took it during the window ...
    assert got["data"] == b"" or isinstance(got["data"], ConnectionResetError)   # ... and closed it, nothing sent
    assert not ev(m, "punch_connected")


@pytest.mark.parametrize("bad", [{"tls_role": "boss"}, {"start_in_ms": "soon"}, {"peer_addresses": []},
                                 {"peer_addresses": [{"addr": "10.1.2.3", "port": 5000}]}])
def test_a_malformed_go_is_not_punched(tmp_path, rreg, bad):
    m = _bare_mode(tmp_path, rreg)
    g = {"peer_addresses": [{"addr": "127.0.0.1", "port": 5000}], "start_in_ms": 0, "tls_role": "client", **bad}
    L = ipc.mesh_punch_bind(socket.AF_INET, 0, listen=True)
    try:
        rec = {"instance_id": "ins_" + "b" * 32, "mesh_id": MESH}
        if bad.get("peer_addresses") and bad["peer_addresses"][0]["addr"] == "10.1.2.3":
            m.allow_loopback = False
        assert m._punch(rec, L, g["peer_addresses"], g["start_in_ms"], g["tls_role"]) is None
    finally:
        L.close()
    assert ev(m, "punch_failed")[-1]["code"] == "bad_go"


def test_the_punch_port_is_shared_by_listener_and_connects():
    L = ipc.mesh_punch_bind(socket.AF_INET, 0, listen=True)
    try:
        port = L.getsockname()[1]
        s = ipc.mesh_punch_bind(socket.AF_INET, port)
        assert s.getsockname()[1] == port
        s.close()
    finally:
        L.close()


def test_the_echo_is_refused_against_the_wrong_certificate(tmp_path, rreg):
    m = _bare_mode(tmp_path, rreg)
    m.echo_ca = None                                          # the system store doesn't know the fake echo's CA
    m.echo_port, m.token = rreg.echo_port, "x.y.z"
    L = ipc.mesh_punch_bind(socket.AF_INET, 0, listen=True)
    try:
        assert m.echo(L) is None
    finally:
        L.close()
    assert ev(m, "echo_failed")


def test_only_linux_punches(monkeypatch):
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    assert not ipc.mesh_punch_supported()
    monkeypatch.setattr(ipc, "pf_win", lambda: False)
    monkeypatch.setattr(ipc.sys, "platform", "darwin")
    assert not ipc.mesh_punch_supported()


def test_the_dial_budget_counts_punch_retries_in_the_total_only_and_caps_their_share():
    b = ipc.MeshDialBudget(per_addr=6, total=60)
    assert all(b.take("93.184.216.34", 40001, punch=True) for _ in range(20))
    assert all(b.take("93.184.216.34", 40001) for _ in range(6))      # cold dials keep their own 6
    assert not b.take("93.184.216.34", 40001)
    assert all(b.take("1.1.1.1", 40001, punch=True) for _ in range(20))
    assert not b.take("1.1.1.1", 40002, punch=True)                    # punch retries: at most 40 of the 60
    assert all(b.take(f"8.8.4.{i}", 40001) for i in range(14))         # the rest stays for cold dials
    assert not b.take("8.8.4.99", 40001)                               # 60 in total


# ---- #1743 review: the negative paths -------------------------------------------------------------------------
def _quiet_pair(pnodes):
    """alice and bob with listeners but no flows (nothing dials on its own), each with the other's record."""
    a = pnodes("alice", wants=False, listen=("127.0.0.1", 0))
    b = pnodes("bob", wants=False, listen=("127.0.0.1", 0))
    assert wait_for(lambda: b.iid in a.peers and a.iid in b.peers, timeout=15)
    return a, b


def test_a_pin_mismatch_drops_the_punched_socket(pnodes):
    a, b = _quiet_pair(pnodes)
    raw = socket.create_connection(b.listen_sock.getsockname()[:2], timeout=5)
    rec = dict(a.peers[b.iid], pop_spki_s256="A" * 43)                     # not bob's key
    assert a.dial_tls(rec, "127.0.0.1", b.listen_sock.getsockname()[1], raw=raw) is None
    assert raw.fileno() == -1                                              # closed
    assert [kw for kw in a.host.ev("dial_failed") if kw.get("code") == "pin_mismatch" and kw.get("reach") == "punch"]
    assert b.iid not in a.direct


def test_a_revoked_peer_over_a_punch_is_refused(pnodes, rreg):
    a, b = _quiet_pair(pnodes)
    rreg.revoke(MESH, "instance", b.iid)
    a.poll_revocations(wait=0)
    raw = socket.create_connection(b.listen_sock.getsockname()[:2], timeout=5)
    assert a.dial_tls(a.peers[b.iid], "127.0.0.1", b.listen_sock.getsockname()[1], raw=raw) is None
    assert b.iid not in a.direct and a.host.ev("dial_failed")


def _offer_of(b):
    return {"rdv_id": "rdv_" + "1" * 32, "mode": "punch", "from_mesh": MESH, "from_instance": b.iid,
            "peer_addresses": [], "expires_at": "x"}


def test_it_declines_with_a_bad_own_token_an_existing_link_or_its_own_backoff(pnodes, monkeypatch):
    a, b = _quiet_pair(pnodes)
    monkeypatch.setattr(a.host, "mesh_wants", lambda aid: True)
    sent = []
    monkeypatch.setattr(a, "_answer", lambda rid, body: sent.append(body))
    monkeypatch.setattr(a, "own_ok", lambda: "revocation_stale")
    a._on_offer(_offer_of(b))
    monkeypatch.setattr(a, "own_ok", lambda: None)
    a.direct[b.iid] = object()                                             # a link already exists
    a._on_offer(_offer_of(b))
    del a.direct[b.iid]
    a.punch_backoff[b.iid] = (1, time.monotonic() + 60)                    # we backed this peer off
    a._on_offer(_offer_of(b))
    assert sent == [{"decline": True}] * 3


def test_an_inbound_connection_from_the_right_address_but_another_port_is_closed(tmp_path, rreg):
    m = _bare_mode(tmp_path, rreg, punch_window_s=1.5)
    L = ipc.mesh_punch_bind(socket.AF_INET, 0, listen=True)
    port = L.getsockname()[1]
    got = {}

    def wrong_port():
        time.sleep(0.3)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))                                           # the attached address, not its port
        s.settimeout(3)
        try:
            s.connect(("127.0.0.1", port))
            got["data"] = s.recv(10)
        except OSError as e:
            got["data"] = e
        s.close()
    t = threading.Thread(daemon=True, target=wrong_port)
    t.start()
    try:
        rec = {"instance_id": "ins_" + "b" * 32, "mesh_id": MESH}
        assert m._punch(rec, L, [{"addr": "127.0.0.1", "port": 5000}], 0, "server") is None
    finally:
        L.close()
    t.join(5)
    assert got["data"] == b"" or isinstance(got["data"], ConnectionResetError)
    assert not ev(m, "punch_connected")


def test_the_rendezvous_loop_stops_on_auth_missing(pnodes, rreg, monkeypatch):
    a = pnodes("alice", start=False)          # no loop thread of its own: only the call below polls
    calls = []

    def poll():
        calls.append(1)
        e = ipc.MeshError("auth_missing", "x")
        e.status = 401
        raise e
    monkeypatch.setattr(a, "poll_rendezvous", poll)
    a._rendezvous_loop()                                                   # returns at once, no retry loop
    assert calls == [1] and a.stopped
    assert [kw for kw in ev(a, "mesh_stopped") if kw.get("code") == "auth_missing"]
