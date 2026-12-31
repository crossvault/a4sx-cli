"""ipc-proxy mesh mode (specs/mesh-registry/v0.1 §4, §8; Mesh W0 PR-7).

Real sockets: every node is a MeshMode with its own instance key (made by the system openssl) in its own
key dir, its own TLS listener on 127.0.0.1, and a fake registry (tests/_mesh_fake_registry.py) that signs
member tokens and revocation lists with an RS256 keyring. The nodes run in this process behind a stub host
that records what the proxy would turn into mirrors and routes; one test also starts the real proxy
(`run --mesh`) with the key handed over as an inherited fd, as `a4sx launch --mesh` does. Loopback dials
are allowed only by the test-only switch; the dial filter tests show 127.0.0.1 refused without it.
"""
from __future__ import annotations

import hashlib
import importlib.util
from tests._builders import load_python_module
import ipaddress
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import threading
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _mesh_fake_registry import FakeRegistry, b64u  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROXY = ROOT / "cli" / "ipc_proxy.py"
ipc = load_python_module(PROXY, "ipc_proxy_mesh_t", cache=False)

MESH, OTHER = "msh_" + "a" * 32, "msh_" + "b" * 32
FAST = {"ping_s": 1.0, "pong_misses": 3, "hello_s": 1.5, "revocations_wait_s": 2, "peers_wait_s": 1, "poll_floor_s": 0.3,
        "backoff_start_s": 0.2, "backoff_max_s": 1.0, "handshake_s": 5.0, "publish_s": 30.0,
        # #2190's gap between two peer-record publishes (11 s in MESH_TIMING): every test whose proxy republishes
        # (a relay / via / punch candidate appearing after the first record) waited it out. The gap's own test
        # (test_a_change_right_after_a_publish_waits_for_the_registrys_gap) sets 11.0 itself.
        "publish_gap_s": 0.3,
        # 12-03: the shared backoff for a registry answering 503 warming without a Retry-After (30 s cap in MESH_TIMING)
        "warming_backoff_start_s": 0.2, "warming_backoff_max_s": 1.0}


def wait_for(fn, timeout=10.0, step=0.02):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


class StubHost:
    """What MeshMode needs from the Proxy: events, mirrors and routes, local notices."""

    def __init__(self, agent, wants=True):
        self.agent, self.rate, self.harness_present = agent, dict(ipc.RATE_DEFAULT), True
        self.mesh_aids, self.links = set(), {}
        self.events, self.frames, self.notices, self.local = [], [], [], []
        self.wants = wants
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)

    def wait_for(self, fn, timeout=10.0):
        """Wait on `self.cond` until `fn()` is truthy, waking immediately on any host callback (#2287)."""
        end = time.monotonic() + timeout
        with self.cond:
            while True:
                v = fn()
                if v:
                    return v
                rem = end - time.monotonic()
                if rem <= 0:
                    return None
                self.cond.wait(timeout=min(rem, 0.2))

    def event(self, kind, **kw):
        with self.cond:
            self.events.append((kind, kw))
            self.cond.notify_all()

    def ev(self, kind):
        with self.lock:
            return [kw for k, kw in self.events if k == kind]

    def mesh_link_up(self, link):
        with self.cond:
            self.links[link.peer] = link
            self.cond.notify_all()

    def mesh_link_down(self, link):
        with self.cond:
            if self.links.get(link.peer) is link:
                del self.links[link.peer]
            self.cond.notify_all()

    def on_frame(self, link, fr):
        with self.cond:
            self.frames.append((link.peer, fr))
            self.cond.notify_all()

    def mesh_notice(self, link, code, mid):
        with self.cond:
            self.notices.append((link.peer, code, mid))
            self.cond.notify_all()

    def mesh_local_notice(self, key, text, *a, **kw):
        with self.cond:
            self.local.append((key, text))
            self.cond.notify_all()

    def mesh_link_notice(self, link, code, presence=False):
        self.local.append((f"{link.peer}:{code}", ipc.MESH_NOTICES.get(code)))

    def mesh_wants(self, aid):
        self.mesh_aids.add(aid)
        return self.wants


@pytest.fixture(autouse=True)
def clean_store(tmp_path, monkeypatch):
    """Tier (c) refuses while any a4sx sign-in is stored: give every test an empty config home."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))


@pytest.fixture
def short_tmp():
    """A short dir under /tmp: unix socket paths are limited to 107 bytes."""
    import shutil
    import tempfile
    d = tempfile.mkdtemp(prefix="m7", dir="/tmp")
    yield pathlib.Path(d)
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def reg():
    r = FakeRegistry()
    yield r
    r.close()


@pytest.fixture
def nodes(tmp_path, reg, monkeypatch):
    # not only by clean_store: other files import `nodes` alone, and a node looks for a stored sign-in and ends when it finds one
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    made = []

    def make(name, mesh=MESH, listen=True, start=True, wants=True, relay=False, timing=None, registry=None, **kw):
        host = StubHost(name, wants=wants)
        mc = {"mesh_id": mesh, "tier": "reduced", "registry": (registry or reg).origin, "key": "a4sx_lib_" + "t" * 32,
              "key_root": str(tmp_path / "keys" / name), "agent": name, "listen": (tuple(listen) if isinstance(listen, tuple) else ("127.0.0.1", 0)) if listen else None,
              "allow_loopback": True, "relay": relay, "timing": dict(FAST, **(timing or {})), **kw}
        m = ipc.MeshMode(host, mc)
        host.mesh = m
        made.append(m)
        if start:
            m.start()
            assert m.started.wait(45), host.events   # 15 s timed out once under a -n 8 full suite
        return m

    yield make
    for m in made:
        m.stop()


def link_between(a, b, timeout=10):
    return wait_for(lambda: (a.direct.get(b.iid) if b.iid in a.direct and a.iid in b.direct else None), timeout)


def rec_of(reg, m):
    assert wait_for(lambda: (m.mesh_id, m.iid) in reg.records), "no peer record published"
    return reg.records[(m.mesh_id, m.iid)]


# ---- connect --------------------------------------------------------------------------------------------------
def test_two_proxies_connect_over_pinned_tls_and_carry_messages(nodes, reg):
    a, b = nodes("alice"), nodes("bob")
    la = link_between(a, b)
    assert la is not None, (a.host.events[-10:], b.host.events[-10:])
    lb = b.direct[a.iid]
    assert la.kind == lb.kind == "tls"
    assert la.info["sub"] == b.iid and lb.info["sub"] == a.iid and la.info["aud"] == MESH
    assert la.entry["aid"] == b.ident.aid and lb.entry["aid"] == a.ident.aid
    dialled = la if la.opened_by == a.iid else lb             # the dialler names the peer from its record
    assert dialled.entry["name"] == ("bob" if dialled is la else "alice")
    assert min(a.iid, b.iid) == la.opened_by == lb.opened_by  # the lower instance id dialled
    la.send({"v": 1, "op": "msg", "msg_id": "m-1", "body": "hi"})
    assert wait_for(lambda: [f for p, f in b.host.frames if f.get("msg_id") == "m-1" and p == a.iid])
    # exactly one link per pair (§8.2 step 7), and the registry saw a published record with a direct candidate
    assert len(a.direct) == len(b.direct) == 1
    cands = rec_of(reg, a)["candidates"]
    assert any(c["kind"] == "tls" and c["reach"] == "direct" and c["addr"] == "127.0.0.1" for c in cands)
    # the instance was registered with the tier, by the key, and the record carries no free text
    ins = reg.instances[a.iid]
    assert ins["isolation"] == "reduced" and ins["name"] == "alice"


def test_member_token_and_key_stay_out_of_events_and_files(nodes, tmp_path):
    a, b = nodes("alice"), nodes("bob")
    assert link_between(a, b)
    blob = json.dumps(a.host.events + b.host.events)
    assert a.token not in blob and "a4sx_lib_" not in blob
    for p in (tmp_path / "keys").rglob("*"):
        if p.is_file():
            assert p.stat().st_mode & 0o077 == 0, p
            data = p.read_bytes()
            assert a.token.encode() not in data and b"a4sx_lib_" not in data
        else:
            assert p.stat().st_mode & 0o077 == 0, p


# ---- pinning and verification ---------------------------------------------------------------------------------
def test_pin_mismatch_is_refused_before_anything_is_sent(nodes, reg):
    a = nodes("alice", wants=False)   # neither side dials on its own: only the test does
    b = nodes("bob", wants=False)
    port = a.listen_sock.getsockname()[1]
    rec = dict(rec_of(reg, a), pop_spki_s256=b64u(hashlib.sha256(b"not the key").digest()))
    assert b.dial_tls(rec, "127.0.0.1", port) is None
    assert any(e["code"] == "pin_mismatch" for e in b.host.ev("dial_failed"))
    assert a.iid not in b.direct and not a.direct
    # the server never got a client hello (nothing of ours was sent after the TLS ClientHello)
    time.sleep(0.1)
    assert not a.host.ev("mesh_link_up")


def _tls_to(m):
    raw = socket.create_connection(("127.0.0.1", m.listen_sock.getsockname()[1]), timeout=5)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    return ctx.wrap_socket(raw)


def _all_bytes(t, timeout=6.0):
    """Everything the listener sends until it closes (b"" = nothing at all)."""
    t.settimeout(timeout)
    out = b""
    try:
        while True:
            d = t.recv(65536)
            if not d:
                break
            out += d
    except (ssl.SSLError, OSError):
        pass
    return out


def _client_hello(a, ident, token, mesh_of_token, iid_of_token, ts=None, n_c=None):
    n_c = n_c or ipc.mesh_b64u(os.urandom(16))
    ts = int(time.time()) if ts is None else ts
    msg = ipc.mesh_tls_client_input(a.ident.s256, ident.s256, n_c, ts, MESH, a.iid, mesh_of_token, iid_of_token)
    return {"t": "hello", "v": ipc.MESH_PROTO, "role": "client", "n_c": n_c, "ts": ts, "member_token": token,
            "spki": ipc.mesh_b64u(ident.spki), "sig": ipc.mesh_b64u(ident.sign(msg))}


def test_a_scanner_that_completes_tls_gets_nothing(nodes, reg):
    """The listener speaks only after the dialler's hello verified: a scanner (or the registry's probe)
    completing TLS learns no token, no mesh id and no version, and is closed after hello_s."""
    a = nodes("alice", wants=False)
    t0 = time.monotonic()
    t = _tls_to(a)
    assert ipc.mesh_spki_s256(ipc.cert_spki(t.getpeercert(binary_form=True))) == a.ident.s256   # the probe's check
    assert _all_bytes(t) == b""
    assert time.monotonic() - t0 < 5.0
    assert not a.direct


def test_a_valid_token_without_its_key_is_refused(nodes, reg):
    """M-9 / a wrong-SPKI dialler: bob's member token, proven by another key. Closed, nothing sent back."""
    a = nodes("alice", wants=False)   # neither side dials on its own: only the test does
    b = nodes("bob", wants=False)
    other = ipc.MeshIdentity(ipc.mesh_key_dir(str(pathlib.Path(b.key_root).parent / "thief"), "thief", MESH))
    t = _tls_to(a)
    t.sendall(ipc.mesh_frame_bytes(_client_hello(a, other, b.token, MESH, b.iid)))
    assert _all_bytes(t) == b""
    assert any(e["code"] == "pin_mismatch" for e in a.host.ev("mesh_handshake_refused"))
    # the right key but a signature replayed from another connection: refused the same way
    good = _client_hello(a, b.ident, b.token, MESH, b.iid)
    t1 = _tls_to(a)
    t1.sendall(ipc.mesh_frame_bytes(good))
    assert len(_all_bytes(t1, timeout=2.0)) > 0                     # the genuine hello is answered
    t2 = _tls_to(a)
    t2.sendall(ipc.mesh_frame_bytes(good))
    assert _all_bytes(t2) == b""
    stale = _client_hello(a, b.ident, b.token, MESH, b.iid, ts=int(time.time()) - 600)
    t3 = _tls_to(a)
    t3.sendall(ipc.mesh_frame_bytes(stale))
    assert _all_bytes(t3) == b""


def test_a_slow_loris_hello_is_cut_off_silently(nodes, reg):
    a = nodes("alice", wants=False)
    b = nodes("bob", wants=False)
    data = ipc.mesh_frame_bytes(_client_hello(a, b.ident, b.token, MESH, b.iid))
    t = _tls_to(a)
    t0 = time.monotonic()
    got = b""
    try:
        for i in range(len(data)):
            t.sendall(data[i:i + 1])
            time.sleep(0.25)
            if time.monotonic() - t0 > 4:
                break
    except (ssl.SSLError, OSError):
        pass
    got = _all_bytes(t, timeout=2.0)
    assert got == b"" and time.monotonic() - t0 < 6
    assert not a.direct
    # a plain TCP client that never starts TLS is cut off too
    raw = socket.create_connection(("127.0.0.1", a.listen_sock.getsockname()[1]), timeout=5)
    raw.settimeout(5)
    t0 = time.monotonic()
    assert raw.recv(10) == b"" and time.monotonic() - t0 < 4


def test_expired_token_is_rejected(nodes, reg):
    a = nodes("alice")
    c = nodes("carol", wants=False, start=False)
    c.register()
    reg.mint_offset = -700                    # carol's token expired 100 s ago
    c.mint()
    reg.mint_offset = 0
    c.jwks.fetch()
    c.lists, c.list_seq = dict(a.lists), dict(a.list_seq)
    c._contexts()
    port = a.listen_sock.getsockname()[1]
    assert c.dial_tls(rec_of(reg, a), "127.0.0.1", port) is None
    assert any(e["code"] == "token_expired" for e in a.host.ev("mesh_handshake_refused"))
    assert c.host.ev("dial_failed")                     # the listener told carol nothing, not even why
    assert not a.direct


def test_wrong_mesh_is_rejected_both_ways(nodes, reg):
    a = nodes("alice")
    d = nodes("dave", mesh=OTHER, wants=False)
    port = a.listen_sock.getsockname()[1]
    rec = rec_of(reg, a)
    assert d.dial_tls(rec, "127.0.0.1", port) is None            # a verifies d first: a foreign mesh
    assert any(e["code"] == "federation_invalid" for e in a.host.ev("mesh_handshake_refused"))
    assert d.host.ev("dial_failed")
    rec_d = rec_of(reg, d)
    assert a.dial_tls(rec_d, "127.0.0.1", d.listen_sock.getsockname()[1]) is None
    assert any(e["code"] == "federation_invalid" for e in d.host.ev("mesh_handshake_refused"))
    assert not a.direct and not d.direct
    assert ipc.MeshMode._record_ok(a, rec_d) is False             # a never even dials a foreign record


def test_revoked_mid_link_is_dropped(nodes, reg):
    a, b = nodes("alice"), nodes("bob")
    la = link_between(a, b)
    assert la
    reg.revoke(MESH, "instance", b.iid)
    assert wait_for(lambda: b.iid not in a.direct, timeout=8), a.host.events[-10:]
    # closed by a's own re-check, or by b, which finds itself revoked first: either way with `revoked`
    assert any(e["code"] == "revoked" and e["peer"] == b.iid for e in a.host.ev("mesh_link_refused")) or \
        any(e.get("remote") == "revoked" and e["peer"] == b.iid for e in a.host.ev("mesh_link_down"))
    # the harness is told (§6.3 text); since §35.4 after its peer view said why (or didn't)
    assert wait_for(lambda: any(k == f"{b.iid}:revoked" and t == "That session was removed from the mesh."
                                for k, t in a.host.local), timeout=5), a.host.local
    # b's own gate fails too (it is revoked itself), and it does not come back
    assert wait_for(lambda: b.own_ok() == "revoked", timeout=8)
    time.sleep(0.25)
    assert b.iid not in a.direct


def test_fail_closed_without_a_fresh_list(nodes):
    a, b = nodes("alice"), nodes("bob")
    assert link_between(a, b)
    with a.lock:
        a.lists[MESH] = dict(a.lists[MESH], exp=int(time.time()) - 1)
    assert a.gate(a.direct[b.iid]) == "revocation_stale"
    a.recheck_links()
    assert wait_for(lambda: b.iid not in a.direct)
    assert ("revocation_stale" in [e["code"] for e in a.host.ev("mesh_link_refused")])


# ---- via (§8.4) ---------------------------------------------------------------------------------------------
def plain_via_only(m):
    """#2223 option 1: the dialler tries the end-to-end TLS via first; these tests drive the opted-in PLAINTEXT path
    (ViaSession), so the TLS attempt is skipped for them."""
    real = m.open_via
    m.open_via = lambda rec, relay_iid, tls=False: None if tls else real(rec, relay_iid)
    return m


def via_trio(nodes):
    """alice and bob have no listener; both reach the relay, and bob publishes `via relay`."""
    r = nodes("relay", relay=True)
    a, b = nodes("alice", listen=False, via=True, start=False), nodes("bob", listen=False, via=True, start=False)
    for m in (a, b):                                            # #2223: both opted in, plaintext path
        plain_via_only(m).start()
        assert m.started.wait(15), m.host.events
    assert link_between(a, r) and link_between(b, r)
    sess = wait_for(lambda: a.vias.get(b.iid), timeout=15)
    assert sess is not None, a.host.events[-15:]
    assert wait_for(lambda: b.vias.get(a.iid))
    return a, b, r, sess


def test_2223_without_opting_in_no_plaintext_message_goes_through_a_members_relay(nodes, reg):
    """#2223: a member that switched on --mesh-relay can read a PLAINTEXT via session (signed, not end-to-end
    encrypted), so a cell that didn't opt in never opens one: its dial through the member is the end-to-end TLS
    via only (option 1), and with that refused it opens no plaintext session."""
    r = nodes("relay", relay=True)
    a, b = e2e_pair(nodes, dial_each_other=False)
    assert link_between(a, r) and link_between(b, r)
    assert wait_for(lambda: r.iid in b.peers and b.peers[r.iid].get("relay_for_mesh") is True, timeout=15)
    assert any(c["kind"] == "via" for c in b.candidates(b.seq))   # option 1: offered by default again
    assert wait_for(lambda: r.iid in a.peers and a.peers[r.iid].get("relay_for_mesh") is True, timeout=15)
    rec = only_via(reg, a, b, r)
    opened = spy_open_via(a)
    orig = b._resp_offer_tls
    b._resp_offer_tls = lambda l2, vs, fm, fi: b._via_fail(l2, vs, "via_refused")   # the TLS one refused here
    assert a.dial_record(rec) is None
    assert opened == [(b.iid, r.iid, True)]                     # never the plaintext open
    assert not a.via_pending and b.iid not in a.vias and a.iid not in b.vias and b.iid not in a.direct
    assert wait_for(lambda: not r.relays)
    b._resp_offer_tls = orig


def test_2223_a_cell_that_didnt_opt_in_refuses_a_via_offer(nodes, reg):
    r = nodes("relay", relay=True)
    a, b = nodes("alice", listen=False, via=True), nodes("bob", listen=False)   # only alice opted in
    assert link_between(a, r) and link_between(b, r)
    rec = {"mesh_id": MESH, "instance_id": b.iid, "pop_spki_s256": b.ident.s256, "name": "bob"}
    assert wait_for(lambda: r.iid in a.peers and a.peers[r.iid].get("relay_for_mesh") is True, timeout=15)
    assert a.open_via(rec, r.iid) is None                        # bob doesn't publish one; asked anyway: refused
    assert wait_for(lambda: b.host.ev("via_refused_not_opted_in"), timeout=15)
    assert b.iid not in a.vias and a.iid not in b.vias
    # the refusal reached alice (so bob's _via_fail has run all the way): only then may "not logged twice" be checked
    assert wait_for(lambda: any(e.get("code") == "via_refused" for e in a.host.ev("via_failed")), timeout=15)
    assert not b.host.ev("via_refused")                          # logged once, as not_opted_in only


def test_2223_a4sx_launch_never_opts_a_cell_in():
    """The PLAINTEXT via (#2223; option 1 made the default one end-to-end TLS) only with a proxy started with --mesh-via:
    the launcher's source never names the flag (its proxy argv is built in one place, _ipc_proxy_argv / launch). A text
    may name it for the user in backticks (#2248's join text: "…started directly with `--mesh-via`…"), never as an arg."""
    src = (pathlib.Path(PROXY).parent / "amdx.py").read_text()
    assert "`--mesh-via`" in src                                 # the join text names it for the user
    src = src.replace("`--mesh-via`", "")
    assert "--mesh-via" not in src and "mesh_via" not in src
    assert "--mesh-via" in pathlib.Path(PROXY).read_text()


def test_via_relays_signed_messages_one_hop(nodes, reg):
    a, b, r, sess = via_trio(nodes)
    assert wait_for(lambda: any(c["kind"] == "via" and c["instance_id"] == r.iid for c in rec_of(reg, b)["candidates"]))
    assert sess.relay_link is a.direct[r.iid] and sess.info["sub"] == b.iid and sess.entry["aid"] == b.ident.aid
    assert sess.send({"v": 1, "op": "msg", "msg_id": "v-1", "body": "through the relay"})
    assert sess.send({"v": 1, "op": "msg", "msg_id": "v-2", "body": "again"})
    got = wait_for(lambda: [f["msg_id"] for p, f in b.host.frames if p == a.iid and f.get("msg_id", "").startswith("v-")])
    assert wait_for(lambda: len([1 for p, f in b.host.frames if f.get("msg_id", "").startswith("v-")]) == 2)
    assert got[0] == "v-1"
    assert not r.host.frames                                   # the relay hands nothing to its own harness
    back = b.vias[a.iid]
    back.send({"v": 1, "op": "nack", "reason": "denied", "msg_id": "v-1"})   # a flow refusal -> gate notice
    assert wait_for(lambda: (b.iid, "gate_refused", "v-1") in a.host.notices)


def test_via_replay_is_refused_and_ends_the_session(nodes):
    a, b, r, sess = via_trio(nodes)
    seen = []
    orig = r._relay_forward

    def spy(link, fr, vs, rr):
        if fr["t"] == "vmsg":
            seen.append(dict(fr))
        return orig(link, fr, vs, rr)
    r._relay_forward = spy
    sess.send({"v": 1, "op": "msg", "msg_id": "r-1", "body": "once"})
    assert wait_for(lambda: [1 for p, f in b.host.frames if f.get("msg_id") == "r-1"])
    assert seen
    r.direct[b.iid].send_t(seen[0])                             # the same signed frame a second time
    assert wait_for(lambda: b.host.ev("via_replay"))
    assert wait_for(lambda: a.iid not in b.vias)
    assert len([1 for p, f in b.host.frames if f.get("msg_id") == "r-1"]) == 1


def test_via_failed_signing_does_not_skip_a_counter(nodes):
    """#2153: a vmsg whose signing fails is not sent and uses up no counter value, so the next one is the next
    counter at the peer (it used to be one ahead: the peer called it a replay and ended the session)."""
    a, b, r, sess = via_trio(nodes)
    real, fail = a.ident.sign, [1]

    def sign(msg):
        if fail:
            fail.pop()
            raise ipc.MeshError("openssl", "openssl failed: test")
        return real(msg)
    a.ident.sign = sign
    assert sess.send({"v": 1, "op": "msg", "msg_id": "s-1", "body": "not signed"}) is False
    assert sess.send({"v": 1, "op": "msg", "msg_id": "s-2", "body": "signed"})
    assert wait_for(lambda: [1 for p, f in b.host.frames if f.get("msg_id") == "s-2"]), b.host.events[-10:]
    assert not b.host.ev("via_replay") and a.iid in b.vias
    assert not [1 for p, f in b.host.frames if f.get("msg_id") == "s-1"]


def test_via_frame_copied_to_another_direction_fails_the_signature(nodes):
    a, b, r, sess = via_trio(nodes)
    vs = sess.vs
    msg = {"v": 1, "op": "msg", "msg_id": "x-1"}
    ts = int(time.time() * 1000)
    # signed by alice, but for the other direction (to alice): bob must refuse it
    sig = a.ident.sign(ipc.mesh_vmsg_input(vs, MESH, b.iid, MESH, a.iid, 1, ts, msg))
    r.direct[b.iid].send_t({"t": "vmsg", "vs": vs, "ctr": 1, "ts": ts, "msg": msg, "sig": ipc.mesh_b64u(sig)})
    assert wait_for(lambda: b.host.ev("via_replay"))
    assert not [1 for p, f in b.host.frames if f.get("msg_id") == "x-1"]


def test_via_hop_limit_no_nesting_and_no_relay_of_relays(nodes):
    a, b, r, sess = via_trio(nodes)
    # a via-open carried inside a via session would be a second hop
    sess.send_inner({"t": "via-open", "vs": ipc.mesh_b64u(os.urandom(16)), "to_mesh": MESH, "to_instance": r.iid})
    assert wait_for(lambda: any(e["code"] == "via_refused" for e in b.host.ev("via_down")))
    # the relay only relays to a peer on a DIRECT link of its own: a target it reaches only through another
    # relay (here: a via session it holds) is refused
    ghost = "ins_" + "9" * 32
    r.vias[ghost] = sess                                        # pretend the relay reaches it only via a relay
    rec = {"mesh_id": MESH, "instance_id": ghost, "pop_spki_s256": "A" * 43, "name": None}
    assert a.open_via(rec, r.iid) is None
    assert any(e["code"] == "via_refused" for e in a.host.ev("via_failed"))
    del r.vias[ghost]


def test_a_proxy_without_relay_for_mesh_refuses_via_open(nodes):
    r = nodes("norelay", relay=False)
    a = nodes("alice", listen=False, via=True)
    b = nodes("bob", listen=False, via=True)
    assert link_between(a, r) and link_between(b, r)
    a.peers[r.iid] = dict(a.peers.get(r.iid, {}), relay_for_mesh=True)   # even if a's table said it relays
    rec = {"mesh_id": MESH, "instance_id": b.iid, "pop_spki_s256": b.ident.s256, "name": "bob"}
    assert a.open_via(rec, r.iid) is None
    assert any(e["code"] == "via_refused" for e in a.host.ev("via_failed"))


# ---- #2223 option 1: via a member, encrypted end to end ---------------------------------------------------------
def e2e_pair(nodes, dial_each_other=True, **kw):
    """alice and bob: no listener, no --mesh-via. `dial_each_other=False`: neither dials the other on its own (the
    test drives the dial), both still link to everyone else."""
    a, b = nodes("alice", listen=False, start=False, **kw), nodes("bob", listen=False, start=False, **kw)
    if not dial_each_other:
        # their dial loops skip each other (the flows still want the link: a tls offer is refused otherwise)
        for m, other in ((a, b), (b, a)):
            def seq(iid, m=m, real=m._dial_seq, no=other):
                if iid == no.iid:
                    with m.lock:
                        m.dialing.discard(iid)
                    return None
                return real(iid)
            m._dial_seq = seq
    for m in (a, b):
        m.start()
        assert m.started.wait(15), m.host.events
    return a, b


def only_via(reg, a, b, r):
    """Make `via r` bob's only candidate in alice's own peer list, and return that record. dial_record() reads the
    record again from a.peers before its relay step, so a candidate in the test's own copy is lost once bob is listed
    there. The registry serves it with every answer, so a later poll doesn't replace it either."""
    via = [{"kind": "via", "instance_id": r.iid, "mesh_id": MESH}]
    reg.view = lambda viewer, rec: (dict(rec, candidates=via) if (viewer, rec["instance_id"]) == (a.iid, b.iid)
                                    else rec)
    a.poll_peers(wait=0)
    assert wait_for(lambda: (a.peers.get(b.iid) or {}).get("candidates") == via, timeout=30), a.peers.get(b.iid)
    return a.peers[b.iid]


def spy_open_via(m):
    """Every open_via of `m`, as (peer, relay, tls)."""
    opened, real = [], m.open_via

    def spy(rec, relay_iid, tls=False):
        opened.append((rec["instance_id"], relay_iid, tls))
        return real(rec, relay_iid, tls=tls)
    m.open_via = spy
    return opened


def spy_forward(r):
    seen = []
    real = r._relay_forward

    def spy(link, fr, vs, rr):
        seen.append((vs, link.peer, json.loads(json.dumps(fr))))
        return real(link, fr, vs, rr)
    r._relay_forward = spy
    return seen


def tls_record_types(stream):
    """The content types of the TLS records these bytes parse as from the start (20..23, legacy version 3.x, a
    length each); None when they don't."""
    i, got = 0, set()
    while i + 5 <= len(stream):
        if stream[i] not in (0x14, 0x15, 0x16, 0x17) or stream[i + 1] != 3:
            return None
        got.add(stream[i])
        i += 5 + int.from_bytes(stream[i + 3:i + 5], "big")
    return got or None


def via_threads(vs_list):
    return [t for t in threading.enumerate() if t.name.startswith("a4sx-via-tls") and any(v[:8] in t.name for v in vs_list)]


def test_2223_e2e_via_carries_messages_and_the_member_sees_only_ciphertext(nodes, reg):
    r = nodes("relay", relay=True)
    seen = spy_forward(r)
    a, b = e2e_pair(nodes)                                      # neither started with --mesh-via
    assert link_between(a, r) and link_between(b, r)
    assert wait_for(lambda: any(c["kind"] == "via" and c["instance_id"] == r.iid for c in rec_of(reg, b)["candidates"]),
                    timeout=15)
    # Wait for both sides to settle on the surviving link (no concurrent duplicate dial still in flight
    # that could replace `link` mid-send and drop `e-1`, #2287).
    link = wait_for(
        lambda: (a.direct.get(b.iid)
                 if b.iid in a.direct and a.iid in b.direct
                 and b.iid not in a.dialing and a.iid not in b.dialing
                 else None),
        timeout=20,
    )
    assert link is not None, (a.host.events[-15:], b.host.events[-15:])
    assert a.path_of(b.iid) == "via" and b.path_of(a.iid) == "via"
    assert isinstance(link, ipc.MeshLink) and not link.via and link.peer_spki
    assert not a.vias and not b.vias                            # no plaintext session at all
    secret = "SECRET-body-2223-" + os.urandom(6).hex()
    assert link.send({"v": 1, "op": "msg", "msg_id": "e-1", "body": secret})
    assert b.host.wait_for(lambda: [f for p, f in b.host.frames if p == a.iid and f.get("msg_id") == "e-1"]), (
        a.host.events[-15:], b.host.events[-15:], r.host.events[-15:])
    back = b.direct[a.iid]
    assert back.send({"v": 1, "op": "msg", "msg_id": "e-2", "body": secret + "-back"})
    assert a.host.wait_for(lambda: [f for p, f in a.host.frames if p == b.iid and f.get("msg_id") == "e-2"]), (
        a.host.events[-15:], b.host.events[-15:], r.host.events[-15:])
    assert not r.host.frames                                    # the member hands nothing to its own harness
    assert seen and not any(secret in json.dumps(fr) for _vs, _p, fr in seen)
    assert {fr["t"] for _vs, _p, fr in seen} <= {"vbytes", "via-accept", "via-close"}
    streams = {}
    for vs, peer, fr in seen:
        if fr["t"] == "vbytes":
            streams.setdefault((vs, peer), bytearray()).extend(ipc.mesh_b64u_decode(fr["b"]))
            assert len(ipc.mesh_b64u_decode(fr["b"])) <= ipc.MESH_VIA_TLS_CHUNK
    types = {k: tls_record_types(bytes(v)) for k, v in streams.items()}
    assert streams and all(types.values()), types
    vs_live = [vs for vs, pipe in a.via_pipes.items() if pipe.peer == b.iid]
    assert vs_live and vs_live[0] in b.via_pipes and r.relays[vs_live[0]]["tls"] is True
    up, down = streams.get((vs_live[0], a.iid)), streams.get((vs_live[0], b.iid))
    assert up and up[0] == 0x16 and down and down[0] == 0x16   # ClientHello / ServerHello first
    assert 0x17 in types[(vs_live[0], a.iid)] and 0x17 in types[(vs_live[0], b.iid)]   # then application data
    # a plaintext via frame on a tls relay session: the member drops the session, it doesn't forward it
    a.direct[r.iid].send_t({"t": "vmsg", "vs": vs_live[0], "ctr": 1, "ts": 0, "msg": {}, "sig": "A" * 86})
    assert wait_for(lambda: vs_live[0] not in r.relays and vs_live[0] not in a.via_pipes, timeout=10)


def test_2223_e2e_via_is_pinned_to_the_records_key(nodes, reg):
    r = nodes("relay", relay=True)
    a, b = e2e_pair(nodes, dial_each_other=False)
    assert link_between(a, r) and link_between(b, r)
    assert wait_for(lambda: r.iid in a.peers and a.peers[r.iid].get("relay_for_mesh") is True, timeout=15)
    rec = dict(rec_of(reg, b), pop_spki_s256=a.ident.s256)     # a record whose key isn't bob's
    assert a.open_via(rec, r.iid, tls=True) is None
    assert any(e.get("code") == "pin_mismatch" and e.get("reach") == "via" for e in a.host.ev("dial_failed"))
    assert b.iid not in a.direct and a.iid not in b.direct and not a.vias and not b.vias
    assert wait_for(lambda: not a.via_pipes and not b.via_pipes and not r.relays, timeout=10)
    good = rec_of(reg, b)
    assert a.open_via(good, r.iid, tls=True) is not None       # the right key: a link
    assert a.path_of(b.iid) == "via"


def test_2223_e2e_via_close_and_a_member_link_drop_leave_nothing_behind(nodes, reg):
    r = nodes("relay", relay=True)
    a, b = e2e_pair(nodes, dial_each_other=False)
    assert link_between(a, r) and link_between(b, r)
    assert wait_for(lambda: r.iid in a.peers and a.peers[r.iid].get("relay_for_mesh") is True, timeout=15)
    rec = rec_of(reg, b)
    # 1. via-close from one end
    assert a.open_via(rec, r.iid, tls=True) is not None and link_between(a, b)
    vs1 = list(a.via_pipes)
    assert len(vs1) == 1 and via_threads(vs1)
    a.via_pipes[vs1[0]].close("leaving")
    assert wait_for(lambda: not a.via_pipes and not b.via_pipes and not r.relays, timeout=10)
    assert wait_for(lambda: b.iid not in a.direct and a.iid not in b.direct, timeout=10)
    assert wait_for(lambda: not via_threads(vs1), timeout=10)
    assert link_between(a, r) and link_between(b, r)          # the member links stay
    # 2. the member's link to bob drops
    assert a.open_via(rec, r.iid, tls=True) is not None and link_between(a, b)
    vs2 = list(a.via_pipes)
    assert len(vs2) == 1 and vs2 != vs1
    b.host.mesh_wants = lambda aid: False                       # bob doesn't come back meanwhile
    a.host.mesh_wants = lambda aid: False
    r.direct[b.iid].close("leaving")
    assert wait_for(lambda: not a.via_pipes and not b.via_pipes and not r.relays, timeout=10)
    assert wait_for(lambda: b.iid not in a.direct and a.iid not in b.direct, timeout=10)
    assert wait_for(lambda: not via_threads(vs2), timeout=10)


def test_2223_a_failed_e2e_handshake_leaves_nothing_behind(nodes, reg):
    """bob's TLS server refuses alice (the member named another instance than the one that dials): no link, no pipe,
    no relay entry, no thread."""
    r = nodes("relay", relay=True)
    a, b = e2e_pair(nodes, dial_each_other=False)
    assert link_between(a, r) and link_between(b, r)
    assert wait_for(lambda: r.iid in a.peers and a.peers[r.iid].get("relay_for_mesh") is True, timeout=15)
    real = b._serve_tls
    b._serve_tls = lambda raw, **kw: real(raw, **dict(kw, expect=(MESH, "ins_" + "5" * 32)))
    assert a.open_via(rec_of(reg, b), r.iid, tls=True) is None
    assert wait_for(lambda: any(e.get("code") == "pin_mismatch" for e in b.host.ev("mesh_handshake_refused")), timeout=10)
    assert wait_for(lambda: not a.via_pipes and not b.via_pipes and not r.relays, timeout=10)
    assert b.iid not in a.direct and a.iid not in b.direct
    assert wait_for(lambda: not [t for t in threading.enumerate() if t.name.startswith("a4sx-via-tls")], timeout=10)


@pytest.mark.parametrize("bob_via", [False, True])
def test_2223_a_member_that_doesnt_know_tls_never_gets_plaintext(nodes, reg, bob_via):
    """An old member (no `tls` in its offer): a bob without --mesh-via refuses the plain offer; one with it sends a
    challenge, which alice's tls open refuses. Either way: no session, nothing plaintext, alice fails over."""
    r = nodes("relay", relay=True)
    real_open = r._relay_open
    r._relay_open = lambda l1, fr, vs: real_open(l1, {k: v for k, v in fr.items() if k != "tls"}, vs)
    seen = spy_forward(r)
    a, b = e2e_pair(nodes, dial_each_other=False, **({"via": True} if bob_via else {}))
    if bob_via:
        a.via_ok = False                                         # only bob opted in
    assert link_between(a, r) and link_between(b, r)
    assert wait_for(lambda: r.iid in a.peers and a.peers[r.iid].get("relay_for_mesh") is True, timeout=15)
    rec = only_via(reg, a, b, r)
    opened = spy_open_via(a)
    assert a.dial_record(rec) is None
    assert opened == [(b.iid, r.iid, True)]                      # the one attempt through the member was really made
    assert any(e.get("tls") and e.get("code") == "via_refused" for e in a.host.ev("via_failed"))
    assert not a.vias and not b.vias and b.iid not in a.direct and not a.via_pipes and not b.via_pipes
    assert not [fr for _vs, _p, fr in seen if fr["t"] in ("via-hello", "vmsg", "vbytes")]
    assert wait_for(lambda: not r.relays and not b.via_resp, timeout=10)


def test_2223_an_old_plain_offer_to_a_cell_without_via_ok_is_refused(nodes, reg):
    a, b = nodes("alice"), nodes("bob")                         # a relaying member sends bob a plain offer
    assert link_between(a, b)
    b.peers[a.iid] = dict(b.peers.get(a.iid, {}), relay_for_mesh=True)
    vs = ipc.mesh_b64u(os.urandom(16))
    a.direct[b.iid].send_t({"t": "via-offer", "vs": vs, "from_mesh": MESH, "from_instance": "ins_" + "7" * 32,
                            "relay": a.iid})
    assert wait_for(lambda: b.host.ev("via_refused_not_opted_in"))
    assert not b.via_resp and not b.via_pipes


def test_2223_a_plain_relay_forwards_no_vbytes(nodes):
    a, b, r, sess = via_trio(nodes)                              # a plaintext (opted-in) session
    b_sess = b.vias[a.iid]
    assert b_sess.vs == sess.vs
    assert r.relays[sess.vs]["tls"] is False
    a.direct[r.iid].send_t({"t": "vbytes", "vs": sess.vs, "b": ipc.mesh_b64u(b"\x17\x03\x03\x00\x01x")})
    assert wait_for(lambda: sess.vs not in r.relays), (list(r.relays), r.host.events[-15:])  # dropped, not forwarded
    # Check that `b_sess` itself is gone (a's background dialer may open a fresh session before we poll, #2287).
    assert wait_for(lambda: b.vias.get(a.iid) is not b_sess), (b.vias.get(a.iid), b.host.events[-15:])



class FakeLink:
    """A stand-in link for the deterministic #2223 review tests (no socket, no I/O thread)."""
    mesh_link, via, kind = True, False, "tls"

    def __init__(self, peer, path="direct", opened_by=None, mesh=MESH):
        self.peer, self.path, self.opened_by = peer, path, opened_by or peer
        self.info = {"aud": mesh, "sub": peer, "aid": "aid-" + peer[-6:], "exp": time.time() + 600}
        self.entry = {"aid": self.info["aid"], "name": None}
        self.alive, self.closed, self.sent = True, None, []
        self.via_opens = ipc.Bucket(ipc.MESH_VIA_OPEN_PER_MIN, ipc.MESH_VIA_OPEN_PER_MIN)
        self.via_bytes = ipc.Bucket(ipc.MESH_VIA_TLS_LINK_BURST, ipc.MESH_VIA_TLS_LINK_BPS * 60)

    def start(self, reader=None):
        pass

    def close(self, code=None):
        self.closed, self.alive = code or "leaving", False

    def send_t(self, fr):
        self.sent.append(fr)
        return self.alive


def test_2223_review_link_up_a_direct_link_replaces_a_via_link_and_not_the_other_way(nodes):
    m = nodes("solo", start=False)
    peer = "ins_" + "6" * 32
    via = FakeLink(peer, path="via", opened_by="ins_" + "0" * 32)          # the lower opener, but through a member
    m.direct[peer] = via
    direct = FakeLink(peer, path="direct", opened_by="ins_" + "f" * 32)
    assert m._link_up(direct) is True
    assert m.direct[peer] is direct and via.closed == "leaving" and direct.closed is None
    late = FakeLink(peer, path="via", opened_by="ins_" + "0" * 32)         # a via link while a direct one is up
    assert m._link_up(late) is False
    assert m.direct[peer] is direct and late.closed == "leaving"
    assert any(e.get("reason") == "duplicate" and e.get("peer") == peer for e in m.host.ev("link_refused"))
    del m.direct[peer]


def test_2223_review_an_inner_via_link_is_no_relay_link_target_or_candidate(nodes):
    r = nodes("relay", relay=True, start=False)
    r.gate = lambda link: None                                  # only the one-hop rule decides here
    target = FakeLink("ins_" + "3" * 32)
    inner = FakeLink("ins_" + "4" * 32, path="via")
    r.direct[target.peer], r.direct[inner.peer] = target, inner
    vs1, vs2 = ipc.mesh_b64u(os.urandom(16)), ipc.mesh_b64u(os.urandom(16))
    r._relay_open(inner, {"t": "via-open", "vs": vs1, "to_mesh": MESH, "to_instance": target.peer, "tls": True}, vs1)
    assert inner.sent[-1] == {"t": "via-close", "vs": vs1, "code": "via_refused"} and not target.sent
    opener = FakeLink("ins_" + "5" * 32)
    r._relay_open(opener, {"t": "via-open", "vs": vs2, "to_mesh": MESH, "to_instance": inner.peer, "tls": True}, vs2)
    assert opener.sent[-1] == {"t": "via-close", "vs": vs2, "code": "via_refused"} and not inner.sent[:-1]
    assert not r.relays
    # candidates: a relaying member we reach through another member is never offered as `via`
    for l in (target, inner):
        r.peers[l.peer] = {"instance_id": l.peer, "relay_for_mesh": True, "aid": l.info["aid"]}
    got = [c["instance_id"] for c in r.candidates(r.seq, sign=False) if c["kind"] == "via"]
    assert target.peer in got and inner.peer not in got
    for l in (target, inner):
        del r.direct[l.peer], r.peers[l.peer]


@pytest.mark.parametrize("cap", ["session", "member"])
def test_2223_review_a_burst_over_the_members_byte_caps_ends_the_session(nodes, reg, monkeypatch, cap):
    if cap == "session":
        monkeypatch.setattr(ipc, "MESH_VIA_TLS_BURST", 64 << 10)
        monkeypatch.setattr(ipc, "MESH_VIA_TLS_BPS", 1024)
    else:                                                       # before the member links exist: their buckets
        monkeypatch.setattr(ipc, "MESH_VIA_TLS_LINK_BURST", 64 << 10)
        monkeypatch.setattr(ipc, "MESH_VIA_TLS_LINK_BPS", 1024)
    r = nodes("relay", relay=True)
    a, b = e2e_pair(nodes, dial_each_other=False)
    assert link_between(a, r) and link_between(b, r)
    assert wait_for(lambda: r.iid in a.peers and a.peers[r.iid].get("relay_for_mesh") is True, timeout=15)
    link = a.open_via(rec_of(reg, b), r.iid, tls=True)
    assert link is not None
    assert link.send({"v": 1, "op": "msg", "msg_id": "big", "body": "x" * (200 << 10)})
    assert wait_for(lambda: r.host.ev("via_relay_overflow"), timeout=10)
    assert wait_for(lambda: not r.relays and not a.via_pipes and not b.via_pipes, timeout=10)
    assert wait_for(lambda: b.iid not in a.direct, timeout=10)
    assert not [f for p, f in b.host.frames if f.get("msg_id") == "big"]
    if cap == "member":   # #2223 review: charged to the sender (alice's link), never to bob's
        assert r.direct[a.iid].via_bytes.tokens < 32 << 10 and r.direct[b.iid].via_bytes.tokens > 32 << 10


def test_2223_review_an_endpoint_buffer_overflow_ends_the_session(nodes, reg, monkeypatch):
    r = nodes("relay", relay=True)
    a, b = e2e_pair(nodes, dial_each_other=False)
    assert link_between(a, r) and link_between(b, r)
    assert wait_for(lambda: r.iid in a.peers and a.peers[r.iid].get("relay_for_mesh") is True, timeout=15)
    assert a.open_via(rec_of(reg, b), r.iid, tls=True) is not None
    (vs, pipe), = b.via_pipes.items()
    monkeypatch.setattr(ipc, "MESH_VIA_TLS_INBUF", 10)
    pipe.feed(b"x" * 11)
    assert b.host.ev("via_tls_overflow")
    assert wait_for(lambda: not b.via_pipes and not a.via_pipes and not r.relays, timeout=10)
    assert wait_for(lambda: b.iid not in a.direct and a.iid not in b.direct, timeout=10)


def test_2223_review_a_member_that_forges_the_accept_and_answers_tls_itself_fails_the_pin(nodes, reg):
    """P2 answers alice's tls via-open itself (a forged via-accept, its own TLS server): alice's pin to bob's key
    fails right after the handshake, and not one byte of application data (her hello, her token) reaches P2."""
    r = nodes("relay", relay=True)
    a, b = e2e_pair(nodes, dial_each_other=False)
    assert link_between(a, r) and link_between(b, r)
    assert wait_for(lambda: r.iid in a.peers and a.peers[r.iid].get("relay_for_mesh") is True, timeout=15)
    got = {}

    def forged(l1, fr, vs):
        x, y = socket.socketpair()
        assert r._via_pipe_up(ipc.ViaPipe(r, l1, vs, l1.peer, x)) is not None
        l1.send_t({"t": "via-accept", "vs": vs, "tls": True})

        def serve():
            data = b""   # outside the try: what was read before an EOF/reset still counts (#2653 review)
            try:
                y.settimeout(5)
                t = r.server_ctx.wrap_socket(y, server_side=True)
                got["handshake"] = True
                while True:
                    d = t.recv(65536)
                    if not d:
                        break
                    data += d
            except (OSError, ssl.SSLError) as e:
                got["err"] = e.__class__.__name__
            got["data"] = data
        threading.Thread(target=serve, daemon=True).start()
    r._relay_open = forged
    assert a.open_via(rec_of(reg, b), r.iid, tls=True) is None
    assert any(e.get("code") == "pin_mismatch" and e.get("reach") == "via" for e in a.host.ev("dial_failed"))
    assert wait_for(lambda: "data" in got, timeout=10)
    # nothing of alice's reaches P2. Whether P2's side of the handshake completes is a race: alice checks the pin as
    # soon as her side is done and closes, so P2's wrap_socket may end in SSLEOFError instead (2/5 runs on develop).
    # Either way no application data arrived, which is what the pin protects.
    assert got["data"] == b""
    assert got.get("handshake") or got.get("err") in ("SSLEOFError", "ConnectionResetError", "BrokenPipeError",
                                                      "SSLZeroReturnError")
    assert b.iid not in a.direct and not a.via_pipes
    assert wait_for(lambda: not r.via_pipes, timeout=10)


def test_2223_review_doomed_tls_offers_are_refused_before_any_accept(nodes, reg):
    r = nodes("relay", relay=True)
    a, b = nodes("alice"), nodes("bob")                         # alice and bob link directly
    assert link_between(a, b) and link_between(b, r)
    l2 = b.direct[r.iid]
    sent = []
    real_send = l2.send_t
    l2.send_t = lambda fr: (sent.append(fr), real_send(fr))[1]
    stranger = "ins_" + "8" * 32
    unwanted = "ins_" + "9" * 32
    b.peers[unwanted] = dict(b.peers[a.iid], instance_id=unwanted, aid="unwanted-aid")
    b.host.mesh_wants = lambda aid, real=b.host.mesh_wants: aid != "unwanted-aid" and real(aid)
    for fi in (a.iid, stranger, unwanted):                      # a live direct link / no record / not wanted
        vs = ipc.mesh_b64u(os.urandom(16))
        b._resp_offer_tls(l2, vs, MESH, fi)
        assert sent[-1] == {"t": "via-close", "vs": vs, "code": "via_refused"}
    b.peers.pop(unwanted, None)
    assert len(b.host.ev("via_tls_declined")) == 3
    assert not [fr for fr in sent if fr["t"] == "via-accept"]
    assert not b.via_pipes and not b.via_tls_wait
    assert not [t for t in threading.enumerate() if t.name.startswith("a4sx-via-tls-srv")]


def test_2223_review_a_flow_check_that_raises_reserves_no_slot(nodes):
    r = nodes("relay", relay=True)
    b, a = nodes("bob"), nodes("alice", listen=False)
    assert link_between(b, r) and wait_for(lambda: a.iid in b.peers, timeout=15)

    def boom(aid):
        raise RuntimeError("flows unreadable")
    b.host.mesh_wants = boom
    with pytest.raises(RuntimeError):
        b._resp_offer_tls(b.direct[r.iid], ipc.mesh_b64u(os.urandom(16)), MESH, a.iid)
    assert not b.via_tls_wait and not b.via_pipes


def test_2223_review_a_pipe_whose_thread_never_ran_still_shuts_its_end(nodes):
    m = nodes("solo", start=False)
    x, y = socket.socketpair()
    pipe = ipc.ViaPipe(m, FakeLink("ins_" + "2" * 32), ipc.mesh_b64u(os.urandom(16)), "ins_" + "3" * 32, x)
    pipe.close(send=False)                                      # e.g. open_via gave up before the accept came
    assert x.fileno() == -1 and pipe.wake_w is None and not pipe.start()
    x2, y2 = socket.socketpair()
    pipe2 = ipc.ViaPipe(m, FakeLink("ins_" + "2" * 32), ipc.mesh_b64u(os.urandom(16)), "ins_" + "3" * 32, x2)

    def no_thread():
        raise RuntimeError("can't start new thread")
    pipe2.thread.start = no_thread
    assert not pipe2.start() and x2.fileno() == -1 and pipe2.wake_w is None
    for s_ in (y, y2):
        s_.close()


# ---- keepalive, reconnect, refresh (§8.6) ---------------------------------------------------------------------
def test_keepalive_timeout_then_reconnect(nodes):
    a, b = nodes("alice", timing={"ping_s": 0.4}), nodes("bob", timing={"ping_s": 0.4})
    first = link_between(a, b)
    assert first
    orig = b.on_link_frame

    def deaf(link, fr):                         # bob stops answering pings
        if fr["t"] != "ping":
            orig(link, fr)
    b.on_link_frame = deaf
    assert wait_for(lambda: any(e["code"] == "keepalive_timeout" for e in a.host.ev("mesh_link_down")), timeout=10), \
        a.host.events[-10:]
    b.on_link_frame = orig
    again = wait_for(lambda: (a.direct.get(b.iid) if a.direct.get(b.iid) not in (None, first) else None), timeout=15)
    assert again is not None and again.alive
    assert any(k == f"{b.iid}:keepalive_timeout" for k, _t in a.host.local)


def test_in_band_token_refresh(nodes):
    a = nodes("alice", timing={"token_refresh_s": 1.0})
    b = nodes("bob")
    assert link_between(a, b)
    old = b.direct[a.iid].info["_token"]
    assert wait_for(lambda: [e for e in b.host.ev("mesh_token_refreshed") if e["peer"] == a.iid], timeout=10)
    assert b.direct[a.iid].info["_token"] != old and b.direct[a.iid].alive


def test_a_peer_token_that_is_not_refreshed_closes_the_link(nodes):
    a, b = nodes("alice"), nodes("bob")
    la = link_between(a, b)
    la.info = dict(la.info, exp=int(time.time()) - 1)
    assert wait_for(lambda: any(e["code"] == "token_expired" for e in a.host.ev("mesh_link_down")))


def test_gate_refusal_answers_with_a_notice(nodes):
    a, b = nodes("alice"), nodes("bob")
    assert link_between(a, b)
    b.own_ok = lambda: "revocation_stale"
    try:
        b.deliver_in(b.direct[a.iid], {"v": 1, "op": "msg", "msg_id": "g-1"})
    finally:
        del b.own_ok
    assert wait_for(lambda: (b.iid, "gate_refused", "g-1") in a.host.notices)
    assert not [1 for _p, f in b.host.frames if f.get("msg_id") == "g-1"]


def test_missing_peer_routes_are_a_clear_error(tmp_path, nodes, capsys):
    r404 = FakeRegistry(peers_route=False)
    try:
        a = nodes("alice", registry=r404)
        assert wait_for(lambda: a.host.ev("mesh_peers_unavailable"))
        err = capsys.readouterr().err
        assert "does not serve mesh peer records yet (404 on /meshes/" in err and "Local peers keep working" in err
        assert a.own_ok() is None                             # the rest of mesh mode is up
    finally:
        r404.close()


# ---- the dial filter (§8.1) ---------------------------------------------------------------------------------
@pytest.mark.parametrize("addr,port", [
    ("127.0.0.1", 7443), ("::1", 7443), ("10.0.0.5", 7443), ("192.168.1.5", 7443), ("100.64.0.1", 7443),
    ("169.254.169.254", 7443), ("fd00:ec2::254", 7443), ("fe80::1", 7443), ("224.0.0.1", 7443), ("ff02::1", 7443),
    ("0.0.0.0", 7443), ("::", 7443), ("::ffff:127.0.0.1", 7443), ("::ffff:10.0.0.1", 7443), ("64:ff9b::7f00:1", 7443),
    ("64:ff9b::a9fe:a9fe", 7443), ("2002:7f00:1::1", 7443), ("2002:a9fe:a9fe::1", 7443), ("2001:0:4136:e378::1", 7443),
    ("2001:db8::1", 7443), ("2002:808:808::1", 7443), ("192.0.2.1", 7443), ("198.51.100.9", 7443), ("8.8.8.8", 80), ("8.8.8.8", 1023),
    ("3fff::1", 7443), ("::ffff:8.8.8.8", 7443), ("192.88.99.1", 7443), ("4000::1", 7443), ("2001:20::1", 7443),
    ("8.8.8.8", 65536), ("example.com", 7443), ("8.8.8.8 ", 7443), ("fe80::1%eth0", 7443)])
def test_dial_filter_refuses(addr, port):
    assert ipc.mesh_dialable(addr, port) is False


@pytest.mark.parametrize("addr", ["8.8.8.8", "2606:4700:4700::1111", "64:ff9b::808:808"])
def test_dial_filter_admits_global_addresses(addr):
    assert ipc.mesh_dialable(addr, 7443) is True


def test_the_address_is_dialled_as_it_was_read(nodes, reg, monkeypatch):
    """The checked address, never its text: another reader could take the same text for another address."""
    a, b, dialled = nodes("alice"), nodes("bob", wants=False), []

    def connect(to, *_a, **_kw):
        dialled.append(to)
        raise OSError("no network here")
    rec = rec_of(reg, a)
    with monkeypatch.context() as mp:
        mp.setattr(ipc.socket, "create_connection", connect)
        assert b.dial_tls(rec, "2606:4700:4700:0:0:0:0:1111", 7443) is None
    assert ("2606:4700:4700::1111", 7443) in dialled and not [t for t in dialled if t[0].startswith("2606") and ":0:" in t[0]]


def test_loopback_needs_the_test_switch_and_dial_counts_against_the_budget(nodes, reg):
    a = nodes("alice")
    b = nodes("bob", wants=False)
    b.allow_loopback = False
    port = a.listen_sock.getsockname()[1]
    assert b.dial_tls(rec_of(reg, a), "127.0.0.1", port) is None
    assert any(e["reason"] == "filter" for e in b.host.ev("dial_refused"))
    budget = ipc.MeshDialBudget()
    assert all(budget.take("198.51.100.9", 7443) for _ in range(6)) and not budget.take("198.51.100.9", 7443)
    assert budget.take("198.51.100.10", 7443)
    total = ipc.MeshDialBudget()
    assert sum(total.take(f"203.0.113.{i}", 7443) for i in range(70)) == 60


def test_site_candidates_follow_the_spec_vectors():
    own = [("eth0", ipaddress.ip_address("fd12:3456:789a:1::5"), ipaddress.ip_network("fd12:3456:789a:1::/64"))]
    other_lan = [("eth0", ipaddress.ip_address("fd12:3456:789a:2::5"), ipaddress.ip_network("fd12:3456:789a:2::/64"))]
    assert ipc.mesh_site_source("fd12:3456:789a:1::10", 7443, own) == ipaddress.ip_address("fd12:3456:789a:1::5")
    assert ipc.mesh_site_source("fd12:3456:789a:1::10", 7443, other_lan) is None      # café: not our /64
    for addr, port in (("fd00:ec2::254", 7443), ("fe80::1", 7443), ("fd12:3456:789a:1::10", 80),
                       ("8.8.8.8", 7443), ("127.0.0.1", 7443)):
        assert ipc.mesh_site_addr_ok(addr, port) is False
    v4 = [("eth0", ipaddress.ip_address("10.1.2.3"), ipaddress.ip_network("10.1.0.0/20"))]
    assert ipc.mesh_site_source("10.1.9.9", 7443, v4) and ipc.mesh_site_source("10.2.0.1", 7443, v4) is None
    # §8.1 the signed input of the first row
    assert ipc.mesh_site_sig_input("msh_…01", "ins_…02", "fd12:3456:789a:1::10", 7443, 42).decode() == \
        "a4sx-mesh-site/1\nmsh_…01\nins_…02\nfd12:3456:789a:1::10\n7443\n42"


def test_container_bridges_never_count_as_a_site():
    for name in ("docker0", "br-1a2b", "veth12ab", "virbr0", "cni0", "podman1", "lo"):
        assert ipc._if_excluded(name)
    assert not ipc._if_excluded("docker0", allowed=("docker0",))
    names = {n for n, _o, _net in ipc.mesh_own_prefixes()}
    assert not any(n.startswith(ipc.MESH_SITE_EXCLUDED) or n == "lo" for n in names)


# ---- units ------------------------------------------------------------------------------------------------------
def test_the_verifier_is_a_verbatim_copy_of_the_cli_block():
    def block(text):
        return text[text.index("# === MESH VERIFIER BEGIN ==="):text.index("# === MESH VERIFIER END ===")]
    assert block(PROXY.read_text()) == block((ROOT / "cli" / "amdx.py").read_text())


def test_ed25519_rfc8032_vector_and_openssl_round_trip(tmp_path):
    pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b4"
                        "6bd25bf5f0595bbe24655141438e7a100b")
    assert ipc.ed25519_verify(pub, b"", sig)
    assert not ipc.ed25519_verify(pub, b"x", sig) and not ipc.ed25519_verify(pub, b"", sig[:63] + b"\0")
    ident = ipc.MeshIdentity(ipc.mesh_key_dir(str(tmp_path / "k"), "alice", MESH))
    s = ident.sign(b"payload")
    assert ipc.ed25519_verify_spki(ident.spki, b"payload", s) and not ipc.ed25519_verify_spki(ident.spki, b"other", s)
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    load_der_public_key(ident.spki).verify(s, b"payload")              # the reference implementation agrees
    again = ipc.MeshIdentity(ident.dir)                                # reloaded, not re-created
    assert again.spki == ident.spki and again.aid == ident.aid == ipc.mesh_aid_from_spki(ident.spki)


def test_instance_certificate_has_exactly_the_registered_shape(tmp_path):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    ident = ipc.MeshIdentity(ipc.mesh_key_dir(str(tmp_path / "k"), "alice", MESH))
    c = x509.load_der_x509_certificate(ident.cert_der)
    want = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a4sx-mesh")])
    assert c.subject == want and c.issuer == want and c.version == x509.Version.v3
    assert sorted(e.oid._name for e in c.extensions) == ["basicConstraints", "keyUsage"]
    assert c.serial_number.bit_length() > 64
    days = (c.not_valid_after_utc - c.not_valid_before_utc).days
    assert 7300 <= days <= 7306 and ipc.cert_spki(ident.cert_der) == ident.spki and len(ident.cert_der) <= 1024
    for p in pathlib.Path(ident.dir).iterdir():
        assert p.stat().st_mode & 0o077 == 0
    assert oct(pathlib.Path(ident.dir).stat().st_mode & 0o777) == "0o700"


def test_pop_header_shape(tmp_path):
    ident = ipc.MeshIdentity(ipc.mesh_key_dir(str(tmp_path / "k"), "alice", MESH))
    h = ipc.mesh_pop_header(ident, "ins_" + "1" * 32, "GET", "/meshes/x/peers?wait=25", b"")
    v, iid, ts, nonce, sig = h.split(".")
    assert v == "v1" and iid == "ins_" + "1" * 32 and abs(int(ts) - time.time()) < 5 and len(nonce) == 22
    msg = ipc.mesh_pop_input("GET", "/meshes/x/peers?wait=25", int(ts), nonce, b"")
    assert ipc.ed25519_verify_spki(ident.spki, msg, ipc.mesh_b64u_decode(sig))


def test_registry_origin_rules():
    for bad in ("http://registry.example", "https://u:p@registry.example", "https://registry.example/x",
                "ftp://registry.example", "https://registry.example?a=1", ""):
        with pytest.raises(ipc.MeshError):
            ipc.MeshRegistry(bad)
    assert ipc.MeshRegistry("https://Registry.Example").issuer == "https://registry.example"
    assert ipc.MeshRegistry("http://127.0.0.1:9").origin == "http://127.0.0.1:9"


def test_key_fd_must_be_a_private_file(tmp_path):
    p = tmp_path / "k.key"
    p.write_text("a4sx_lib_" + "z" * 30 + "\n")
    os.chmod(p, 0o644)
    with pytest.raises(ipc.MeshError):
        ipc.mesh_read_key_fd(os.open(p, os.O_RDONLY))
    os.chmod(p, 0o600)
    fd = os.open(p, os.O_RDONLY)
    key, path = ipc.mesh_read_key_fd(fd)
    assert key == "a4sx_lib_" + "z" * 30 and path == str(p)
    with pytest.raises(OSError):
        os.fstat(fd)                                                   # closed after the one read


def test_settings_layer_check(tmp_path):
    root, kf = tmp_path / "keys", tmp_path / "keys" / "mesh-join.key"
    cfgh = tmp_path / "xdg-config"
    good = {"sandbox": {"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False,
                        "filesystem": {"denyRead": [str(root), str(cfgh / "a4sx" / "session"), str(cfgh / "a4sx" / "apikey"),
                                                    str(cfgh / "agent-mdx")]}}}
    p = tmp_path / "s.json"
    p.write_text(json.dumps(good))
    assert ipc.mesh_settings_problems(str(p), str(root), str(kf)) == []
    for mutate in (lambda s: s["sandbox"].update(allowUnsandboxedCommands=True),
                   lambda s: s["sandbox"].update(failIfUnavailable=False),
                   lambda s: s["sandbox"]["filesystem"]["denyRead"].remove(str(root)),
                   lambda s: s.update(enableAllProjectMcpServers=True)):
        s = json.loads(json.dumps(good))
        mutate(s)
        p.write_text(json.dumps(s))
        assert ipc.mesh_settings_problems(str(p), str(root), str(kf)), s
    assert ipc.mesh_settings_problems(str(tmp_path / "missing.json"), str(root), None)


def test_nondumpable_is_set():
    out = subprocess.run([sys.executable, "-c", (
        "import importlib.util, ctypes;"
        f"s = importlib.util.spec_from_file_location('p', {str(PROXY)!r}); m = importlib.util.module_from_spec(s);"
        "s.loader.exec_module(m); assert m.mesh_set_nondumpable();"
        "print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))")], capture_output=True, text=True, timeout=30)
    assert out.stdout.strip() == "0", out.stderr


def test_mesh_capabilities_answers_the_launcher():
    r = subprocess.run([sys.executable, str(PROXY), "mesh-capabilities"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and ipc.MESH_PROTO in json.loads(r.stdout)["mesh"]


def test_wildcard_flows_never_reach_mesh_peers(short_tmp):
    q = make_proxy(short_tmp, "erin", flows=[])
    q.flows = ipc.FlowSource(q, static=[{"from_aid": q.aid, "to_aid": "*", "direction": "both"}])
    assert q.want_link("I" + "C" * 43)                 # an island agent: the wildcard matches
    q.mesh_aids.add("I" + "C" * 43)
    assert not q.want_link("I" + "C" * 43)             # a mesh peer: a flow must name its mesh aid
    q.flows = ipc.FlowSource(q, static=[{"from_aid": q.aid, "to_aid": "I" + "C" * 43, "direction": "both"}])
    assert q.want_link("I" + "C" * 43)


# ---- the real proxy ----------------------------------------------------------------------------------------------
def make_proxy(tmp_path, name, flows, **extra):
    d = tmp_path / f"px-{name}"     # tmp_path: a short dir (socket paths are limited to 107 bytes)
    for sub in ("cfg", "run", "state"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    aid = ipc.ensure_identity(str(d / "state" / "identity.json"), name, None)["aid"]
    (d / "cfg" / ipc.OVERLAY_MARKER).write_text(aid)
    (d / "run" / ipc.HRUN_MARKER).write_text("")
    conf = {"proxy_id": f"p-{name}", "agent": name, "state_dir": str(d / "state"), "config_dir": str(d / "cfg"),
            "runtime_dir": str(d / "run"), "flows": flows, "link_listen": str(d / "l.sock"), "links": [], **extra}
    return ipc.Proxy(conf)


def test_mesh_links_carry_announcements_and_messages_between_real_proxies(short_tmp, reg):
    tmp_path = short_tmp
    ids = {n: ipc.MeshIdentity(ipc.mesh_key_dir(str(tmp_path / "keys"), n, MESH)) for n in ("alice", "bob")}
    pa, pb = None, None
    local = {}
    for n in ("alice", "bob"):
        d = tmp_path / f"px-{n}" / "state"
        d.mkdir(parents=True, exist_ok=True)
        local[n] = ipc.ensure_identity(str(d / "identity.json"), n, None)["aid"]
    pa = make_proxy(tmp_path, "alice", [{"from_aid": local["alice"], "to_aid": ids["bob"].aid, "direction": "both"}])
    pb = make_proxy(tmp_path, "bob", [{"from_aid": local["bob"], "to_aid": ids["alice"].aid, "direction": "both"}])
    for p, n in ((pa, "alice"), (pb, "bob")):
        p.harness_present = True
        p.conf["mesh"] = {"mesh_id": MESH, "tier": "reduced", "registry": reg.origin, "key": "a4sx_lib_" + "t" * 32,
                          "key_root": str(tmp_path / "keys"), "listen": ("127.0.0.1", 0), "allow_loopback": True,
                          "timing": FAST}
        p.start_mesh()
        assert "key" not in p.conf["mesh"]                       # the key is not kept in the config dict
    try:
        assert wait_for(lambda: pa.mesh.started.is_set() and pb.mesh.started.is_set())
        assert wait_for(lambda: pa.by_name.get("bob") == ids["bob"].aid and pb.by_name.get("alice") == ids["alice"].aid,
                        timeout=15)
        rt = pa.routes[ids["bob"].aid]
        assert rt["origin"] == pb.mesh.iid and rt["link"].mesh_link   # routed by instance id, mesh aid
        assert ids["alice"].aid != local["alice"]                     # the island aid never goes on the mesh
        link = pa.links[pb.mesh.iid]
        frame = {"v": 1, "op": "msg", "msg_id": "e2e-1", "origin_proxy": pa.mesh.iid, "delivery": "any",
                 "to": {"aid": ids["bob"].aid, "slot": "s1", "launch": "x", "name": "bob"},
                 "from": {"aid": ids["alice"].aid, "slot": "s1", "launch": pa.launch, "name": "alice"},
                 "seq": 1, "epoch": 1, "ts": 0, "body": "hello", "sig": "", "hop": {"ttl": 16, "count": 1, "path": [pa.mesh.iid]}}
        with pa.lock:
            pa.outbox["e2e-1"] = ("bob", pb.mesh.iid)
        link.send(frame)
        # bob's proxy took it through the gate and its flow check; with no harness it answers `offline`
        def ev(p, kind):
            f = pathlib.Path(p.state) / "proxy.log"
            return [json.loads(x) for x in f.read_text().splitlines() if json.loads(x)["ev"] == kind] if f.exists() else []
        assert wait_for(lambda: [e for e in ev(pb, "drop") if e.get("msg_id") == "e2e-1" and e.get("reason") == "offline"])
        assert wait_for(lambda: [e for e in ev(pa, "nack_rx") if e.get("msg_id") == "e2e-1"])
    finally:
        for p in (pa, pb):
            if p.mesh:
                p.mesh.stop()


def test_run_mesh_takes_the_key_from_the_inherited_fd(tmp_path, reg, short_tmp):
    d = short_tmp
    for sub in ("cfg", "rt", "state", "isl"):
        (d / sub).mkdir(parents=True)
    os.chmod(d / "isl", 0o700)
    aid = ipc.ensure_identity(str(d / "identity.json"), "alice", "isl-t")["aid"]
    (d / "cfg" / ipc.OVERLAY_MARKER).write_text(aid)
    (d / "rt" / ipc.HRUN_MARKER).write_text("")
    key = tmp_path / "pinned.key"
    key.write_text("a4sx_lib_" + "q" * 32 + "\n")
    os.chmod(key, 0o600)
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    env = {k: v for k, v in os.environ.items() if k not in ("CLAUDE_CONFIG_DIR",)}
    env.update(XDG_CONFIG_HOME=str(tmp_path / "xdg-config"), XDG_RUNTIME_DIR=str(tmp_path / "userrun"))
    (tmp_path / "userrun").mkdir()
    fd = os.open(key, os.O_RDONLY)
    argv = [sys.executable, str(PROXY), "run", "--agent", "alice", "--island", "isl-t", "--harness-pid", str(sleeper.pid),
            "--config-dir", str(d / "cfg"), "--runtime-dir", str(d / "rt"), "--state", str(d / "state"),
            "--registry", str(d / "isl" / "isl-t"), "--mesh", MESH, "--mesh-tier", "reduced",
            "--mesh-registry", reg.origin, "--mesh-key-root", str(tmp_path / "keys"), "--mesh-key-fd", str(fd)]
    proc = subprocess.Popen(argv, env=env, pass_fds=(fd,), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    os.close(fd)
    try:
        assert wait_for(lambda: ("PUT", f"/meshes/{MESH}/peers/self") in reg.calls, timeout=20), reg.calls
        assert ("POST", f"/meshes/{MESH}/instances") in reg.calls and ("POST", f"/meshes/{MESH}/credential") in reg.calls
        (iid, ins), = reg.instances.items()
        assert ins["name"] == "alice" and ins["isolation"] == "reduced"
        # the fake registry logs a call when it arrives and stores the record after its checks: wait for the record
        # itself, not for the call (the inherited-fd flake: a KeyError under load between the two)
        assert wait_for(lambda: (MESH, iid) in reg.records, timeout=20), reg.calls[-5:]
        rec = reg.records[(MESH, iid)]
        assert {"kind": "island"} .items() <= rec["candidates"][0].items()      # same host: the island candidate
        assert "isl-t" not in json.dumps(rec)                                    # the island id is opaque
        assert str(key) not in " ".join(open(f"/proc/{proc.pid}/cmdline").read().split("\0"))
        proc.terminate()
        proc.wait(10)
        assert ("DELETE", f"/meshes/{MESH}/peers/self") in reg.calls             # §8.3: the record goes on shutdown
    finally:
        if proc.poll() is None:
            proc.kill()
        sleeper.kill()
    # a key file anyone else can read is refused before anything starts
    os.chmod(key, 0o644)
    fd = os.open(key, os.O_RDONLY)
    r = subprocess.run(argv[:-1] + [str(fd)], env=env, pass_fds=(fd,), capture_output=True, text=True, timeout=30)
    os.close(fd)
    assert r.returncode == ipc.EXIT_GUARD and "0600" in r.stderr


def test_island_link_on_the_same_host_without_tls(nodes, reg, short_tmp):
    isl = str(short_tmp)
    a = nodes("alice", listen=False, island="isl-x", island_dir=os.path.join(isl, "m"))
    b = nodes("bob", listen=False, island="isl-x", island_dir=os.path.join(isl, "m"))
    la = link_between(a, b)
    assert la is not None and la.kind == "island" and b.direct[a.iid].kind == "island", a.host.events[-10:]
    assert {"kind": "island", "island": a.island_id} in rec_of(reg, a)["candidates"]
    assert a.island_id == b.island_id and "isl-x" not in a.island_id
    la.send({"v": 1, "op": "msg", "msg_id": "i-1"})
    assert wait_for(lambda: [1 for p, f in b.host.frames if f.get("msg_id") == "i-1" and p == a.iid])
    # another island id (another host or uid) is never dialled over the island transport
    c = nodes("carol", listen=False, island="isl-y", island_dir=os.path.join(isl, "m"), wants=False)
    assert c.island_id != a.island_id
    assert c.dial_record(rec_of(reg, a)) is None
    assert not [e for e in c.host.ev("dial_failed")]                 # not even tried


def test_an_island_link_takes_the_shorter_place_when_the_path_is_too_long(nodes, short_tmp):
    kw = {"listen": False, "island": "isl-x", "island_dir": str(short_tmp / ("d" * 60) / "m"),
          "island_short": str(short_tmp / "m")}
    a, b = nodes("alice", **kw), nodes("bob", **kw)
    la = link_between(a, b)
    assert la is not None and la.kind == "island", a.host.events[-10:]
    assert not a.host.ev("island_listen_failed") and len(os.listdir(short_tmp / "m")) == 2
    assert ipc.pf_owned_private(str(short_tmp / "m"))
    a.stop()
    b.stop()
    assert os.listdir(short_tmp / "m") == []


def test_site_candidates_are_signed_over_the_record_seq(nodes, reg):
    a = nodes("alice", listen=False, start=False)
    a.listen = ("0.0.0.0", 0)
    a.start()
    assert a.started.wait(15)
    rec = rec_of(reg, a)
    site = [c for c in rec["candidates"] if c.get("reach") == "site"]
    if not [o for _n, o, _net in ipc.mesh_own_prefixes() if ipc.mesh_site_addr_ok(str(o), 7443)]:
        pytest.skip("no private interface address on this host")
    assert 1 <= len(site) <= ipc.MESH_MAX_SITE
    for c in site:
        assert ipc.mesh_site_sig_ok(c, MESH, a.iid, rec["seq"], a.ident.spki)
        assert not ipc.mesh_site_sig_ok(c, MESH, a.iid, rec["seq"] - 1, a.ident.spki)
    assert not [c for c in rec["candidates"] if c.get("reach") == "direct" and not ipc.mesh_dialable(c["addr"], c["port"])]


# ---- review probes (#1698): bounded send memory, pre-auth slots, ordering, tiers, via, shapes ------------
def _rss_kb():
    for ln in open("/proc/self/status"):
        if ln.startswith("VmRSS:"):
            return int(ln.split()[1])
    return 0


def _member(nodes, name="mallory"):
    """A registered member with a valid token that runs no proxy loop: the test drives its socket by hand."""
    m = nodes(name, listen=False, start=False, wants=False)
    m.register()
    m.mint()
    return m


def _raw_link(victim, mal):
    t = _tls_to(victim)
    t.sendall(ipc.mesh_frame_bytes(_client_hello(victim, mal.ident, mal.token, MESH, mal.iid)))
    hello = ipc.mesh_read_frame(t, time.monotonic() + 5)
    assert hello["role"] == "server"
    assert wait_for(lambda: victim.direct.get(mal.iid))
    return t


def _frames(buf):
    out = []
    while len(buf) >= 4:
        n = int.from_bytes(buf[:4], "big")
        if len(buf) < 4 + n:
            break
        out.append(json.loads(bytes(buf[4:4 + n])))
        del buf[:4 + n]
    return out


def test_m1_slow_reader_nack_echo_stays_bounded(short_tmp, reg, nodes):
    """1000 frames of 100 KB with a bad hop, each nacked; the member reads 16 KB every 50 frames. The echoed
    msg_id is never the member's bytes, the victim's unsent bytes stay under the cap, memory stays flat."""
    victim = make_proxy(short_tmp, "victim", flows=[])
    # Keep the real ping_s (not FAST's 1 s) and answer pings on the raw socket so the liveness watchdog
    # never closes the link mid-sendall under load (#1944).
    victim.conf["mesh"] = {"mesh_id": MESH, "tier": "reduced", "registry": reg.origin, "key": "a4sx_lib_" + "t" * 32,
                           "key_root": str(short_tmp / "keys"), "listen": ("127.0.0.1", 0), "allow_loopback": True,
                           "timing": {**FAST, "ping_s": ipc.MESH_TIMING["ping_s"]}}
    victim.start_mesh()
    try:
        assert wait_for(lambda: victim.mesh.started.is_set())
        mal = _member(nodes)
        t = _raw_link(victim.mesh, mal)
        link = victim.mesh.direct[mal.iid]
        peak, stop = [0], threading.Event()

        def sample():
            while not stop.is_set():
                peak[0] = max(peak[0], link.buffered, victim.mesh.out_total)
                time.sleep(0.005)
        threading.Thread(target=sample, daemon=True).start()
        rss0 = _rss_kb()
        big = "x" * 100_000
        got = bytearray()
        seen_frames = []
        t.settimeout(5)
        for i in range(1000):
            fr = {"t": "msg", "m": {"v": 1, "op": "msg", "msg_id": big, "from": {"name": "m"}, "to": {},
                                    "hop": {"count": 2, "path": []}, "origin_proxy": "nope"}}
            t.sendall(ipc.mesh_frame_bytes(fr))
            if i % 50 == 49:
                try:
                    got += t.recv(16384)
                except (ssl.SSLWantReadError, socket.timeout):
                    pass
                for f in _frames(got):
                    if f.get("t") == "ping":
                        t.sendall(ipc.mesh_frame_bytes({"t": "pong"}))
                    else:
                        seen_frames.append(f)
        time.sleep(0.15)
        stop.set()
        assert peak[0] <= ipc.MESH_LINK_OUT_MAX
        assert _rss_kb() - rss0 < 60_000, "memory grew with the attacker's bandwidth"
        nacks = [f["m"] for f in seen_frames if f.get("t") == "msg" and f["m"].get("op") == "nack"]
        assert nacks and all(n["msg_id"] is None and len(json.dumps(n)) < 200 for n in nacks)
    finally:
        victim.mesh.stop()


def test_m1_a_peer_that_reads_nothing_is_dropped_and_memory_is_bounded(nodes):
    """1500 sends of 60 KB toward a member that reads nothing: refused at the per-link byte cap, the link
    stops reading, and it is closed once it stays over the cap for over_s. All bytes are released."""
    victim = nodes("victim", wants=False, timing={"over_s": 1.0, "ping_s": 60.0, "send_timeout_s": 60.0})
    mal = _member(nodes)
    _t = _raw_link(victim, mal)
    link = victim.direct[mal.iid]
    accepted = refused = peak = 0
    pad = "p" * 60_000
    for _ in range(1500):
        if link.send_t({"t": "pad", "p": pad}):
            accepted += 1
        else:
            refused += 1
        peak = max(peak, link.buffered)
        if not link.alive:
            break
    assert peak <= ipc.MESH_LINK_OUT_MAX and refused > 0 and accepted * 60_000 < 3 * ipc.MESH_LINK_OUT_MAX
    assert victim.host.ev("link_backpressure")
    assert wait_for(lambda: not link.alive and mal.iid not in victim.direct, timeout=10)
    assert victim.host.ev("link_overflow")
    assert wait_for(lambda: victim.out_total == 0)


def test_m1_a_trickling_reader_is_dropped(nodes):
    victim = nodes("victim", wants=False, timing={"send_timeout_s": 1.0, "drain_min_bytes": 256 * 1024, "ping_s": 60.0,
                                                  "over_s": 60.0})
    mal = _member(nodes)
    t = _raw_link(victim, mal)
    link = victim.direct[mal.iid]
    # fill the kernel's socket buffers and then ours, up to the cap (the kernel's part costs us nothing)
    end = time.time() + 10
    while time.time() < end and link.send_t({"t": "pad", "p": "q" * 60_000}):
        time.sleep(0.002)
    assert link.buffered > 0
    t.settimeout(0.5)
    end = time.time() + 6
    while time.time() < end and link.alive:
        try:
            t.recv(512)                        # a trickle: far below drain_min_bytes per window
        except (OSError, ssl.SSLError):
            pass
        time.sleep(0.2)
    assert wait_for(lambda: not link.alive, timeout=5)
    assert any(e.get("error") == "slow_reader" for e in victim.host.ev("link_send_failed"))


def test_idle_preauth_sockets_cannot_lock_out_a_dialler(nodes, reg):
    # all of 127.0.0.0/24 is one network for the accept rate (#2249 review): its tier is opened up here; the per-source
    # tier is what this test exercises
    a = nodes("alice", wants=False, timing={"hello_s": 8.0, "accept_net_per_s": 1000.0, "accept_net_burst": 1000})
    b = nodes("bob", wants=False)
    port = a.listen_sock.getsockname()[1]
    idle = []
    for i in range(10):                       # 40 idle connections from 10 sources, 4 each
        for _ in range(4):
            idle.append(socket.create_connection(("127.0.0.1", port), timeout=5, source_address=(f"127.0.0.{i + 2}", 0)))
    extra = [socket.create_connection(("127.0.0.1", port), timeout=5, source_address=("127.0.0.20", 0))
             for _ in range(6)]
    time.sleep(0.3)
    closed = 0
    for s in extra:                            # one source gets at most 4 open handshakes
        s.settimeout(1)
        try:
            closed += s.recv(1) == b""
        except ConnectionResetError:
            closed += 1
        except (socket.timeout, OSError):
            pass
    assert closed >= 2
    t0 = time.monotonic()
    assert b.dial_tls(rec_of(reg, a), "127.0.0.1", port) is not None, b.host.events[-5:]
    assert time.monotonic() - t0 < 3
    for s in idle + extra:
        s.close()
    # P2P phase 1: an accept flood from one source is reset at its rate (burst 10, 3/s), counted, said once per
    # 10 s; an honest dialler from another source still links at once
    b.direct[a.iid].close("leaving")
    assert wait_for(lambda: a.iid not in b.direct and b.iid not in a.direct)
    flood, reset = [], 0
    for _ in range(40):
        try:
            flood.append(socket.create_connection(("127.0.0.1", port), timeout=2, source_address=("127.0.0.30", 0)))
        except OSError:
            reset += 1
    time.sleep(0.3)
    for f in flood:
        f.settimeout(0.05)
        try:
            reset += f.recv(1) == b""
        except ConnectionResetError:
            reset += 1
        except OSError:
            pass
    assert reset >= 20 and a.preauth_refused["rate"] + sum(e.get("count", 0) for e in a.host.ev("mesh_preauth_refused")
                                                            if e.get("reason") == "rate") >= 20
    t0 = time.monotonic()
    assert b.dial_tls(rec_of(reg, a), "127.0.0.1", port) is not None, b.host.events[-5:]
    assert time.monotonic() - t0 < 3
    n_ev = len(a.host.ev("mesh_preauth_refused"))
    assert n_ev <= 3                                            # counted, not one event per connection
    for f in flood:
        f.close()


def test_the_aid_is_known_before_the_first_frame_is_read(nodes):
    seen = []

    class Watch(StubHost):
        def on_frame(self, link, fr):
            seen.append(link.entry["aid"] in self.mesh_aids)
            super().on_frame(link, fr)
    victim = nodes("victim", wants=False)
    victim.host.__class__ = Watch
    mal = _member(nodes)
    t = _tls_to(victim)
    data = ipc.mesh_frame_bytes(_client_hello(victim, mal.ident, mal.token, MESH, mal.iid))
    data += ipc.mesh_frame_bytes({"t": "msg", "m": {"v": 1, "op": "announce", "ann": "{}"}})
    t.sendall(data)                            # pipelined: hello and the first message in one write
    assert wait_for(lambda: seen)
    assert all(seen)


def test_tier_uid_is_refused_until_the_proxy_side_exists(tmp_path, reg):
    host = StubHost("u")
    with pytest.raises(ipc.MeshError):
        ipc.MeshMode(host, {"mesh_id": MESH, "tier": "uid", "registry": reg.origin, "key": "a4sx_lib_" + "t" * 32,
                            "key_root": str(tmp_path / "k"), "agent": "u"})
    r = subprocess.run([sys.executable, str(PROXY), "run", "--agent", "u", "--island", "isl-t", "--harness-pid", "1",
                        "--config-dir", str(tmp_path), "--runtime-dir", str(tmp_path), "--mesh", MESH,
                        "--mesh-tier", "uid", "--mesh-registry", reg.origin, "--mesh-key-root", str(tmp_path / "k")],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == ipc.EXIT_GUARD and "not built" in r.stderr
    assert not any(c[1].endswith("/instances") for c in reg.calls)


def test_a_non_relay_peer_cannot_start_a_via_handshake(nodes, reg):
    a, b = nodes("alice"), nodes("bob", via=True)   # bob opted in: the relay check itself refuses it
    assert link_between(a, b)
    assert wait_for(lambda: a.iid in b.peers) and b.peers[a.iid]["relay_for_mesh"] is False
    vs = ipc.mesh_b64u(os.urandom(16))
    a.direct[b.iid].send_t({"t": "via-offer", "vs": vs, "from_mesh": MESH, "from_instance": "ins_" + "7" * 32,
                            "relay": a.iid})
    assert wait_for(lambda: any(e["code"] == "via_refused" for e in b.host.ev("via_refused")))
    assert not b.via_resp


def test_deep_json_after_auth_closes_only_that_link(nodes):
    victim = nodes("victim", wants=False)
    mal = _member(nodes)
    t = _raw_link(victim, mal)
    link = victim.direct[mal.iid]
    body = b'{"t":"msg","m":' + b"[" * 50_000 + b"]" * 50_000 + b"}"
    t.sendall(len(body).to_bytes(4, "big") + body)
    assert wait_for(lambda: not link.alive)
    assert victim.listen_sock is not None and victim.own_ok() is None


def test_peer_list_honours_full_and_expires_at(nodes):
    a = nodes("alice", listen=False, start=False, wants=False)
    a.iid = "ins_" + "0" * 32
    mk = lambda iid, exp: {"mesh_id": MESH, "instance_id": iid, "aid": "I" + iid[-1] * 43, "name": "p",
                           "pop_spki_s256": "A" * 43, "candidates": [], "relay_for_mesh": False, "seq": 1,
                           "expires_at": exp}
    future = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 600))
    past = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 5))
    answers = [{"peers": [mk("ins_" + "1" * 32, future), mk("ins_" + "2" * 32, past)], "removed": [], "cursor": "c1",
                "full": True},
               {"peers": [mk("ins_" + "3" * 32, future)], "removed": [], "cursor": "c2", "full": True}]
    a._call = lambda *x, **k: (200, answers.pop(0))
    a.token_claims = None
    a.poll_peers()
    a.prune_peers()
    assert set(a.peers) == {"ins_" + "1" * 32}               # the expired record is never acted on
    a.poll_peers()
    assert set(a.peers) == {"ins_" + "3" * 32}               # a full list replaces ours


def test_tls_server_issues_no_session_tickets(nodes):
    a = nodes("alice", wants=False)
    assert a.server_ctx.options & ssl.OP_NO_TICKET and a.server_ctx.num_tickets == 0


# ---- #1692: a registry with its rendezvous off refuses `site`; the listener must still be listed ----------------
LAN = [("eth0", ipaddress.ip_address("192.168.1.20"), ipaddress.ip_network("192.168.1.0/24"))]
PUB = "93.184.216.34"


def test_a_site_refusal_drops_site_once_and_the_session_is_listed(nodes, monkeypatch, capsys):
    """AGENT_MDX_MESH_RENDEZVOUS off: the registry answers 400 bad_endpoint at the `site` candidate's index. The
    proxy leaves every `site` candidate out for the rest of the process, says so once, publishes the rest at once
    and is listed; it never offers `site` to that registry again."""
    r = FakeRegistry(rendezvous=False)
    try:
        monkeypatch.setattr(ipc, "mesh_own_prefixes", lambda allowed=(): LAN)
        a = nodes("alice", listen=False, start=False, registry=r, public=(PUB, None))
        a.listen = ("0.0.0.0", 0)
        a.start()
        assert a.started.wait(15)
        rec = rec_of(r, a)                                         # listed
        assert a.site_refused and a.publish_error is None
        assert not [c for c in rec["candidates"] if c.get("reach") == "site"]
        assert [c["addr"] for c in rec["candidates"] if c.get("reach") == "direct"] == [PUB]
        assert [c.get("reach") for c in r.puts[0]["candidates"]] == ["direct", "site"]   # the first try had it
        a.next_publish = 0.0
        a.publish()
        assert sum(1 for b in r.puts if any(c.get("reach") == "site" for c in b["candidates"])) == 1
        assert a.host.ev("site_refused") and a.publish_status()["dropped"] == ["site"]
        err = capsys.readouterr().err
        # the registry's own reason is said, not a guess
        assert err.count("refused the same-network (site) address 192.168.1.20 (bad_endpoint)") == 1
        assert a.publish_status()["refused"] == {"site": "bad_endpoint"} and a.publish_status()["endpoints"] == 1
        assert "refused this session's peer record" not in err
    finally:
        r.close()


def test_a_registry_with_rendezvous_on_still_gets_the_signed_site_candidates(nodes, reg, monkeypatch):
    monkeypatch.setattr(ipc, "mesh_own_prefixes", lambda allowed=(): LAN)
    a = nodes("alice", listen=False, start=False)
    a.listen = ("0.0.0.0", 0)
    a.start()
    assert a.started.wait(15)
    rec = rec_of(reg, a)
    (site,) = [c for c in rec["candidates"] if c.get("reach") == "site"]
    assert site["addr"] == "192.168.1.20" and ipc.mesh_site_sig_ok(site, MESH, a.iid, rec["seq"], a.ident.spki)
    assert not a.site_refused


def test_an_unobserved_own_address_is_dropped_and_the_rest_published(nodes):
    a = nodes("alice", start=False)
    a.listen_sock = s = socket.socket()
    try:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        a.candidates = lambda seq, sign=True: [c for c in (
            {"kind": "tls", "addr": "81.2.69.160", "port": port, "reach": "direct"},
            {"kind": "tls", "addr": "2a02:6b8::1:2", "port": port, "reach": "direct"})
            if (c["addr"], c["port"]) not in a.direct_refused]
        bodies = []

        def call(method, path, body=None, **kw):
            bodies.append(body)
            i = next((i for i, c in enumerate(body["candidates"]) if c["addr"] == "81.2.69.160"), None)
            if i is not None:
                e = ipc.MeshError("bad_endpoint")
                e.status, e.details = 400, {"index": i}
                raise e
            return 200, {"record": {}, "unverified": []}
        a._call = call
        assert a.publish() and len(bodies) == 2
        assert [c["addr"] for c in bodies[1]["candidates"]] == ["2a02:6b8::1:2"]
        assert a.direct_refused == {("81.2.69.160", port)} and a.publish_status()["dropped"] == ["direct"]
    finally:
        s.close()
        a.listen_sock = None


def _refusing(m, code="record_too_large", status=400, details=None):
    calls = []

    def call(method, path, body=None, **kw):
        calls.append(body)
        e = ipc.MeshError(code)
        e.status, e.details = status, dict(details or {})
        raise e
    m._call = call
    return calls


def test_a_persistent_4xx_backs_off_and_never_loops(nodes, capsys):
    a = nodes("alice", start=False)
    calls = _refusing(a)
    for _ in range(50):                                     # 50 control ticks in the same instant
        a.publish_if_due()
    assert len(calls) == 1
    assert a.publish_error == {"code": "record_too_large", "status": 400}
    floor, cap = a.timing["poll_floor_s"], a.timing["publish_s"]
    assert a.publish_backoff == floor and a.next_publish > time.monotonic()
    waits = []
    for _ in range(12):                                     # each backoff runs out: one try each, doubling
        a.next_publish = 0.0
        a.publish_if_due()
        waits.append(a.publish_backoff)
    assert len(calls) == 13
    assert waits[0] == 2 * floor and waits == sorted(waits) and waits[-1] == cap
    assert capsys.readouterr().err.count("refused this session's peer record (record_too_large, HTTP 400)") == 1
    st = a.publish_status()
    assert st == {"published": False, "error": "record_too_large", "http": 400, "dropped": [], "refused": {},
                  "endpoints": None}

def test_a_429_between_identical_4xx_does_not_repeat_the_refusal(nodes, capsys):
    """#2212: 4xx A -> 429 -> 4xx A says A's refusal notice once, not twice; an accepted publish resets it."""
    a = nodes("alice", start=False)
    _refusing(a, code="record_too_large", status=400)
    a.publish()
    assert capsys.readouterr().err.count("refused this session's peer record (record_too_large, HTTP 400)") == 1
    _refusing(a, code="rate_limited", status=429, details={"retry_after_s": 5})
    a.publish()
    assert a.publish_error == {"code": "rate_limited", "status": 429}
    _refusing(a, code="record_too_large", status=400)
    a.publish()
    assert capsys.readouterr().err.count("refused this session's peer record (record_too_large, HTTP 400)") == 0
    # After an accepted publish, the same 4xx refusal is said again once
    a._call = lambda method, path, body=None, **kw: (200, {"ok": True})
    assert a.publish() is True
    _refusing(a, code="record_too_large", status=400)
    a.publish()
    assert capsys.readouterr().err.count("refused this session's peer record (record_too_large, HTTP 400)") == 1


def test_a_bad_endpoint_that_keeps_coming_is_bounded(nodes, monkeypatch):
    """A registry that refuses index 0 whatever is sent: each candidate is dropped at most once, then the refusal
    stands and the publish backs off."""
    monkeypatch.setattr(ipc, "mesh_own_prefixes", lambda allowed=(): LAN)
    a = nodes("alice", listen=False, start=False, public=(PUB, None))
    a.iid = "ins_" + "1" * 32
    a.listen = ("0.0.0.0", 0)
    a._open_listeners()
    calls = _refusing(a, "bad_endpoint", 400, {"index": 0})
    assert a.publish() is False
    assert len(calls) <= ipc.MESH_MAX_CANDIDATES + 2 and a.public_refused and a.site_refused
    n = len(calls)
    for _ in range(20):
        a.publish_if_due()
    assert len(calls) == n and a.publish_error["code"] == "bad_endpoint"


def test_a_429_waits_its_retry_after(nodes):
    a = nodes("alice", start=False, timing={"publish_s": 150.0})
    _refusing(a, "rate_limited", 429, {"retry_after_s": 60})
    a.publish()
    assert a.next_publish - time.monotonic() > 55


def test_a_429_never_waits_longer_than_the_publish_interval(nodes):
    """v0.9 §30.2 (CLI 0.55.0): the peer record is the cell's heartbeat; a long Retry-After is capped at publish_s."""
    a = nodes("alice", start=False, timing={"publish_s": 150.0})
    _refusing(a, "rate_limited", 429, {"retry_after_s": 600})
    a.publish()
    assert 145 < a.next_publish - time.monotonic() <= 150


def test_a_change_right_after_a_publish_waits_for_the_registrys_gap(nodes, capsys):
    """#2190: at a cell start the first record goes out, the relay comes up a second later and the record changes.
    The registry takes one record per instance every 10 s, so the change waits for the gap and goes out once, never
    as a second PUT that gets a 429."""
    a = nodes("alice", start=False, timing={"publish_gap_s": 11.0})
    a.iid = "ins_" + "1" * 32
    sent = []
    a._call = lambda method, path, body=None, **kw: (sent.append(body), (200, {"record": {}, "unverified": []}))[1]
    a.publish_if_due()
    assert len(sent) == 1 and a.published_at is not None
    a.relay_up = True                                       # the record now carries the relay marker
    for _ in range(10):                                     # ten control ticks within the gap
        a.publish_if_due()
    assert len(sent) == 1
    a.published_at -= 11.5                                  # the gap is over: the change goes out, once
    a.publish_if_due()
    a.publish_if_due()
    assert len(sent) == 2 and {"kind": "relay"} in sent[1]["candidates"]
    assert "refused this session's peer record" not in capsys.readouterr().err


def test_a_single_429_is_said_nothing_about_and_a_repeated_one_names_its_real_wait(nodes, capsys):
    """#2190: a 429 is pacing, not a refusal: no "refused … retrying at most every 300 s". The first passes silently;
    a second in a row is said once, with the wait it really waits."""
    a = nodes("alice", start=False)
    _refusing(a, "rate_limited", 429, {"retry_after_s": 7})
    a.publish()
    assert capsys.readouterr().err == ""
    a.next_publish = 0.0
    a.publish_if_due()
    err = capsys.readouterr().err
    assert ("the registry asked this session to wait before it publishes its peer record again (rate_limited, "
            "HTTP 429); it tries again on its own in 7 s.") in err
    assert "refused" not in err and "at most every" not in err


def test_a_refusal_names_the_retry_it_really_makes(nodes, capsys):
    a = nodes("alice", start=False)
    _refusing(a)
    a.publish()
    floor = int(a.timing["poll_floor_s"] + 0.999)
    assert (f"other hosts in the mesh can't see this session until that is fixed. It tries again in {floor} s, then "
            f"waits longer each time, up to {int(a.timing['publish_s'])} s.") in capsys.readouterr().err


def test_a_first_429_with_a_long_wait_is_said_at_once_and_only_once(nodes, capsys):
    a = nodes("alice", start=False, timing={"publish_s": 150.0})
    _refusing(a, "rate_limited", 429, {"retry_after_s": 600})
    a.publish()
    assert "it tries again on its own in 150 s." in capsys.readouterr().err   # capped (v0.9 §30.2)
    a.next_publish = 0.0
    a.publish_if_due()
    assert capsys.readouterr().err == ""


def test_success_clears_the_error_and_the_peer_view_shows_it(nodes):
    a = nodes("alice", start=False)
    _refusing(a)
    a.publish()
    a.write_peer_view()
    doc = json.loads((pathlib.Path(a.ident.dir) / "peers.json").read_text())
    assert doc["publish"] == {"published": False, "error": "record_too_large", "http": 400, "dropped": [],
                              "refused": {}, "endpoints": None}
    a._call = lambda *x, **k: (200, {"record": {}, "unverified": []})
    a.next_publish = 0.0
    a.publish_if_due()
    assert a.publish_error is None and a.publish_backoff == 0.0
    a.write_peer_view()                                     # the status changed: rewritten at once
    doc = json.loads((pathlib.Path(a.ident.dir) / "peers.json").read_text())
    assert doc["publish"]["published"] is True and doc["publish"]["error"] is None
    assert a.host.ev("publish_recovered")


@pytest.mark.parametrize("name", ["tun0", "tap1", "wg0", "tailscale0", "zt5u4wnzbc"])
def test_vpn_and_overlay_links_never_count_as_a_site(name):
    lan = ipaddress.ip_address("192.168.7.2")
    assert ipc._overlay_excluded(name, lan)
    assert not ipc._overlay_excluded(name, lan, allowed=(name,))
    assert not ipc._if_excluded(name)                      # a VPN link is no container bridge: `direct` keeps it


@pytest.mark.parametrize("addr,excluded", [("100.64.0.1", True), ("100.101.102.103", True), ("100.127.255.254", True),
                                           ("fd7a:115c:a1e0::1", True), ("fd7a:115c:a1e0:ab12::5", True),
                                           ("100.63.255.255", False), ("100.128.0.1", False), ("192.168.1.20", False),
                                           ("fd7a:115c:a1e1::1", False), ("fd12:3456:789a:1::5", False)])
def test_overlay_address_space_never_counts_as_a_site(addr, excluded):
    assert ipc._overlay_excluded("eth0", ipaddress.ip_address(addr)) is excluded
    assert ipc._overlay_excluded("eth0", ipaddress.ip_address(addr), allowed=("eth0",)) is False


def test_site_prefixes_skip_overlay_links_and_addresses_own_prefixes_keep_them(monkeypatch):
    """Through the real enumeration (IPv6 from /proc/net/if_inet6): for `site`, a Tailscale ULA on any link and
    every address on a tun/wg/tailscale link are left out and a plain LAN ULA stays; the own prefixes (`direct`)
    still have them all."""
    import builtins
    import io
    rows = [("fd123456789a00010000000000000005", "eth0"),
            ("fd7a115ca1e000000000000000000005", "eth1"),
            ("fd7a115ca1e000000000000000000006", "tailscale0"),
            ("fd99000000000000000000000000000a", "wg0"),
            ("fd98000000000000000000000000000b", "tun0")]
    text = "".join(f"{h} 03 40 00 80 {n}\n" for h, n in rows)
    real_open = builtins.open

    def fake_open(path, *a, **k):
        if path == "/proc/net/if_inet6":
            return io.StringIO(text)
        if str(path).startswith("/sys/class/net/"):
            raise OSError("no such link here")
        return real_open(path, *a, **k)
    monkeypatch.setattr(builtins, "open", fake_open)
    v6 = [(n, str(o)) for n, o, _net in ipc.mesh_site_prefixes() if o.version == 6]
    assert v6 == [("eth0", "fd12:3456:789a:1::5")]
    v6 = [(n, str(o)) for n, o, _net in ipc.mesh_site_prefixes(("tailscale0",)) if o.version == 6]
    assert ("tailscale0", "fd7a:115c:a1e0::6") in v6 and ("eth1", "fd7a:115c:a1e0::5") not in v6
    own = {n for n, o, _net in ipc.mesh_own_prefixes() if o.version == 6}
    assert {"eth0", "eth1", "tailscale0", "wg0", "tun0"} <= own


def test_a_public_address_on_a_vpn_link_stays_direct_but_never_site(nodes, monkeypatch):
    """A WireGuard host may be publicly reachable on wg0: its global address is still a `direct` candidate. Its
    ULA there, and the CGNAT address on tailscale0, are never `site`. At most 2 sites, as before."""
    prefixes = [("wg0", ipaddress.ip_address("2a02:6b8::1:2"), ipaddress.ip_network("2a02:6b8::/64")),
                ("wg0", ipaddress.ip_address("fd99::a"), ipaddress.ip_network("fd99::/64")),
                ("tun0", ipaddress.ip_address("10.8.0.2"), ipaddress.ip_network("10.8.0.0/24")),
                ("tailscale0", ipaddress.ip_address("100.101.1.2"), ipaddress.ip_network("100.101.1.2/32")),
                ("eth0", ipaddress.ip_address("192.168.1.20"), ipaddress.ip_network("192.168.1.0/24")),
                ("eth1", ipaddress.ip_address("192.168.2.20"), ipaddress.ip_network("192.168.2.0/24")),
                ("eth2", ipaddress.ip_address("10.1.2.3"), ipaddress.ip_network("10.1.0.0/20"))]
    monkeypatch.setattr(ipc, "mesh_own_prefixes", lambda allowed=(): prefixes)
    a = nodes("alice", listen=False, start=False)
    a.iid = "ins_" + "1" * 32
    a.listen = ("0.0.0.0", 0)
    a._open_listeners()
    a.listen_families = lambda host: {4, 6}
    cands = a.candidates(1, sign=False)
    assert [c["addr"] for c in cands if c.get("reach") == "direct"] == ["2a02:6b8::1:2"]
    assert [c["addr"] for c in cands if c.get("reach") == "site"] == ["192.168.1.20", "192.168.2.20"]



# ---- P2P phase 1: one port of a range per cell, accept rate, serve pool --------------------------------------
def _non_ephemeral_hi():
    """Upper bound below Linux ip_local_port_range so sibling -n workers don't grab probed ports."""
    try:
        low = int(pathlib.Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()[0])
        if low > 20500:
            return low - 1
    except (OSError, ValueError, IndexError):
        pass
    return 32767


def free_range(n, tries=200):
    """A base port with n consecutive free ports on 127.0.0.1 outside the OS ephemeral range."""
    import random as _r
    hi = max(20000, _non_ephemeral_hi() - n)
    for _ in range(tries):
        base = _r.randint(20000, hi)
        socks = []
        try:
            for p in range(base, base + n):
                x = socket.socket()
                socks.append(x)
                x.bind(("127.0.0.1", p))
            return base
        except OSError:
            continue
        finally:
            for x in socks:
                x.close()
    raise RuntimeError("no free port range")


def test_p2p1_three_cells_on_a_range_of_three_each_take_their_own_port(nodes, reg):
    for attempt in range(2):
        base = free_range(3)
        cells = [nodes(n, listen=("127.0.0.1", base, base + 2)) for n in ("c-one", "c-two", "c-three")]
        if all(c.listen_sock is not None for c in cells) or attempt == 1:
            break
    ports = [c.listen_sock.getsockname()[1] for c in cells]
    assert sorted(ports) == [base, base + 1, base + 2]
    for c, p in zip(cells, ports):
        assert c.listen_base == base
        assert wait_for(lambda c=c, p=p: any(x.get("reach") == "direct" and x.get("port") == p
                                             for x in rec_of(reg, c)["candidates"]))
    d = nodes("dialler", listen=False)
    for c in cells:
        assert link_between(d, c, timeout=20), d.host.events[-10:]


def test_p2p1_a_full_range_is_said_once_publishes_no_direct_candidate_and_still_links(nodes, reg, capsys):
    base = free_range(2)
    held = []
    for p in (base, base + 1):
        x = socket.socket()
        x.bind(("127.0.0.1", p))
        x.listen(1)
        held.append(x)
    try:
        other = nodes("other")
        full = nodes("full", listen=("127.0.0.1", base, base + 1))
        assert full.listen_sock is None
        err = capsys.readouterr().err
        assert err.count(f"all 2 ports {base}-{base + 1}") == 1 and "Hyper-V" not in err
        # it names only the ways that still work: no LAN address without its own port, no member for a launch cell
        assert ("to cells on this host, directly to cells elsewhere that accept connections, or through the a4sx "
                "relay, but other machines can't connect to it directly") in err
        assert "over the LAN" not in err and "a member" not in err
        assert full.host.ev("listen_range_full")
        assert not any(c.get("reach") in ("direct", "site") for c in rec_of(reg, full)["candidates"])
        assert link_between(full, other, timeout=20)              # it dials out: still linked
    finally:
        for x in held:
            x.close()


def _fixed_iid_order(monkeypatch):
    """The fake registry's ids start with lead["c"] (then a counter): set it before each node for a fixed order."""
    import itertools
    import types
    import _mesh_fake_registry as regmod
    lead, n = {"c": "8"}, itertools.count(1)
    monkeypatch.setattr(regmod, "secrets", types.SimpleNamespace(
        token_bytes=regmod.secrets.token_bytes,
        token_hex=lambda k=32: (lead["c"] + format(next(n), "x").rjust(2 * k - 1, "0"))[:2 * k]))
    return lead


def test_p2p1_a_full_range_cell_with_an_island_still_dials_every_peer_on_another_host(nodes, reg, short_tmp,
                                                                                      monkeypatch):
    # #2264 review 2: the island socket made a range-full cell count as dialable, so a remote peer with a lower
    # instance id waited for a dial that had nothing to go to. The island counts only for a peer on our island.
    lead = _fixed_iid_order(monkeypatch)
    base = free_range(1)
    held = socket.socket()
    held.bind(("127.0.0.1", base))
    held.listen(1)
    try:
        full = nodes("full", listen=("127.0.0.1", base, base), island="isl-full",
                     island_dir=os.path.join(str(short_tmp), "m"))
        assert full.listen_sock is None and full.island_sock is not None
        lead["c"] = "1"
        low = nodes("far-low")
        lead["c"] = "e"
        high = nodes("far-high")
        assert low.iid < full.iid < high.iid
        for p in (low, high):                                   # the lower one used to wait for full to dial
            assert not full._reachable_for(rec_of(reg, p))
            assert link_between(full, p, timeout=20), (p.iid < full.iid, full.host.events[-10:])
        twin = nodes("twin", listen=False, island="isl-full", island_dir=os.path.join(str(short_tmp), "m"))
        assert full._reachable_for(rec_of(reg, twin))           # a peer on our island can dial the island
        assert link_between(full, twin, timeout=20).kind == "island"
    finally:
        held.close()


def test_2265_a_listener_with_nothing_served_still_dials_a_lower_peer(nodes, reg, monkeypatch):
    # the registry left the higher cell's only direct address out (its TLS probe failed), so the lower peer has
    # nothing to dial: the higher cell must dial it, though it has a listener
    lead = _fixed_iid_order(monkeypatch)
    reg.unverified_names.add("hidden")
    lead["c"] = "1"
    low = nodes("low")
    lead["c"] = "e"
    hidden = nodes("hidden")
    assert low.iid < hidden.iid and hidden.listen_sock is not None
    assert wait_for(lambda: hidden.served_reach == {"direct": 0, "site": 0})
    assert any(c.get("reach") == "direct" for c in hidden.candidates(0, sign=False))   # it does offer one
    assert not any(c.get("reach") == "direct" for c in rec_of(reg, hidden)["candidates"])
    assert not hidden._reachable_for(rec_of(reg, low))
    link = link_between(hidden, low, timeout=20)
    assert link is not None and link.opened_by == hidden.iid, hidden.host.events[-10:]
    # a served direct address still makes the listener count, so the lower peer dials as before
    assert low.served_reach["direct"] >= 1 and low._reachable_for(rec_of(reg, hidden))


def test_2265_site_addresses_count_only_for_a_peer_on_our_lan(nodes, reg, monkeypatch):
    m = nodes("lanonly")
    m.served_reach = {"direct": 0, "site": 1}
    rec = {"mesh_id": MESH, "instance_id": "ins_" + "f" * 32, "seq": 1, "candidates": []}
    monkeypatch.setattr(m, "lan_candidates", lambda r, prefixes=None: [])
    assert not m._reachable_for(rec)                            # a peer elsewhere can't use our LAN addresses
    monkeypatch.setattr(m, "lan_candidates", lambda r, prefixes=None: [({"reach": "site"}, "10.0.0.2")])
    assert m._reachable_for({**rec, "own": True})               # a peer of our own account on our LAN can
    # another account (or unknown) on our LAN gets our LAN addresses only when we share them with the mesh
    assert not m._reachable_for(rec) and not m._reachable_for({**rec, "own": False})
    m.lan_share = True
    assert m._reachable_for({**rec, "own": False})
    m.lan_share_refused = True                                  # a v0.1 registry keeps them with our account
    assert not m._reachable_for({**rec, "own": False})
    m.served_reach = None
    assert m._reachable_for({**rec, "candidates": []})          # before our first accepted record: the listener


def test_p2p1_a_bare_port_binds_exactly_that_port(nodes):
    p = free_range(1)
    m = nodes("bare", listen=("127.0.0.1", p))
    assert m.listen_sock.getsockname()[1] == p and m.listen == ("127.0.0.1", p, p) and m.listen_base == p


def test_p2p1_a_restart_of_the_same_cell_takes_the_same_port(nodes, tmp_path):
    base = free_range(8)
    m = nodes("again", listen=("127.0.0.1", base, base + 7))
    port, iid = m.listen_sock.getsockname()[1], m.iid
    assert port == ipc.mesh_listen_order(MESH, iid, base, base + 7)[0]
    m.stop()
    m2 = nodes("again", listen=("127.0.0.1", base, base + 7))
    assert m2.iid == iid and m2.listen_sock.getsockname()[1] == port


def test_p2p1_the_public_candidate_port_follows_the_offset_in_the_range(nodes):
    base = free_range(4)
    blocker = socket.socket()
    try:
        m = nodes("pub", listen=("127.0.0.1", base, base + 3), public=("93.184.216.34", 47000), start=False)
        m.iid = "ins_" + "4" * 32
        first = ipc.mesh_listen_order(MESH, m.iid, base, base + 3)[0]
        blocker.bind(("127.0.0.1", first))
        blocker.listen(1)                                       # its first port is taken: the next one
        m._open_listeners()
        port = m.listen_sock.getsockname()[1]
        assert port == ipc.mesh_listen_order(MESH, m.iid, base, base + 3)[1] and port != first
        assert {"kind": "tls", "addr": "93.184.216.34", "port": 47000 + (port - base), "reach": "direct"} \
            in m.candidates(1, sign=False)
        m.listen_sock.close()
    finally:
        blocker.close()


def test_p2p1_200_idle_connections_cost_no_thread_each(nodes):
    a = nodes("alice", wants=False, timing={"hello_s": 6.0, "accept_per_s": 1000.0, "accept_burst": 1000,
                                            "accept_net_per_s": 1000.0, "accept_net_burst": 1000})
    port = a.listen_sock.getsockname()[1]
    time.sleep(0.1)

    def ours():   # the listener's own threads: its serve workers and the one deadline thread (#2249 review)
        return [t for t in threading.enumerate() if t.name.startswith(("a4sx-mesh-serve-", "a4sx-mesh-deadlines"))
                and t in a.serve_tls_pool.threads + [a.deadlines.thread]]
    peak, idle = 0, []
    for i in range(50):                                         # 200 from 50 sources
        for _ in range(4):
            try:
                idle.append(socket.create_connection(("127.0.0.1", port), timeout=5,
                                                     source_address=(f"127.0.1.{i + 2}", 0)))
            except OSError:
                pass
            peak = max(peak, len(ours()))
    for _ in range(10):
        time.sleep(0.02)
        peak = max(peak, len(ours()))
    assert len(idle) >= 150
    assert 0 < peak <= ipc.MESH_PREAUTH_TLS + 1, peak            # at most 32 workers + 1 deadline thread
    assert len(a.serve_tls_pool.threads) <= ipc.MESH_PREAUTH_TLS
    assert len([t for t in threading.enumerate() if t.name == "a4sx-mesh-deadlines" and t is a.deadlines.thread]) == 1
    for x in idle:
        x.close()
    a.stop()
    assert wait_for(lambda: not a.serve_tls_pool.alive(), timeout=10)   # every worker ended on stop()


# ---- unit
@pytest.mark.parametrize("v,want", [("127.0.0.1:2000", ("127.0.0.1", 2000, 2000)),
                                    ("[::]:47800-47863", ("::", 47800, 47863)),
                                    ("0.0.0.0:1024-1087", ("0.0.0.0", 1024, 1087)),
                                    ("[2001:db8::1]:65535", ("2001:db8::1", 65535, 65535))])
def test_p2p1_mesh_listen_takes_a_port_or_a_range(v, want):
    assert ipc.mesh_parse_listen(v) == want


@pytest.mark.parametrize("v", ["127.0.0.1:1023", "[::]:47800-47864", "[::]:47801-47800", "host:47800",
                               "127.0.0.1:47800-65536", "127.0.0.1:x", "47800", "[::]:47800-"])
def test_p2p1_mesh_listen_refuses_anything_else(v):
    assert ipc.mesh_parse_listen(v) is None


def test_p2p1_the_port_order_is_deterministic_and_covers_every_port():
    a = ipc.mesh_listen_order(MESH, "ins_" + "1" * 32, 47800, 47863)
    assert a == ipc.mesh_listen_order(MESH, "ins_" + "1" * 32, 47800, 47863) and sorted(a) == list(range(47800, 47864))
    b = ipc.mesh_listen_order(MESH, "ins_" + "2" * 32, 47800, 47863)
    assert sorted(b) == sorted(a) and all(y == 47800 + (b[0] - 47800 + i) % 64 for i, y in enumerate(b))
    starts = {ipc.mesh_listen_order(MESH, f"ins_{i:032x}", 47800, 47863)[0] for i in range(64)}
    assert len(starts) > 20                                     # cells spread over the range
    assert ipc.mesh_listen_order(MESH, "ins_" + "1" * 32, 47800, 47800) == [47800]


def test_p2p1_accept_rate_global_and_per_source_with_its_clock():
    now = [100.0]
    r = ipc.MeshAcceptRate(per_s=2, burst=4, src_per_s=1, src_burst=2, max_src=3, clock=lambda: now[0])
    assert [r.admit("a") for _ in range(3)] == [True, True, False]     # the source's burst
    assert [r.admit("b"), r.admit("b"), r.admit("c")] == [True, True, False]   # the global burst (4) is spent
    now[0] += 1.0                                                      # +2 global, +1 per source
    assert r.admit("a") and r.admit("b") and not r.admit("c")
    # the /64 grouping is MeshPreAuth's: one IPv6 /64 is one source
    k1, k2 = ipc.MeshPreAuth.source(("2001:db8:1:2::1", 1)), ipc.MeshPreAuth.source(("2001:db8:1:2:ffff::9", 1))
    assert k1 == k2 == "2001:db8:1:2::/64" and ipc.MeshPreAuth.source(("::ffff:192.0.2.1", 1)) == "192.0.2.1"
    # the LRU keeps at most max_src sources
    for i in range(10):
        r.admit(f"s{i}")
    assert len(r.srcs) == 3 and list(r.srcs) == ["s7", "s8", "s9"]


def test_p2p1_rotating_64s_inside_one_48_cant_take_the_global_budget():
    """#2249 review: one host with a /48 has 65536 /64s, each a fresh source; its /48 is one network bucket (10/s,
    burst 20), so it never reaches the global burst, and a dialler from another network still gets in."""
    now = [0.0]
    r = ipc.MeshAcceptRate(per_s=30, burst=60, src_per_s=3, src_burst=10, net_per_s=10, net_burst=20,
                           clock=lambda: now[0])
    src = lambda i: ipc.MeshPreAuth.source((f"2001:db8:7:{i:x}::1", 1))   # a new /64 of 2001:db8:7::/48 each time
    got = sum(r.admit(src(i)) for i in range(200))
    assert got == 20 and r.all[0] == 40                         # its /48's burst, the global budget mostly left
    assert ipc.MeshAcceptRate.network(src(5)) == "2001:db8:7::/48"
    assert r.admit(ipc.MeshPreAuth.source(("2001:db8:8::1", 1)))  # another /48
    assert r.admit("192.0.2.7") and ipc.MeshAcceptRate.network("192.0.2.7") == "192.0.2.0/24"
    v4 = sum(r.admit(f"198.51.100.{i}") for i in range(1, 60))  # rotating IPv4 addresses inside one /24
    assert v4 == 20
    now[0] += 1.0                                               # a second later: 10 more for that /48
    assert sum(r.admit(src(1000 + i)) for i in range(50)) == 10
    assert ipc.MeshAcceptRate.network("local") == "local"


def test_p2p1_batched_refusals_are_flushed_on_a_tick(nodes, monkeypatch):
    monkeypatch.setattr(ipc, "MESH_PREAUTH_FLUSH_S", 0.5)
    m = nodes("solo", start=False)
    m._preauth_refused("rate")                                  # the first: said at once
    m._preauth_refused("rate")
    m._preauth_refused("per_source")
    assert [e.get("count") for e in m.host.ev("mesh_preauth_refused")] == [1]
    assert wait_for(lambda: len(m.host.ev("mesh_preauth_refused")) == 3, timeout=3)   # no further refusal needed
    assert sorted((e["reason"], e["count"]) for e in m.host.ev("mesh_preauth_refused")[1:]) == \
        [("per_source", 1), ("rate", 1)]
    m.deadlines.stop()


def test_p2p1_eviction_and_the_deadline_only_shut_down_and_stop_ends_handshakes(nodes):
    """#2249 review: the eviction and the hello deadline shutdown(SHUT_RDWR) the socket; the worker closes it.
    stop() ends every handshake still in flight at once."""
    x, y = socket.socketpair()
    held = [x]
    pre = ipc.MeshPreAuth(1, 1)
    assert pre.admit("a", held) is not None
    assert pre.admit("b", [y]) is not None                      # evicts the first
    assert ipc.MeshPreAuth.evicted(held) and x.fileno() != -1   # shut down, not closed
    assert y.recv(1) == b""                                     # the other end sees the shutdown
    x.close()
    m = nodes("alice", wants=False, timing={"hello_s": 30.0})
    port = m.listen_sock.getsockname()[1]
    c = socket.create_connection(("127.0.0.1", port), timeout=5)
    assert wait_for(lambda: m.preauth_tls.conns)
    t0 = time.monotonic()
    m.stop()
    c.settimeout(5)
    try:
        assert c.recv(1) == b""
    except ConnectionResetError:
        pass
    assert time.monotonic() - t0 < 3                           # not after hello_s
    assert wait_for(lambda: not m.serve_tls_pool.alive(), timeout=5)
    c.close()


def test_p2p1_the_serve_pool_refuses_when_full_and_a_worker_survives_an_exception():
    errs, done, gate = [], [], threading.Event()
    p = ipc.MeshServePool(2, 3, "t-pool", drop=lambda *a: done.append(("dropped",) + a), on_error=errs.append)

    def boom():
        raise ValueError("bad connection")
    assert p.submit(boom)
    assert wait_for(lambda: errs)
    assert p.submit(done.append, "after")                       # the same worker still serves
    assert wait_for(lambda: "after" in done)
    assert p.submit(gate.wait) and p.submit(gate.wait)          # both workers busy
    assert wait_for(lambda: p.idle == 0 and p.q.qsize() == 0)
    assert all(p.submit(done.append, i) for i in range(3))      # the queue holds 3
    assert not p.submit(done.append, "over")                    # full: refused
    assert len(p.threads) == 2
    p.stop()                                                    # queued jobs dropped, workers end
    gate.set()
    assert wait_for(lambda: not p.alive())
    assert [d for d in done if isinstance(d, tuple)] and not p.submit(done.append, "late")


def test_p2p1_hello_deadlines_share_one_thread_and_a_cancel_holds():
    d = ipc.MeshDeadlines(name="t-deadlines")
    fired = []
    h1 = d.add(0.05, lambda: fired.append(1))
    h2 = d.add(0.05, lambda: fired.append(2))
    h2.cancel()
    assert wait_for(lambda: fired == [1], timeout=2)
    time.sleep(0.1)
    assert fired == [1] and h1 is not h2
    assert len([t for t in threading.enumerate() if t.name == "t-deadlines"]) == 1
    d.stop()
    assert wait_for(lambda: not [t for t in threading.enumerate() if t.name == "t-deadlines"], timeout=3)


def test_2226_the_peer_view_says_whether_each_pair_is_open(nodes):
    """#2226: peers.json carries may_in / may_out for each peer (what `a4sx cell who` answers inside a cell)."""
    a, b = nodes("alice"), nodes("bob")
    assert link_between(a, b)
    p = pathlib.Path(a.ident.dir) / "peers.json"

    def row():
        try:
            doc = json.loads(p.read_text())
        except (OSError, ValueError):
            return None
        return next((r for r in doc.get("peers") or [] if r.get("instance_id") == b.iid and "may_in" in r), None)
    a.peer_view_at = -1e9
    a.write_peer_view()
    r = wait_for(row, timeout=10)
    assert r is not None and isinstance(r["may_in"], bool) and isinstance(r["may_out"], bool)
    assert a.peer_names.get(b.iid) == "bob"
