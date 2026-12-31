"""C12 mesh dial rules (Go ipc-proxy #3036 round 5, the review's BLOCKs): which candidates a cell dials cold (§8.1
rules 1, 2 and 5, v0.2 §8.1a LAN candidates), the tests-only loopback switch (both `allow_loopback` in --config
AND A4SX_IPC_TEST_MESH_LOOPBACK=1), the listener's pre-auth slots (§8.2, MeshPreAuth: 4 per source, 32 in all,
the oldest evicted), the in-band token refresh a peer re-verifies without a pin (§8.6, on_token), R1 (§26.7: the
launch mode at mint and the `_named` bits while unattended), and the registry's clock ahead of the cells (§4.8
step 4, MESH_SKEW_S).

Black box only. A "trap" is a TCP listener the test owns, named in a peer record the test puts into the fake
registry: a cell that dials a candidate shows up there as an accepted connection. Every negative case has a
positive control in the same scenario (a `direct` candidate the cell must dial), so "nothing came" means the cell
refused, not that the trap was never looked at.

LAN dialling itself (a site candidate inside one of the host's own counted prefixes) can't be shown black box on one
host: the cells share every own address, and mesh_site_source refuses a candidate that IS an own address. That
path is covered by the Go unit tests."""
from __future__ import annotations

import base64
import hashlib
import socket
import threading
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from ._proc import FAST, unwrap, wait_for
from .conftest import ALL_BITS
from tests._servers import Listener

TRAP_IID = "ins_" + "f" * 32        # the highest instance id: the cell under test is always the one that dials


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Trap:
    """A TCP listener that counts (and at once closes) every connection: a cell's dial attempt."""

    def __init__(self, host="127.0.0.2"):
        self.s = Listener()
        self.s.bind((host, 0))
        self.s.listen(64)
        self.host, self.port = host, self.s.getsockname()[1]
        self.hits = 0
        self.closed = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.closed:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            self.hits += 1
            c.close()

    def close(self):
        self.closed = True
        self.s.close()


def _trap_record(net, cands, seq=7):
    """A well-formed peer record of our own mesh (valid aid shape, a real key's pin), with these candidates; the
    site candidates get a real signature by that key over their address, port and `seq` (§8.1 rule 2)."""
    key = ed25519.Ed25519PrivateKey.generate()
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    out = []
    for c in cands:
        c = dict(c)
        if c.pop("sign", False):
            msg = "\n".join(["a4sx-mesh-site/1", net.mesh_id, TRAP_IID, c["addr"], str(c["port"]), str(seq)])
            c["sig"] = b64u(key.sign(msg.encode()))
        out.append(c)
    rec = {"mesh_id": net.mesh_id, "instance_id": TRAP_IID, "aid": "I" + b64u(hashlib.sha256(spki).digest()),
           "name": "trap", "pop_spki_s256": b64u(hashlib.sha256(spki).digest()), "role": "member",
           "presence": "online", "candidates": out, "relay_for_mesh": False, "seq": seq}
    with net.reg.cond:
        net.reg.records[(net.mesh_id, TRAP_IID)] = rec
        net.reg.cond.notify_all()
    return rec


def _site(trap, **kw):
    return {"kind": "tls", "addr": trap.host, "port": trap.port, "reach": "site", "net": "127.0.0.0/20", "sign": True,
            **kw}


# ---- §8.1 / §8.1a: which candidates are dialled cold ---------------------------------------------------------------
def test_only_direct_candidates_are_dialled_cold_and_site_ones_need_an_own_subnet(net, impl):
    """the review #3036 BLOCK (1). A signed `site` candidate outside every own counted prefix (loopback is never one:
    `lo` is excluded, §8.1 rule 5), a `site` one without `net`, a `tls` one without `reach` and a `punch` one with an
    address are never dialled; the `direct` one is (the control). The Go build before round 5 dialled every one of
    them that passed the address filter."""
    net.open()
    site, no_net, no_reach, punch, direct = (Trap() for _ in range(5))
    try:
        cell = net.cell("alice", impl)
        net.registered(cell)
        _trap_record(net, [
            _site(site),
            {k: v for k, v in _site(no_net).items() if k != "net"},
            {"kind": "tls", "addr": no_reach.host, "port": no_reach.port},
            {"kind": "tls", "addr": punch.host, "port": punch.port, "reach": "punch"},
            {"kind": "tls", "addr": direct.host, "port": direct.port, "reach": "direct"},
        ])
        assert wait_for(lambda: direct.hits >= 1, timeout=30), cell.stderr()[-2000:]
        time.sleep(2.0)                                    # a few more dial rounds (backoff_max_s is 1 s)
        assert (site.hits, no_net.hits, no_reach.hits, punch.hits) == (0, 0, 0, 0)
    finally:
        for t in (site, no_net, no_reach, punch, direct):
            t.close()


def test_loopback_candidates_need_both_the_config_switch_and_the_env(net, impl):
    """`allow_loopback` in --config alone, or A4SX_IPC_TEST_MESH_LOOPBACK=1 alone, never lets
    a cell dial a loopback candidate; both together do (the control)."""
    net.open()
    traps = {k: Trap() for k in ("env_only", "conf_only", "both")}
    try:
        cells = {
            "env_only": net.cell("eve", impl, mesh_extra={"allow_loopback": False}),
            "conf_only": net.cell("carl", impl, env={"A4SX_IPC_TEST_MESH_LOOPBACK": "0"}),
            "both": net.cell("bea", impl),
        }
        net.registered(*cells.values())
        # one record for all three cells: each dials every `direct` candidate its filter passes (none ever links);
        # the traps can't tell the dialling cells apart, so each cell's own events say whether it dialled
        _trap_record(net, [{"kind": "tls", "addr": t.host, "port": t.port, "reach": "direct"} for t in traps.values()])
        assert wait_for(lambda: traps["both"].hits >= 1, timeout=30)
        time.sleep(2.0)
        for k in ("env_only", "conf_only"):
            c = cells[k]
            assert not [e for e in c.events() if e.get("ev") in ("dial_ok", "dial_failed")
                        and e.get("peer") == TRAP_IID], (k, c.events()[-20:])
        both = cells["both"]
        assert wait_for(lambda: [e for e in both.events() if e.get("ev") == "dial_failed"
                                 and e.get("peer") == TRAP_IID], timeout=10)
    finally:
        for t in traps.values():
            t.close()


# ---- §8.2 MeshPreAuth ------------------------------------------------------------------------------------------------
def _listen_port(net, cell):
    rec = wait_for(lambda: net.reg.records.get((net.mesh_id, cell.iid())), timeout=30)
    assert rec, cell.stderr()[-2000:]
    for c in rec["candidates"]:
        if c.get("kind") == "tls" and c.get("reach") == "direct":
            return c["addr"], c["port"]
    raise AssertionError(rec)


def _conn(addr, port, src):
    s = socket.socket()
    s.bind((src, 0))
    s.connect((addr, port))
    s.settimeout(0.3)
    return s


def _closed(s, within=1.5):
    end = time.time() + within
    while time.time() < end:
        try:
            if s.recv(1) == b"":
                return True
        except socket.timeout:
            continue
        except OSError:
            return True
    return False


def test_the_listener_holds_four_unauthenticated_connections_per_source_and_32_in_all(net, impl):
    """A 5th idle connection from one source is shut at once while the first 4 wait for
    their hello; the 33rd in all (other sources, one /24 each so no per-network rate applies) evicts the oldest."""
    net.open()
    cell = net.cell("alice", impl, mesh_extra={"timing": dict(FAST, hello_s=10.0)})
    net.registered(cell)
    addr, port = _listen_port(net, cell)
    held = [_conn(addr, port, "127.0.0.1") for _ in range(4)]
    try:
        fifth = _conn(addr, port, "127.0.0.1")
        assert _closed(fifth), "a 5th pre-auth connection from one source was kept"
        assert not any(_closed(s, within=0.2) for s in held)
        assert wait_for(lambda: [e for e in cell.events("mesh_preauth_refused") if e.get("reason") == "per_source"],
                        timeout=10)
        more = [_conn(addr, port, f"127.0.{k}.1") for k in range(1, 8) for _ in range(4)]   # 4 + 28 = 32
        held += more
        assert not _closed(held[0], within=0.3)
        newest = _conn(addr, port, "127.0.9.1")                                             # the 33rd
        held.append(newest)
        assert _closed(held[0]), "the oldest pre-auth connection was not evicted"
        assert not _closed(newest, within=0.3) and not _closed(held[1], within=0.1)
    finally:
        for s in held:
            s.close()


# ---- §8.6 in-band token refresh ------------------------------------------------------------------------------------
def test_a_token_refresh_is_re_verified_without_a_pin_and_keeps_the_link(net, impls):
    """The re-verify of a link's refreshed member token takes no expected pin (on_token: verify_peer with the link's
    own SPKI); a Go build that passed none of NoPin there would close every link pin_mismatch at the first refresh."""
    net.open()
    t = {"timing": dict(FAST, token_refresh_s=2.0)}
    a, b = net.cell("alice", impls[0], mesh_extra=t), net.cell("bob", impls[1], mesh_extra=t)
    net.linked(a, b)
    assert wait_for(lambda: len(a.events("mesh_token_refreshed")) >= 2 and len(b.events("mesh_token_refreshed")) >= 2,
                    timeout=30), (a.events()[-10:], b.events()[-10:])
    assert a.mirror("bob") and b.mirror("alice")
    a.send("bob", "after two refreshes")
    assert wait_for(lambda: b.cc.got("after two refreshes"))
    assert not [e for e in a.events() + b.events() if e.get("code") == "pin_mismatch"]


# ---- §26.7 R1 ------------------------------------------------------------------------------------------------------
IN_NO_NAMED = 1 | 2 | 8 | 16     # out, in, reply_to, reply_from: no `_named` bit
NOT_GRANTED = "the mesh's access rules don't let this pair message"


def test_r1_an_unattended_launch_refuses_another_members_message_without_the_named_bit(net, impls):
    """the review #3029 R1, carried to the live runtime: the launch mode reaches the mint as the dict (never the raw flag
    string) with a launch id, and a cell launched unattended (permission_bypass) takes a message from another
    member's cell only with the `in_named` bit; launched attended it takes it with `in`."""
    a = net.cell("alice", impls[0])
    att = net.cell("bob", impls[1], mesh_extra={"launch": {"permission_bypass": False, "auto_allow_ipc": False}})
    una = net.cell("una", impls[1], mesh_extra={"launch": {"permission_bypass": True, "auto_allow_ipc": False}})
    net.grants(3, {(a, att): ALL_BITS, (att, a): IN_NO_NAMED, (a, una): ALL_BITS, (una, a): IN_NO_NAMED})
    for c, lm in ((att, {"permission_bypass": False, "auto_allow_ipc": False}),
                  (una, {"permission_bypass": True, "auto_allow_ipc": False})):
        # the registry records a mint on its own thread: wait for it, don't read it right after the start (C1 flake)
        mints = wait_for(lambda: [m for m in net.reg.mints if m.get("instance_id") == c.iid()], timeout=30)
        assert mints and all(m.get("launch_mode") == lm for m in mints), mints
        assert all(isinstance(m.get("launch_id"), str) and len(m["launch_id"]) == 22 for m in mints)
        assert all(m.get("features") == ["rules"] for m in mints)
    assert wait_for(lambda: [m for m in net.reg.mints if m.get("instance_id") == a.iid()], timeout=30)
    assert not [m for m in net.reg.mints if m.get("instance_id") == a.iid() and "launch_mode" in m]
    net.linked(a, att)
    net.linked(a, una)
    a.send("bob", "to the attended cell")
    a.send("una", "to the unattended cell")
    assert wait_for(lambda: att.cc.got("to the attended cell"))
    # the reason stays in the receiver's own log (§26.18): the wire, and so the sender, hear only `not_granted`
    assert wait_for(lambda: [e for e in una.events("gate_refused") if e.get("code") == "unattended"
                             and e.get("local_only") is True], timeout=20), una.events()[-20:]
    assert [e for e in una.events("drop") if e.get("reason") == "not_granted"]
    assert not [e for e in una.events("drop") if e.get("reason") == "unattended"]
    sent = wait_for(lambda: [e for e in a.events("sent") if e.get("to") == "una"])
    assert sent
    told = wait_for(lambda: [n for n in a.notices_for(sent[-1]["msg_id"]) if NOT_GRANTED in n])
    assert told and "unattended" not in told[0]
    time.sleep(0.5)
    assert una.cc.got("to the unattended cell") == []


# ---- §4.8 step 4: the registry's clock ahead -----------------------------------------------------------------------
def test_tokens_from_a_registry_clock_ahead_are_taken_within_the_skew_only(net, impls):
    """A registry 20 s ahead (inside MESH_SKEW_S, 30 s): the pair links and messages. 90 s ahead: each side refuses
    the other's member token (iat in the future), so no link, in both implementations alike."""
    net.open()
    net.reg.mint_offset = 20
    a, b = net.cell("alice", impls[0]), net.cell("bob", impls[1])
    net.linked(a, b)
    a.send("bob", "twenty seconds ahead")
    hit = wait_for(lambda: b.cc.got("twenty seconds ahead"))
    assert hit and unwrap(hit[0][3])["body"] == "twenty seconds ahead"
    net.reg.mint_offset = 90
    c, d = net.cell("carol", impls[0]), net.cell("dave", impls[1])
    time.sleep(8.0)
    assert not c.mirror("dave") and not d.mirror("carol")
