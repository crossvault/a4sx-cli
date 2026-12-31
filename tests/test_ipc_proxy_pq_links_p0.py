"""Post-quantum mesh links, slice P0 (2026-12-03; review round 1 of #2613): the §8.2 link TLS never overrides the
system's group list. A context whose ClientHello already offers X25519MLKEM768 is left alone, and so is one a crypto
policy configured without it. Only an OpenSSL whose built-in default predates the hybrid but that knows it gets the
hybrid in front of its current list (nothing dropped or re-added), and only with set_groups. The proxy says in its peer
record whether the hybrid is its first key share (`pq_tls`), read from its own in-memory ClientHello. A registry that
refuses the field gets records without it for an hour. Every link carries its key exchange (read where Python reports
the negotiated group, else inferred and never printed as fact) into peers.json and `a4sx cell diagnose`."""
from __future__ import annotations

import json
import pathlib
import ssl
import struct
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import (MESH, clean_store, ipc, link_between, nodes, reg, rec_of,  # noqa: E402,F401
                                 via_trio, wait_for)
from test_cli_cell_diagnose import PARSER, _snapshot, amdx, host  # noqa: E402,F401

T = {
    "hybrid": "key exchange: hybrid post-quantum ({group})",
    "hybrid_prepend": ("key exchange: hybrid post-quantum ({group}): a4sx added the hybrid group because this host's "
                       "OpenSSL default doesn't offer it"),
    "pq": "key exchange: post-quantum ({group})",
    "classical_group": ("key exchange: classical ({group}): recorded traffic could be decrypted by a future quantum "
                        "computer"),
    "classical": "key exchange: classical: recorded traffic could be decrypted by a future quantum computer",
    "classical_group_policy": ("key exchange: classical ({group}): this system's crypto policy doesn't allow the "
                               "hybrid group"),
    "classical_policy": "key exchange: classical: this system's crypto policy doesn't allow the hybrid group",
    "likely_hybrid": ("key exchange: probably hybrid post-quantum (X25519MLKEM768): both ends support it, but this "
                      "host can't confirm the negotiated group"),
    "unknown": ("key exchange: unknown (this host can't read it, and the peer doesn't say whether it can do "
                "post-quantum)"),
    "via": "key exchange: {kind}; the member in between can read these messages",
}


# ---- stand-ins ------------------------------------------------------------------------------------------------
X25519, P256, P384, X448, FF2048 = 0x001D, 0x0017, 0x0018, 0x001E, 0x0100
HYB, P256HYB, MLKEM1024 = 0x11EC, 0x11EB, 0x0202
OLD_DEFAULT = [X25519, P256, X448, 0x0019, P384, FF2048, 0x0101, 0x0102, 0x0103, 0x0104]   # OpenSSL 3.0's hello
NEW_DEFAULT = [HYB, X25519, P256, X448, P384, 0x0019, FF2048, 0x0101]                       # OpenSSL 3.5's hello


class _Ctx:
    """An SSLContext stand-in: `known` the group names its OpenSSL takes (None: no set_groups at all); `star`: it
    takes OpenSSL 3.5's `*` key-share marks; every set_groups call (also on throwaway contexts) lands in `log`."""

    def __init__(self, protocol=None, known=None, log=None, star=False):
        self.protocol, self.known, self.log, self.star = protocol, known, log if log is not None else [], star
        self.groups = "DEFAULT"
        if known is not None:
            self.set_groups = self._set_groups

    def _set_groups(self, s):
        self.log.append(s)
        for n in s.split(":"):
            if self.star:
                n = n.lstrip("*")
            if n.casefold() not in {k.casefold() for k in self.known}:
                raise ssl.SSLError(f"unknown group {n}")
        self.groups = s


def _ctx_type(**kw):
    class T_(_Ctx):
        def __init__(self, protocol=None):
            super().__init__(protocol, **kw)
    return T_


def _mod(ctx_type=_Ctx, version="OpenSSL 3.0.13 30 Jan 2024", info=(3, 0, 0, 13, 0)):
    return type("M", (), {"SSLContext": ctx_type, "PROTOCOL_TLS_CLIENT": 16, "CERT_NONE": 0,
                          "TLSVersion": ssl.TLSVersion, "OPENSSL_VERSION": version, "OPENSSL_VERSION_INFO": info})


OLD = _mod()
NEW = _mod(version="OpenSSL 3.5.4 30 Sep 2025", info=(3, 5, 0, 4, 0))
ALL_KNOWN = set(ipc.MESH_TLS_GROUP_NAMES.values())


def _hello_fn(groups, shares=None):
    return lambda _c: {"groups": list(groups), "shares": list(shares if shares is not None else groups[:1])}


# ---- groups: the system's list is never overridden --------------------------------------------------------------
def test_a_default_that_already_offers_the_hybrid_is_never_touched():
    log = []
    c = _ctx_type(known=ALL_KNOWN, log=log)()
    for mod in (OLD, NEW):
        assert ipc.mesh_ctx_prefer_pq(c, hello=_hello_fn(NEW_DEFAULT), mod=mod) is False
    assert log == [] and c.groups == "DEFAULT"                          # set_groups never called


def test_a_policy_without_the_hybrid_on_openssl_35_stays_as_it_is():
    for groups in ([P256, P384], [P256HYB, P256, P384], [X25519, P256]):   # FIPS-like, a policy's own hybrid, plain
        log = []
        c = _ctx_type(known=ALL_KNOWN, log=log)()
        assert ipc.mesh_ctx_prefer_pq(c, hello=_hello_fn(groups), mod=NEW) is False
        assert log == [] and c.groups == "DEFAULT"


def test_an_old_openssl_that_knows_the_hybrid_gets_it_in_front_of_its_current_list():
    log = []
    c, s = _ctx_type(known=ALL_KNOWN, log=log)(), _ctx_type(known=ALL_KNOWN, log=log)()
    assert ipc.mesh_ctx_prefer_pq(c, s, hello=_hello_fn(OLD_DEFAULT), mod=OLD) is True
    want = "X25519MLKEM768:" + ":".join(ipc.MESH_TLS_GROUP_NAMES[g] for g in OLD_DEFAULT)
    assert c.groups == s.groups == want                                 # nothing dropped, nothing re-added
    star = "*X25519MLKEM768:*X25519:" + ":".join(ipc.MESH_TLS_GROUP_NAMES[g] for g in OLD_DEFAULT[1:])
    assert set(log) <= {"X25519MLKEM768", star, want}    # the probe, the refused `*` form, the plain list


def test_with_the_key_share_syntax_x25519_keeps_its_share_next_to_the_hybrid():
    c = _ctx_type(known=ALL_KNOWN, star=True)()
    assert ipc.mesh_ctx_prefer_pq(c, hello=_hello_fn(OLD_DEFAULT), mod=OLD) is True
    assert c.groups.startswith("*X25519MLKEM768:*X25519:secp256r1:")
    assert c.groups.count("X25519") == 2 and len(c.groups.split(":")) == len(OLD_DEFAULT) + 1


@pytest.mark.parametrize("groups", [
    [P256HYB, X25519, P256],                  # a configured list with its own hybrid (a provider and a policy)
    [X25519, P256, P384],                     # openssl.cnf / crypto policies: a list, not the built-in default
    OLD_DEFAULT[:-1],                         # one group less than the default
    list(reversed(OLD_DEFAULT)),              # the same groups in another order
])
def test_a_configured_list_on_an_old_openssl_is_never_altered_even_with_a_provider(groups):
    log = []
    c = _ctx_type(known=ALL_KNOWN, log=log)()
    assert ipc.mesh_ctx_prefer_pq(c, hello=_hello_fn(groups), mod=OLD) is False
    assert log == [] and c.groups == "DEFAULT"


def test_only_an_openssl_whose_built_in_default_is_known_is_prepended():
    for mod in (NEW, _mod(version="OpenSSL 1.1.1w 11 Sep 2023", info=(1, 1, 1, 23, 15)),
                _mod(version="LibreSSL 3.8.2", info=(3, 0, 0, 0, 0))):
        c = _ctx_type(known=ALL_KNOWN)()
        assert ipc.mesh_ctx_prefer_pq(c, hello=_hello_fn(OLD_DEFAULT), mod=mod) is False and c.groups == "DEFAULT"


@pytest.mark.parametrize("groups", [
    [P256, P384],                 # FIPS-like (no X25519): never narrowed, never re-added: untouched
    [X25519, X448],               # no P-256
    [X25519, P256, 0x0042],       # a group we can't name
])
def test_no_narrowing_and_no_guessing(groups):
    c = _ctx_type(known=ALL_KNOWN)()
    assert ipc.mesh_ctx_prefer_pq(c, hello=_hello_fn(groups), mod=OLD) is False and c.groups == "DEFAULT"


def test_unreadable_hello_no_set_groups_or_an_unknown_group_leave_it_alone():
    assert ipc.mesh_ctx_prefer_pq(_ctx_type(known=ALL_KNOWN)(), hello=lambda _c: None, mod=OLD) is False
    assert ipc.mesh_ctx_prefer_pq(_Ctx(known=None), hello=_hello_fn(OLD_DEFAULT), mod=OLD) is False
    c = _ctx_type(known=ALL_KNOWN - {"X25519MLKEM768"})()
    assert ipc.mesh_ctx_prefer_pq(c, hello=_hello_fn(OLD_DEFAULT), mod=OLD) is False and c.groups == "DEFAULT"


def test_mismatched_get_groups_names_cant_narrow_the_list():
    """Review S1: a get_groups that answers in other spellings: we never read it, the list comes from the hello."""
    class G(_Ctx):
        def __init__(self, protocol=None):
            super().__init__(protocol, known=ALL_KNOWN)
            self.get_groups = lambda include_aliases=False: ["MLKEM512", "X25519MLKEM768", "SecP256r1MLKEM768"]
    c = G()
    assert ipc.mesh_ctx_prefer_pq(c, hello=_hello_fn(OLD_DEFAULT), mod=OLD) is True
    assert "X25519" in c.groups.split(":") and "secp256r1" in c.groups.split(":")
    assert ipc.mesh_ctx_prefer_pq(G(), hello=_hello_fn([HYB]), mod=OLD) is False   # never hybrid-only


# ---- capability: read from the hello, never from a version string -----------------------------------------------
@pytest.mark.parametrize("groups,shares,mod,want", [
    (NEW_DEFAULT, [HYB, X25519], NEW, {"pq": True, "offers": True, "pq_any": True, "policy": False, "prepended": False}),
    ([X25519, P256, HYB], [X25519], NEW, {"pq": False, "offers": True, "pq_any": True, "policy": False, "prepended": False}),
    ([P256, P384], [P256], NEW, {"pq": False, "offers": False, "pq_any": False, "policy": True, "prepended": False}),   # FIPS-like
    ([P256HYB, P256], [P256HYB], NEW, {"pq": False, "offers": False, "pq_any": True, "policy": False, "prepended": False}),
    (OLD_DEFAULT, [X25519], OLD, {"pq": False, "offers": False, "pq_any": False, "policy": False, "prepended": False}),
])
def test_what_the_local_tls_does(groups, shares, mod, want):
    assert ipc.mesh_tls_local(mod, hello=_hello_fn(groups, shares)) == want
    assert ipc.pq_tls_capable(mod, hello=_hello_fn(groups, shares)) is want["pq"]


def test_an_unreadable_hello_is_not_capable_whatever_the_version_says():
    assert ipc.pq_tls_capable(NEW, hello=lambda _c: None) is False                # review S4
    assert ipc.mesh_tls_local(NEW, hello=lambda _c: None)["policy"] is False


def test_policy_needs_an_openssl_that_knows_the_hybrid():
    known = _mod(_ctx_type(known=ALL_KNOWN))
    unknown = _mod(_ctx_type(known=ALL_KNOWN - {"X25519MLKEM768"}), "OpenSSL 3.5.4 30 Sep 2025", (3, 5, 0, 4, 0))
    assert ipc.mesh_tls_local(unknown, hello=_hello_fn([P256]))["policy"] is False
    # an old OpenSSL with set_groups and the group from a provider: the hybrid goes in front, so no policy, and pq
    loc = ipc.mesh_tls_local(known, hello=lambda c: ({"groups": [HYB] + OLD_DEFAULT, "shares": [HYB]}
                                                     if c.groups.startswith("X25519MLKEM768") else
                                                     {"groups": OLD_DEFAULT, "shares": [X25519]}))
    assert loc == {"pq": True, "offers": True, "pq_any": True, "policy": False, "prepended": True}


def test_the_policy_is_named_only_where_a_configured_list_leaves_the_hybrid_out():
    old_known = _mod(_ctx_type(known=ALL_KNOWN))
    old_unknown = _mod(_ctx_type(known=ALL_KNOWN - {"X25519MLKEM768"}))
    old_no_set = _mod(_Ctx)
    # a configured list (differs from the built-in default) and an OpenSSL that knows the hybrid: the policy
    assert ipc.mesh_tls_local(old_known, hello=_hello_fn([P256, P384]))["policy"] is True
    # the built-in default itself is no policy (here the hybrid goes in front instead)
    assert ipc.mesh_tls_local(old_known, hello=lambda c: (
        {"groups": [HYB] + OLD_DEFAULT, "shares": [HYB]} if c.groups != "DEFAULT"
        else {"groups": OLD_DEFAULT, "shares": [X25519]}))["policy"] is False
    # an OpenSSL that doesn't know the hybrid, or one we can't ask: never blamed on a policy
    assert ipc.mesh_tls_local(old_unknown, hello=_hello_fn([P256, P384]))["policy"] is False
    assert ipc.mesh_tls_local(old_no_set, hello=_hello_fn([P256, P384]))["policy"] is False
    assert ipc.mesh_tls_local(old_no_set, hello=_hello_fn(OLD_DEFAULT))["policy"] is False
    # OpenSSL >= 3.5: a hello without any ML-KEM group always comes from a configured list
    assert ipc.mesh_tls_local(NEW, hello=_hello_fn([X25519, P256]))["policy"] is True


def test_a_broken_ssl_module_is_not_capable():
    class Boom:
        def __init__(self, *a):
            raise RuntimeError("no")
    assert ipc.mesh_tls_local(_mod(Boom), hello=lambda _c: None) == {"pq": False, "offers": False, "pq_any": False,
                                                                       "policy": False, "prepended": False}


def _rec(body):
    return b"\x16\x03\x01" + struct.pack(">H", len(body)) + body


def _hello(groups, shares=(), split=0):
    """A TLS 1.3 ClientHello with supported_groups and key_share; `split`: over two records at that offset."""
    ext_groups = struct.pack(">H", 2 * len(groups)) + b"".join(struct.pack(">H", g) for g in groups)
    ks = b"".join(struct.pack(">HH", g, 32) + b"\x07" * 32 for g in shares)
    exts = struct.pack(">HH", 0x002B, 3) + b"\x02\x03\x04"                   # supported_versions
    exts += struct.pack(">HH", 0x000A, len(ext_groups)) + ext_groups
    exts += struct.pack(">HH", 0x0033, 2 + len(ks)) + struct.pack(">H", len(ks)) + ks
    body = b"\x03\x03" + b"\x11" * 32 + b"\x20" + b"\x22" * 32 + struct.pack(">H", 2) + b"\x13\x01" + b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return _rec(hs[:split]) + _rec(hs[split:]) if split else _rec(hs)


def test_the_hello_parser_reads_groups_and_key_shares():
    want = {"groups": [HYB, X25519, P256], "shares": [HYB, X25519]}
    assert ipc.mesh_hello_info(_hello([HYB, X25519, P256], [HYB, X25519])) == want
    assert ipc.mesh_hello_info(_hello([HYB, X25519, P256], [HYB, X25519], split=60)) == want   # two records
    assert ipc.mesh_hello_info(_hello([X25519], [])) == {"groups": [X25519], "shares": []}
    for junk in (b"", b"\x17\x03\x03\x00\x01x", _hello([X25519])[:20], b"\x16" + b"\x00" * 3, None, "x", 7,
                 _hello([HYB, X25519], [HYB], split=60)[:70]):
        assert ipc.mesh_hello_info(junk) is None


def test_the_hello_probe_on_this_hosts_openssl():
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    c.minimum_version = c.maximum_version = ssl.TLSVersion.TLSv1_3
    info = ipc.mesh_ctx_hello(c)
    assert info and info["groups"] and info["shares"] and info["shares"][0] in info["groups"]
    loc = ipc.mesh_tls_local()
    assert loc["offers"] is (HYB in info["groups"])
    assert loc["pq"] is (info["shares"][0] == HYB)
    if ssl.OPENSSL_VERSION_INFO[:2] < (3, 5):
        assert loc == {"pq": False, "offers": False, "pq_any": False, "policy": False, "prepended": False}


# ---- the negotiated group / the inference -----------------------------------------------------------------------
class _Sock:
    def __init__(self, g):
        self.group = lambda: g


def test_the_group_is_read_where_python_reports_it():
    assert ipc.mesh_link_group(_Sock("X25519MLKEM768")) == "X25519MLKEM768"
    assert ipc.mesh_link_group(_Sock(None)) is None
    assert ipc.mesh_link_group(object()) is None                            # Python < 3.15: no SSLSocket.group()

    def boom():
        raise OSError("closed")
    s = _Sock(None)
    s.group = boom
    assert ipc.mesh_link_group(s) is None


@pytest.mark.parametrize("name,want", [("X25519MLKEM768", "hybrid"), ("SecP256r1MLKEM768", "hybrid"),
                                       ("SecP384r1MLKEM1024", "hybrid"), ("MLKEM1024", "pq"), ("mlkem768", "pq"),
                                       ("p256_mlkem768", "hybrid"),
                                       ("x25519", "classical"), ("secp256r1", "classical"), ("prime256v1", "classical"),
                                       ("X448", "classical"), ("ffdhe2048", "classical"),
                                       ("brainpoolP256r1tls13", "classical"),
                                       ("x25519_kyber768", None), ("X25519Kyber768Draft00", None), ("frodo640aes", None),
                                       ("whatever", None), ("", None), (None, None)])
def test_group_classes(name, want):
    assert ipc.mesh_kex_of_group(name) == want


@pytest.mark.parametrize("group,local,peer,pq_any,want", [
    ("X25519MLKEM768", False, None, False, "hybrid"),     # read: the group decides, whatever the records say
    ("MLKEM1024", True, {"pq_tls": False}, False, "pq"),
    ("x25519", True, {"pq_tls": True}, False, "classical"),
    (None, True, {"pq_tls": True}, False, "likely_hybrid"),   # inferred: never "hybrid"
    (None, False, {"pq_tls": True}, False, "classical"),  # we don't use it
    (None, False, {"pq_tls": True}, True, "unknown"),     # ... but offer another ML-KEM group the peer may pick
    (None, True, {"pq_tls": False}, False, "unknown"),    # the peer's first share isn't it: not proof of classical
    (None, False, {"pq_tls": False}, False, "classical"),  # ... classical only when we can't do it either
    ("x25519_kyber768", True, {"pq_tls": True}, False, "likely_hybrid"),   # an unknown read name: inferred
    (None, True, {}, False, "unknown"),                   # the peer's record doesn't say
    (None, True, None, False, "unknown"),                 # no record (yet)
    (None, True, {"pq_tls": "yes"}, False, "unknown"),
])
def test_the_links_key_exchange(group, local, peer, pq_any, want):
    assert ipc.mesh_link_kex(group, local, peer, pq_any) == want


# ---- the record field -------------------------------------------------------------------------------------------
def test_the_record_says_pq_tls(nodes, reg):
    a = nodes("alice")
    assert wait_for(lambda: any("pq_tls" in p for p in reg.puts))
    assert all(p["pq_tls"] is a.pq_tls for p in reg.puts if "seq" in p)
    assert rec_of(reg, a)["pq_tls"] is a.pq_tls is ipc.pq_tls_capable()
    assert any(e.get("pq_tls") is a.pq_tls for e in a.host.ev("mesh_tls_groups"))


def test_a_registry_that_refuses_the_field_gets_records_without_it_for_an_hour(nodes, reg):
    reg.pq_tls = False
    a = nodes("alice", timing={"publish_gap_s": 0.0})
    rec = rec_of(reg, a)
    assert "pq_tls" not in rec and a.pq_tls_refused_until > ipc.time.monotonic() + 3500
    assert len(a.host.ev("pq_tls_refused")) == 1 and a.publish_error is None
    n = len(reg.puts)
    a.next_publish = 0.0
    a.publish()
    assert len(reg.puts) == n + 1 and "pq_tls" not in reg.puts[-1]          # one PUT, no refusal loop
    reg.pq_tls = True                                                        # the registry is upgraded
    a.pq_tls_refused_until = ipc.time.monotonic() - 1                        # ... and the hour is over
    a.publish()
    assert reg.puts[-1].get("pq_tls") is a.pq_tls and rec_of(reg, a).get("pq_tls") is a.pq_tls
    reg.pq_tls = False
    b = nodes("bob")                                                         # a new start asks at once
    assert wait_for(lambda: b.host.ev("pq_tls_refused"))


# ---- links still connect, and carry their key exchange ----------------------------------------------------------
def _view(m):
    m.write_peer_view()
    p = pathlib.Path(m.ident.dir) / "peers.json"
    return {r["instance_id"]: r for r in json.loads(p.read_text())["peers"]}


def test_links_connect_and_peers_json_says_the_key_exchange(nodes, reg):
    a, b = nodes("alice"), nodes("bob")
    la = link_between(a, b)
    assert la is not None, (a.host.events[-10:], b.host.events[-10:])
    # same host, same OpenSSL, both ends alike: inferred (never "hybrid" unless read)
    want = {"kex": "likely_hybrid" if a.pq_tls else ("unknown" if a.tls_local["pq_any"] else "classical")}
    if la.kex_group:                                # Python 3.15+: the group itself
        want = {"kex": ipc.mesh_kex_of_group(la.kex_group), "kex_group": la.kex_group}
    if want["kex"] == "classical" and a.tls_local["policy"]:
        want["kex_policy"] = True
    pick = ("kex", "kex_group", "kex_policy", "kex_via")
    assert wait_for(lambda: {k: v for k, v in _view(a).get(b.iid, {}).items() if k in pick} == want), _view(a)
    assert wait_for(lambda: {k: v for k, v in _view(b).get(a.iid, {}).items() if k in pick} == want), _view(b)
    ups = a.host.ev("mesh_link_up") + b.host.ev("mesh_link_up")
    assert ups and all(e.get("kex") in ipc.MESH_KEX_VALUES for e in ups)
    la.send({"v": 1, "op": "msg", "msg_id": "pq-1", "body": "hi"})
    assert wait_for(lambda: [f for p, f in b.host.frames if f.get("msg_id") == "pq-1"])


def test_inferred_hybrid_is_only_likely_and_follows_the_records(nodes, reg):
    a, b = nodes("alice", start=False), nodes("bob", start=False)
    a.pq_tls = b.pq_tls = True                       # as two OpenSSL >= 3.5 hosts would say
    a.start()
    b.start()
    assert a.started.wait(15) and b.started.wait(15)
    la = link_between(a, b)
    assert la is not None
    if la.kex_group:
        pytest.skip("this Python reads the negotiated group itself")
    assert wait_for(lambda: _view(a).get(b.iid, {}).get("kex") == "likely_hybrid"), _view(a)
    with a.lock:                                     # the peer's record stops saying it (an older client)
        a.peers[b.iid] = {k: v for k, v in a.peers[b.iid].items() if k != "pq_tls"}
    assert a.kex_of(b.iid) == {"kex": "unknown"}
    with a.lock:
        a.peers[b.iid] = dict(a.peers[b.iid], pq_tls=False)
    assert a.kex_of(b.iid) == {"kex": "unknown"}                # not proof of classical while we can do it
    a.tls_local = dict(a.tls_local, prepended=True)
    la.kex_group = "X25519MLKEM768"
    assert a.kex_of(b.iid) == {"kex": "hybrid", "kex_group": "X25519MLKEM768", "kex_prepend": True}
    la.kex_group = None
    a.tls_local = dict(a.tls_local, prepended=False)
    a.pq_tls = False
    a.tls_local = dict(a.tls_local, policy=False, pq_any=False)  # we can't, and no policy is why
    with a.lock:
        a.peers[b.iid] = dict(a.peers[b.iid], pq_tls=True)
    assert a.kex_of(b.iid) == {"kex": "classical"}
    a.tls_local = dict(a.tls_local, policy=True)                  # a configured list left the hybrid out here
    assert a.kex_of(b.iid) == {"kex": "classical", "kex_policy": True}
    la.kex_group = "x25519"                          # as Python 3.15 would read it
    assert a.kex_of(b.iid) == {"kex": "classical", "kex_group": "x25519", "kex_policy": True}
    la.kex_group = "X25519MLKEM768"
    assert a.kex_of(b.iid) == {"kex": "hybrid", "kex_group": "X25519MLKEM768"}
    assert a.kex_of("ins_" + "f" * 32) is None        # no link


def test_a_plain_via_session_carries_its_hop_and_the_via_mark(nodes, reg):
    a, b, r, sess = via_trio(nodes)
    assert a.vias.get(b.iid) is sess and b.iid not in a.direct
    hop = a.kex_of_link(sess.relay_link)
    assert hop["kex"] in ipc.MESH_KEX_VALUES
    assert a.kex_of(b.iid) == {**hop, "kex_via": True}
    assert wait_for(lambda: _view(a).get(b.iid, {}).get("kex_via") is True), _view(a)
    sess.relay_link.kex_group = "X25519MLKEM768"
    assert a.kex_of(b.iid) == {"kex": "hybrid", "kex_group": "X25519MLKEM768", "kex_via": True}


# ---- cell diagnose ----------------------------------------------------------------------------------------------
def test_the_approved_texts_are_exact(amdx):
    assert amdx.CELL_TEXT_DIAG_KEX == T


@pytest.mark.parametrize("row,line", [
    ({"kex": "hybrid", "kex_group": "X25519MLKEM768"}, T["hybrid"].format(group="X25519MLKEM768")),
    ({"kex": "hybrid", "kex_group": "SecP256r1MLKEM768"}, T["hybrid"].format(group="SecP256r1MLKEM768")),
    ({"kex": "hybrid", "kex_group": "X25519MLKEM768", "kex_prepend": True},
     T["hybrid_prepend"].format(group="X25519MLKEM768")),
    ({"kex": "likely_hybrid", "kex_prepend": True}, T["likely_hybrid"]),
    ({"kex": "classical", "kex_group": "x25519", "kex_prepend": True}, T["classical_group"].format(group="x25519")),
    ({"kex": "pq", "kex_group": "MLKEM1024"}, T["pq"].format(group="MLKEM1024")),
    ({"kex": "classical", "kex_group": "x25519"}, T["classical_group"].format(group="x25519")),
    ({"kex": "classical", "kex_group": "secp256r1"}, T["classical_group"].format(group="secp256r1")),
    ({"kex": "classical"}, T["classical"]),
    ({"kex": "classical", "kex_group": "secp256r1", "kex_policy": True},
     T["classical_group_policy"].format(group="secp256r1")),
    ({"kex": "classical", "kex_policy": True}, T["classical_policy"]),
    ({"kex": "likely_hybrid"}, T["likely_hybrid"]),
    ({"kex": "unknown"}, T["unknown"]),
    ({"kex": "hybrid"}, T["unknown"]),                              # a hybrid claim without its read group: never
    ({"kex": "classical", "kex_via": True}, T["via"].format(kind="classical")),
    ({"kex": "classical", "kex_group": "x25519", "kex_via": True}, T["via"].format(kind="classical (x25519)")),
    ({"kex": "hybrid", "kex_group": "X25519MLKEM768", "kex_via": True},
     T["via"].format(kind="hybrid post-quantum (X25519MLKEM768)")),
    ({"kex": "likely_hybrid", "kex_via": True}, T["via"].format(kind="probably hybrid post-quantum (X25519MLKEM768)")),
    ({"kex": "unknown", "kex_via": True}, T["via"].format(kind="unknown")),
])
def test_diagnose_says_the_links_key_exchange(amdx, host, row, line):
    pv = json.loads((host.kd / "peers.json").read_text())
    for p in pv["peers"]:
        p.update(row)
    (host.kd / "peers.json").write_text(json.dumps(pv))
    doc = _snapshot(amdx, host)
    peers = doc["meshes"][0]["peers"]
    assert all("kex" not in p for p in peers if not p.get("link"))   # only the peer with a link (relay)
    lines = amdx._cell_diag_report(doc, None, True)
    i = next(i for i, ln in enumerate(lines) if "peer-parser" in ln and "relay" in ln)
    assert lines[i + 1] == "      " + line
    assert sum(1 for ln in lines if "key exchange:" in ln) == 1


def test_diagnose_with_mixed_links(amdx, host):
    pv = json.loads((host.kd / "peers.json").read_text())
    pv["peers"][0].update(kex="likely_hybrid")
    pv["peers"][1].update(path="direct", kex="classical", kex_group="x25519")
    (host.kd / "peers.json").write_text(json.dumps(pv))
    doc = _snapshot(amdx, host)
    lines = [ln.strip() for ln in amdx._cell_diag_report(doc, None, True) if "key exchange:" in ln]
    assert sorted(lines) == sorted([T["likely_hybrid"], T["classical_group"].format(group="x25519")])


@pytest.mark.parametrize("bad", [{"kex": "eyJhbGciOiJFZERTQSJ9.x"}, {"kex": "hybrid ", "kex_group": "x"},
                                 {"kex": "classical", "kex_group": "203.0.113.9"}])
def test_diagnose_drops_what_isnt_a_known_value_or_a_plain_name(amdx, host, bad):
    pv = json.loads((host.kd / "peers.json").read_text())
    pv["peers"][0].update(bad)
    (host.kd / "peers.json").write_text(json.dumps(pv))
    doc = _snapshot(amdx, host)
    p = doc["meshes"][0]["peers"][0]
    assert "203.0.113.9" not in json.dumps(doc)
    if bad["kex"] == "classical":
        assert p.get("kex") == "classical" and "kex_group" not in p
    else:
        assert "kex" not in p
