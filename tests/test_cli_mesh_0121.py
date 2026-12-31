"""CLI 0.12.1: the rough edges the cross-host mesh dry run found against 0.12.0.

1. `mesh allow` names a session on another host (NAME@MESH, its member's name, its ins_… id, or its mesh aid)
   and writes one explicit aid pair — never a wildcard on that side.
2. `config set ipc.listen <port|addr:port>` (ports 1024-65535 only) and `ipc.public`.
3. NAT: a listener bound to every address behind a router port-forward publishes the forward's public end as a
   `direct` candidate; the registry still serves it only at an address it observed, after its probe (§8.1).
4. Tier (c): every refusal names the exact command that fixes it; `mesh unpair`, `logout --all`; with no local
   upstream the session may use ANTHROPIC_API_KEY. The spec's requirements themselves are unchanged.
"""
from __future__ import annotations

from tests._builders import load_python_module
import argparse
import ipaddress
import json
import os
import pathlib
import shlex
import socket
import types

import pytest

from tests.test_cli_mesh_registry import (MESH, OTHER, PINNED_KEY, SESSION, _store_pinned, amdx, host, la,  # noqa: F401
                                          ns, out_of, reg)

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_0121", cache=False)

HARNESS_VARS = ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "A4SX_HARNESS")
ALICE_AID = "I" + "A" * 43
ALICE2_AID = "I" + "B" * 43
CAROL_AID = "I" + "C" * 43
ALICE_INS = "ins_" + "a" * 32
ALICE2_INS = "ins_" + "b" * 32
CAROL_INS = "ins_" + "c" * 32
PUB = "93.184.216.34"          # a globally reachable IPv4 (the router's public address in these tests)


@pytest.fixture
def owner(reg, monkeypatch):
    """The owner's own terminal: no harness marker, test identities allowed."""
    for k in HARNESS_VARS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv(amdx.MESH_TEST_IDENTITY_ENV, "1")
    return reg


def members_reply(rows):
    return 200, {"members": rows, "next_cursor": None}


def member(name, *instances, status="active"):
    return {"member_id": "mbr_" + name, "display_name": name.title(), "role": "member", "status": status,
            "instances": [{"instance_id": i, "aid": a, "name": n, "status": "active"} for i, a, n in instances]}


def allow(a, b, **kw):
    base = dict(a=a, b=b, both=False, replies=None, duration=None, note=None, island=None, create_identity=True,
                config=None)
    base.update(kw)
    return types.SimpleNamespace(**base)


def flows():
    isl = amdx._mesh_island(None, create=False)
    return amdx._mesh_read_flows(amdx._mesh_flows_paths(isl)[0])["flows"]


# =====================================================================================================
# 1. mesh allow names the other host's session
# =====================================================================================================
def test_allow_names_a_session_on_another_host_through_the_sign_in(owner, capsys):
    owner.on("GET", rf"/meshes/{MESH}/members\?.*",
             members_reply([member("alice", (ALICE_INS, ALICE_AID, "alice")), member("carol", (CAROL_INS, CAROL_AID, "carol"))]))
    assert amdx.cmd_mesh_allow(allow("bob", f"alice@{MESH}", both=True)) == 0
    (f,) = flows()
    bob = amdx._mesh_identity("bob")["aid"]
    assert (f["from_aid"], f["to_aid"], f["direction"]) == (bob, ALICE_AID, "both")
    assert f["to_name"] == "alice" and f["note"] == f"mesh {MESH}"
    assert owner.calls[-1].auth == f"Bearer {SESSION}"
    out = out_of(capsys)
    # the success line names the session, its ids and its owner
    assert f"the other host's session 'alice' ({ALICE_INS}, {ALICE_AID}) — member 'Alice'" in out and MESH in out
    # the proxy reads the very same file: bob <-> alice's mesh aid, and an island '*' still never reaches it
    doc = json.loads(pathlib.Path(amdx._mesh_flows_paths(amdx._mesh_island(None))[0]).read_text())
    assert ipc.validate_flows_doc(doc)


def test_allow_by_member_name_instance_id_and_bare_aid(owner):
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("carol", (CAROL_INS, CAROL_AID, "laptop"))]))
    assert amdx.cmd_mesh_allow(allow("bob", f"Carol@{MESH}")) == 0          # the member's display name
    assert flows()[-1]["to_aid"] == CAROL_AID
    amdx.cmd_mesh_deny(types.SimpleNamespace(a="bob", b=f"{CAROL_INS}@{MESH}", flow_id=None, island=None, config=None))
    assert flows() == []
    assert amdx.cmd_mesh_allow(allow(ALICE_AID, "bob")) == 0                # a bare mesh aid, as given
    (f,) = flows()
    assert f["from_aid"] == ALICE_AID and "from_name" not in f


def test_an_ambiguous_name_is_refused_and_each_session_is_named(owner):
    owner.on("GET", rf"/meshes/{MESH}/members\?.*",
             members_reply([member("alice", (ALICE_INS, ALICE_AID, "alice"), (ALICE2_INS, ALICE2_AID, "alice"))]))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_allow(allow("bob", f"alice@{MESH}"))
    msg = str(e.value.code)
    assert "matches 2 sessions" in msg
    assert f"a4sx mesh allow bob {ALICE_INS}@{MESH}" in msg and f"a4sx mesh allow bob {ALICE2_INS}@{MESH}" in msg
    assert flows() == []


@pytest.mark.parametrize("a,b", [("*", f"alice@{MESH}"), (f"alice@{MESH}", "*"), (f"a@{MESH}", f"b@{MESH}")])
def test_no_wildcard_and_no_two_remote_sides(owner, a, b):
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("alice", (ALICE_INS, ALICE_AID, "alice"))]))
    with pytest.raises(SystemExit, match="can't be paired with a session on another host|name your agent on one side"):
        amdx.cmd_mesh_allow(allow(a, b))
    assert owner.calls == []


def test_an_unknown_session_names_where_it_looked_and_how_to_fix_it(owner):
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("carol", (CAROL_INS, CAROL_AID, "carol"))]))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_allow(allow("bob", f"alice@{MESH}"))
    msg = str(e.value.code)
    assert "no session 'alice'" in msg and "your sign-in" in msg and "Sessions seen: carol" in msg
    assert f"a4sx launch --mesh {MESH}" in msg


def test_signed_out_the_pinned_key_finds_your_own_sessions_by_mesh_name(owner, monkeypatch):
    monkeypatch.delenv("A4SX_SESSION")
    _store_pinned(name="xhost-test")
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("me", (ALICE_INS, ALICE_AID, "alice"))]))
    assert amdx.cmd_mesh_allow(allow("bob", "alice@xhost-test", both=True)) == 0
    assert flows()[0]["to_aid"] == ALICE_AID
    assert owner.calls and all(c.auth == f"Bearer {PINNED_KEY}" for c in owner.calls)
    assert any(c.path.startswith(f"/meshes/{MESH}/members") for c in owner.calls)
    assert not os.path.exists(amdx.SESSION_FILE)                            # nothing was stored


def test_signed_out_the_peer_view_names_a_session_only_by_its_exact_id(owner, monkeypatch, tmp_path, capsys):
    """The real proxy writes peers.json into its key dir. Signed out, a NAME found only there is refused (#1702
    B2: its owner is unverified, and the real "carol" may just be offline); its exact ins_ id is accepted."""
    monkeypatch.delenv("A4SX_SESSION")
    host_ = types.SimpleNamespace(agent="bob", mesh_aids=set(), event=lambda *a, **k: None)
    m = ipc.MeshMode(host_, {"mesh_id": MESH, "tier": "reduced", "registry": "https://registry.example",
                             "key": "a4sx_lib_" + "t" * 32, "key_root": amdx._mesh_key_root(), "agent": "bob"})
    m.peers = {CAROL_INS: {"mesh_id": MESH, "instance_id": CAROL_INS, "aid": CAROL_AID, "name": "carol"},
               "ins_" + "f" * 32: {"mesh_id": OTHER, "instance_id": "ins_" + "f" * 32, "aid": ALICE2_AID, "name": "x"}}
    m.write_peer_view()
    view = pathlib.Path(amdx._mesh_key_root(), "bob", "mesh", MESH, "peers.json")
    assert view.stat().st_mode & 0o777 == 0o600
    doc = json.loads(view.read_text())
    assert [p["aid"] for p in doc["peers"]] == [CAROL_AID]                  # same-mesh only, no addresses
    assert set(doc["peers"][0]) == {"instance_id", "aid", "name", "lan", "may_in", "may_out"} and doc["peers"][0]["lan"] is False
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_allow(allow("bob", f"carol@{MESH}", both=True))
    msg = str(e.value.code)
    assert "owner unverified, so a name isn't enough" in msg
    assert f"a4sx mesh allow bob {CAROL_INS}@{MESH} --both" in msg and CAROL_AID in msg and "a4sx login" in msg
    assert amdx.cmd_mesh_allow(allow("bob", f"{CAROL_INS}@{MESH}", both=True)) == 0
    assert flows()[0]["to_aid"] == CAROL_AID
    assert "owner unknown" in out_of(capsys)
    assert owner.calls == []                                                # no key, no sign-in: no registry call


def test_mesh_peers_signed_out_shows_your_sessions_and_what_the_proxy_saw(owner, monkeypatch, capsys):
    monkeypatch.delenv("A4SX_SESSION")
    _store_pinned()
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("me", (ALICE_INS, ALICE_AID, "alice"))]))
    assert amdx.cmd_mesh_peers_registry(ns(mesh=MESH)) == 0
    out = out_of(capsys)
    assert ALICE_AID in out and f"a4sx mesh allow <your agent> <cell>@{MESH}" in out   # #1999: a cell, not ins_


def test_the_flows_the_cli_writes_gate_the_proxy_as_one_explicit_pair(owner):
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("alice", (ALICE_INS, ALICE_AID, "alice"))]))
    amdx.cmd_mesh_allow(allow("bob", f"alice@{MESH}"))
    bob = amdx._mesh_identity("bob")["aid"]
    entries = ipc.validate_flows_doc(json.loads(pathlib.Path(amdx._mesh_flows_paths(amdx._mesh_island(None))[0]).read_text()))
    me = (bob, "bob")
    lets = [f for f in entries if ipc._side(f, "from", me) and ipc._side(f, "to", (ALICE_AID, None))]
    assert len(lets) == 1 and lets[0]["direction"] == "one-way"
    assert not ipc._side(lets[0], "to", (CAROL_AID, None))                 # no other mesh session


# =====================================================================================================
# 2. config set ipc.listen / ipc.public
# =====================================================================================================
def cfg_set(key, value):
    return amdx.cmd_config(types.SimpleNamespace(action="set", key=key, value=value, config=None))


def cfg_ipc():
    return (json.loads(pathlib.Path(amdx._config_path()[0]).read_text()).get("ipc") or {})


@pytest.mark.parametrize("value,stored", [("47800", "[::]:47800"), ("0.0.0.0:47800", "0.0.0.0:47800"),
                                          ("[::]:1024", "[::]:1024"), ("192.0.2.7:65535", "192.0.2.7:65535"),
                                          ("[2001:db8::1]:47800", "[2001:db8::1]:47800"),
                                          # P2P phase 1: a range, one port per cell; a range of one is a port
                                          ("47800-47863", "[::]:47800-47863"), ("47800-47800", "[::]:47800"),
                                          ("0.0.0.0:47800-47803", "0.0.0.0:47800-47803"),
                                          ("[2001:db8::1]:1024-1087", "[2001:db8::1]:1024-1087")])
def test_config_set_ipc_listen(reg, value, stored, capsys):
    assert cfg_set("ipc.listen", value) == 0
    assert cfg_ipc()["listen"] == stored
    assert "forward TCP" in out_of(capsys)


@pytest.mark.parametrize("value", ["80", "1023", "65536", "0", "99999", "1.2.3.4", "1.2.3.4:80", "host:47800",
                                   "::1", "1.2.3.4:47800:1", "[::1]", "224.0.0.1:47800", "47800x", "-1",
                                   "47800-47864", "47801-47800", "1000-1030", "65535-65536", "47800-", "-47800",
                                   "host:47800-47801", "224.0.0.1:47800-47801"])
def test_config_set_ipc_listen_refuses_anything_else(reg, value):
    assert cfg_set("ipc.listen", value) == 1
    assert "listen" not in cfg_ipc() if os.path.exists(amdx._config_path()[0]) else True


def test_config_set_ipc_listen_off_removes_it_and_a_bad_file_stops_the_launch(reg):
    assert cfg_set("ipc.listen", "47800") == 0
    assert cfg_set("ipc.listen", "off") == 0 and "listen" not in cfg_ipc()
    with pytest.raises(amdx.ConfigError, match="1024-65535"):
        amdx._validate_config({"version": 1, "ipc": {"listen": "0.0.0.0:80"}})


@pytest.mark.parametrize("value,ok", [(PUB, True), (f"{PUB}:47801", True), ("[2a02:6b8::1:2]:47800", True),
                                      ("192.168.1.10", False), ("10.0.0.1:47800", False), ("100.64.0.1", False),
                                      ("127.0.0.1", False), (f"{PUB}:80", False), ("fe80::1", False),
                                      ("2001:db8::1", False), ("example.com", False)])
def test_config_set_ipc_public_accepts_only_a_public_literal(reg, value, ok):
    assert cfg_set("ipc.public", value) == (0 if ok else 1)


@pytest.mark.parametrize("old", ["::ffff:8.8.8.8", "192.88.99.1:47801", "64:ff9b::a00:1", "2606:4700::1%x"])
def test_a_stored_ipc_public_that_is_refused_now_stops_nothing(reg, tmp_path, monkeypatch, capsys, old):
    """Saved by an earlier version: ignored with one notice that says how to remove it; only setting it is refused."""
    path = pathlib.Path(amdx._config_path()[0])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "ipc": {"listen": "[::]:47800", "public": old}}), encoding="utf-8")

    def said():
        monkeypatch.setattr(amdx, "_IPC_PUBLIC_WARNED", set(), raising=False)   # as in a new process
        return capsys.readouterr()
    said()
    notice = (f"a4sx: ipc.public ({old}) isn't an address other cells can reach, so a4sx ignores it. "
              "`a4sx config set ipc.public off` removes it.\n")
    assert amdx.cmd_config(types.SimpleNamespace(action="show", config=None)) == 0
    out = said()
    assert out.err == notice and json.loads(out.out)["ipc"]["public"] == old
    assert cfg_set("ipc.name", "abc") == 0 and cfg_ipc() == {"listen": "[::]:47800", "public": old, "name": "abc"}
    assert said().err.count(notice) == 1
    pre = {"mesh": {"tier": "reduced", "key": str(_store_pinned()), "mesh_id": MESH, "registry": "https://r.example"},
           "cfg": amdx._load_config(types.SimpleNamespace(config=None)), "name": "alice"}
    argv, fds, _tick = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    assert "--mesh-public" not in argv and argv[argv.index("--mesh-listen") + 1] == "[::]:47800"
    assert said().err.count(notice) == 1
    assert cfg_set("ipc.public", old) == 1 and "not saved" in said().err and cfg_ipc()["public"] == old
    assert cfg_set("ipc.public", "off") == 0 and notice not in said().err and "public" not in cfg_ipc()


@pytest.mark.parametrize("old,shown", [("fe80::1%eth0", "fe80::1%eth0"), ("fe80::1%\x1b[31mred", "fe80::1%[31mred"),
                                       ("fe80::1%a\u200fb", "fe80::1%ab"), ("fe80::1%a\nb", "fe80::1%ab")])
def test_a_refused_ipc_public_is_named_in_visible_characters_on_one_line(reg, tmp_path, monkeypatch, capsys, old, shown):
    """The part behind "%" may hold any character. One start checks the config and builds the launch: one notice."""
    monkeypatch.setattr(amdx, "_IPC_PUBLIC_WARNED", set())
    raw = {"version": 1, "ipc": {"listen": "[::]:47800", "public": old}}
    pre = {"mesh": {"tier": "reduced", "key": str(_store_pinned()), "mesh_id": MESH, "registry": "https://r.example"},
           "cfg": amdx._validate_config(raw), "name": "alice"}
    assert capsys.readouterr().err == (
        f"a4sx: ipc.public ({shown}) isn't an address other cells can reach, so a4sx ignores it. "
        "`a4sx config set ipc.public off` removes it.\n")
    for _ in range(2):
        amdx._validate_config(raw)
        argv, fds, _tick = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
        for fd in fds:
            os.close(fd)
        assert "--mesh-public" not in argv
    assert "ipc.public" not in capsys.readouterr().err
    assert cfg_set("ipc.public", old) == 1
    err = capsys.readouterr().err
    assert err.endswith(f" ({shown} is not a public address)\n") and err.count("\n") == 1


def test_launch_hands_the_listener_and_the_public_end_to_the_proxy(reg, tmp_path):
    cfg = amdx._validate_config({"version": 1, "ipc": {"listen": "[::]:47800", "public": PUB}})
    key = _store_pinned()
    pre = {"mesh": {"tier": "reduced", "key": str(key), "mesh_id": MESH, "registry": "https://r.example"},
           "cfg": cfg, "name": "alice"}
    argv, fds, _tick = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    assert argv[argv.index("--mesh-listen") + 1] == "[::]:47800"
    assert argv[argv.index("--mesh-public") + 1] == PUB
    # the shipped proxy takes exactly these flags
    a = types.SimpleNamespace(mesh_listen="[::]:47800", mesh_public=PUB)
    assert ipc.mesh_parse_public(a.mesh_public) == (PUB, None)


@pytest.mark.parametrize("cap", [True, False])
def test_p2p1_launch_hands_a_range_only_to_a_proxy_that_takes_one(reg, tmp_path, monkeypatch, capsys, cap):
    cfg = amdx._validate_config({"version": 1, "ipc": {"listen": "47800-47803", "public": f"{PUB}:47000"}})
    key = _store_pinned()
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, "proxy-x", {"listen_range": True} if cap else {})
    monkeypatch.setattr(amdx, "_IPC_LISTEN_RANGE_WARNED", [])
    pre = {"mesh": {"tier": "reduced", "key": str(key), "mesh_id": MESH, "registry": "https://r.example"},
           "cfg": cfg, "name": "alice", "proxy_path": "proxy-x"}
    for _ in range(2):
        argv, fds, _tick = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
        for fd in fds:
            os.close(fd)
        assert argv[argv.index("--mesh-listen") + 1] == ("[::]:47800-47803" if cap else "[::]:47800")
        assert argv[argv.index("--mesh-public") + 1] == f"{PUB}:47000"     # the forward's base port
        assert ipc.mesh_parse_listen(argv[argv.index("--mesh-listen") + 1]) == (
            ("::", 47800, 47803) if cap else ("::", 47800, 47800))
    err = capsys.readouterr().err
    assert err.count("only one cell on this host can take direct connections") == (0 if cap else 1)   # once
    assert ("a4sx update" in err) is (not cap)
    assert ipc.mesh_capabilities()["listen_range"] is True


# =====================================================================================================
# 3. NAT: the forwarded public end, refused unless the registry observed it, said once when unverified
# =====================================================================================================
@pytest.fixture
def node(tmp_path, monkeypatch, capsys):
    made = []

    def make(listen=("127.0.0.1", 0), public=(PUB, None), prefixes=None):
        host_ = types.SimpleNamespace(agent="alice", mesh_aids=set(), event=lambda *a, **k: None,
                                      harness_present=True)
        m = ipc.MeshMode(host_, {"mesh_id": MESH, "tier": "reduced", "registry": "https://registry.example",
                                 "key": "a4sx_lib_" + "t" * 32, "key_root": str(tmp_path / "keys"), "agent": "alice",
                                 "listen": listen, "public": public, "allow_loopback": True})
        m.iid = "ins_" + "1" * 32
        if prefixes is not None:
            monkeypatch.setattr(ipc, "mesh_own_prefixes", lambda allowed=(): prefixes)
        m._open_listeners()
        made.append(m)
        return m
    yield make
    for m in made:
        m.stopped = True
        if m.listen_sock is not None:
            m.listen_sock.close()


def _direct(m):
    return [c for c in m.candidates(1, sign=False) if c.get("reach") == "direct"]


def test_behind_nat_the_forwarded_public_end_is_a_direct_candidate(node):
    m = node(listen=("0.0.0.0", 0), prefixes=[("eth0", ipaddress.ip_address("192.168.1.20"),
                                                ipaddress.ip_network("192.168.1.0/24"))])
    port = m.listen_sock.getsockname()[1]
    assert _direct(m) == [{"kind": "tls", "addr": PUB, "port": port, "reach": "direct"}]   # the private one: never


def test_a_forward_to_another_external_port_is_published_with_that_port(node):
    m = node(listen=("0.0.0.0", 0), public=(PUB, 47801), prefixes=[])
    assert _direct(m) == [{"kind": "tls", "addr": PUB, "port": 47801, "reach": "direct"}]


def test_without_ipc_public_nothing_is_guessed_and_the_fix_is_named(node, capsys):
    m = node(listen=("0.0.0.0", 0), public=None, prefixes=[("eth0", ipaddress.ip_address("192.168.1.20"),
                                                             ipaddress.ip_network("192.168.1.0/24"))])
    assert _direct(m) == []
    m._call = lambda *a, **k: (200, {"record": {}, "unverified": []})
    m.token = "t"
    assert m.publish()
    assert "a4sx config set ipc.public <your public IP>" in capsys.readouterr().err


def test_an_ipv4_listener_never_publishes_its_ipv6_addresses(node):
    v6 = ipaddress.ip_address("2a02:6b8::1:2")
    m = node(listen=("0.0.0.0", 0), public=None,
             prefixes=[("eth0", ipaddress.ip_address("81.2.69.160"), ipaddress.ip_network("81.2.69.0/24")),
                       ("eth0", v6, ipaddress.ip_network("2a02:6b8::/64"))])
    assert [c["addr"] for c in _direct(m)] == ["81.2.69.160"]


def test_a_dual_stack_listener_publishes_both_families(node):
    if not socket.has_ipv6:
        pytest.skip("no IPv6 here")
    v6 = ipaddress.ip_address("2a02:6b8::1:2")
    m = node(listen=("::", 0), public=None,
             prefixes=[("eth0", ipaddress.ip_address("81.2.69.160"), ipaddress.ip_network("81.2.69.0/24")),
                       ("eth0", v6, ipaddress.ip_network("2a02:6b8::/64"))])
    if m.listen_sock is None:
        pytest.skip("IPv6 sockets are not available here")
    host_ = m.listen_sock.getsockname()[0]
    want = ["81.2.69.160", str(v6)] if host_ == "::" and m.listen_dual else ["81.2.69.160"]
    assert sorted(c["addr"] for c in _direct(m)) == sorted(want)


def test_an_address_the_registry_did_not_observe_is_dropped_and_the_rest_published(node, capsys):
    m = node()
    m.token = "t"
    bodies = []

    def call(method, path, body=None, **kw):
        bodies.append(body)
        pub_i = next((i for i, c in enumerate(body["candidates"]) if c.get("addr") == PUB), None)
        if pub_i is not None:
            e = ipc.MeshError("bad_endpoint", "Not an endpoint.")
            e.status, e.details = 400, {"index": pub_i}
            raise e
        return 200, {"record": {}, "unverified": []}
    m._call = call
    assert m.publish()
    assert len(bodies) == 2 and m.public_refused
    assert all(c.get("addr") != PUB for c in bodies[1]["candidates"]) and bodies[1]["candidates"]
    err = capsys.readouterr().err
    assert f"the registry did not take {PUB}" in err and "a4sx config set ipc.public" in err
    assert m.publish() and len(bodies) == 3                                 # never offered again this session


def test_a_forward_the_probe_could_not_reach_is_said_once_with_the_fix(node, capsys):
    m = node()
    m.token = "t"
    port = m.listen_sock.getsockname()[1]

    def call(method, path, body=None, **kw):
        i = next(i for i, c in enumerate(body["candidates"]) if c.get("addr") == PUB)
        return 200, {"record": {}, "unverified": [i]}
    m._call = call
    m.publish(); m.publish()
    err = capsys.readouterr().err
    assert err.count(f"could not reach {PUB}:{port}") == 1 and f"to port {port} of this host" in err


@pytest.mark.parametrize("value,want", [(PUB, (PUB, None)), (f"{PUB}:47801", (PUB, 47801)),
                                        ("[2a02:6b8::1:2]:47800", ("2a02:6b8::1:2", 47800)), ("10.1.2.3", None),
                                        (f"{PUB}:80", None), ("fd00:ec2::254", None), ("169.254.169.254", None)])
def test_the_proxy_applies_the_dial_filter_to_the_public_end(value, want):
    assert ipc.mesh_parse_public(value) == want


# =====================================================================================================
# 4. Tier (c): the requirements stay, every refusal names its command
# =====================================================================================================
def test_reduced_without_a_key_names_the_pair_command_with_the_real_mesh_id(host):
    with pytest.raises(amdx.ConfigError) as e:
        amdx._mesh_preflight(la(mesh_reduced_isolation=True), None)
    assert f"\n  a4sx mesh pair --pinned {MESH}" in str(e.value)


def test_a_key_of_another_mesh_names_the_unpair_command_for_that_mesh(host):
    _store_pinned()
    _store_pinned(mesh=OTHER)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._mesh_preflight(la(mesh_reduced_isolation=True), None)
    assert f"\n  a4sx mesh unpair --pinned {OTHER}" in str(e.value)


def test_the_flag_is_still_required_and_the_preflight_prints_the_launch_line(host, capsys):
    _store_pinned()
    with pytest.raises(amdx.ConfigError, match="--mesh-reduced-isolation"):
        amdx._mesh_preflight(la(agent_as="alice"), None)
    assert amdx.cmd_launch_mesh_preflight(la(agent_as="alice"), None) == 0
    assert f"Start it with: a4sx launch --mesh {MESH} --as alice --mesh-reduced-isolation" in out_of(capsys)


def test_preflight_json_lists_the_fix_commands(host, capsys):
    pathlib.Path(amdx.SESSION_FILE).write_text(SESSION)
    assert amdx.cmd_launch_mesh_preflight(la(json=True), None) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ready"] is False and out["fix"] == ["a4sx logout", f"a4sx mesh pair --pinned {MESH}"]


def test_unpair_revokes_and_removes_exactly_that_key(host, capsys):
    k = _store_pinned()
    other = _store_pinned(mesh=OTHER)
    host.on("POST", "/library/keys/self/revoke", (200, {"status": "revoked"}))
    assert amdx.cmd_mesh_unpair(types.SimpleNamespace(pinned=OTHER, list=False)) == 0
    assert host.calls[-1].auth == f"Bearer {PINNED_KEY}"
    assert not other.exists() and not pathlib.Path(str(other)[:-4] + ".json").exists() and k.exists()
    assert amdx._mesh_preflight(la(mesh_reduced_isolation=True), None)["ready"]
    assert PINNED_KEY not in out_of(capsys)


def test_logout_all_removes_the_saved_api_key_and_the_old_dir_copies(host, capsys):
    pathlib.Path(amdx.SESSION_FILE).write_text(SESSION)
    pathlib.Path(amdx.APIKEY_FILE).write_text("sk-x")
    os.makedirs(amdx.OLD_CFG_DIR)
    pathlib.Path(amdx.OLD_CFG_DIR, "apikey").write_text("sk-y")
    host.on("POST", "/auth/logout", (200, {}))
    amdx.cmd_logout(types.SimpleNamespace(all=True))
    k = _store_pinned()
    assert amdx._mesh_stored_credentials(None, allow_key=str(k)) == []
    assert "sk-x" not in out_of(capsys)


def test_plain_logout_keeps_the_saved_api_key(host):
    pathlib.Path(amdx.APIKEY_FILE).write_text("sk-x")
    host.on("POST", "/auth/logout", (200, {}))
    amdx.cmd_logout(types.SimpleNamespace(all=False))
    assert os.path.exists(amdx.APIKEY_FILE)


def test_tier_c_without_a_local_upstream_uses_anthropic_api_key(host, monkeypatch, capsys):
    _store_pinned()
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    monkeypatch.delenv("A4SX_SESSION")
    monkeypatch.delenv("A4SX_REASONING_KIND", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
    monkeypatch.setitem(amdx.DEFAULT_PROFILE, "base_url", "")              # no ANTHROPIC_BASE_URL on this host
    seen = {}

    def stop(a, cfg, rp, cp, flags=None):
        raise SystemExit("stop-at-ipc-preflight")
    monkeypatch.setattr(amdx, "_ipc_preflight", stop)
    real = amdx._resolve_launch

    def resolve(a, cfg):
        prof, src, sh = real(a, cfg)
        seen.update(prof)
        return prof, src, sh
    monkeypatch.setattr(amdx, "_resolve_launch", resolve)
    a = types.SimpleNamespace(seed_only=False, set_api_key=None, preflight=False, mesh=MESH, ipc_proxy=None,
                              explain=False, no_sandbox=False, mesh_reduced_isolation=True, config=None,
                              harness=None, reasoning_proxy=None, model=None, upstream=None, router_tenant=None,
                              profile=None, agent_as="alice", session=None, passthrough=[], trust_base=False,
                              from_compact=False)
    with pytest.raises(SystemExit, match="stop-at-ipc-preflight"):
        amdx.cmd_launch(a)
    assert seen["kind"] == "anthropic" and seen["base_url"] == "https://api.anthropic.com"
    assert "A4SX_REASONING_KIND" not in os.environ   # #1984: cmd_launch never mutates os.environ
    assert host.calls == []
    err = out_of(capsys)
    assert "uses the Anthropic API (or ANTHROPIC_BASE_URL, when set) with ANTHROPIC_API_KEY" in err
    assert "sk-ant-x" not in err


def test_the_stop_notice_names_the_commands_in_both_halves():
    assert "a4sx logout --all" in amdx.MESH_TEXT_STOPPED and "a4sx logout --all" in ipc.MESH_TEXT_STOPPED
    assert "mesh unpair --pinned" in ipc.MESH_TEXT_STOPPED


def test_pair_pinned_prints_the_next_commands(reg, capsys, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_pair", lambda *a, **k: "/x/pinned.key")
    assert amdx.cmd_mesh_pair(ns(base=None, pinned=MESH, tier=None, rotate=False)) == 0
    out = out_of(capsys)
    assert "a4sx logout --all" in out and f"a4sx launch --mesh {MESH} --as <name> --mesh-reduced-isolation" in out


def test_unpair_and_logout_all_are_in_the_cli(tmp_path):
    from tests.test_cli_mesh_registry import _run
    home = tmp_path / "h"
    home.mkdir()
    assert "unpair" in _run(home, "mesh", "--help").stdout
    assert "--all" in _run(home, "logout", "--help").stdout
    p = _run(home, "mesh", "unpair", "--list")
    assert p.returncode == 0 and "no mesh keys are stored" in p.stdout


# =====================================================================================================
# #1702 review: names are not unique — session names, member names and lookalikes resolve together
# =====================================================================================================
MALLORY_INS = "ins_" + "m" * 32
MALLORY_AID = "I" + "M" * 43


def _card(reg, me="mbr_alice"):
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "xhost-test", "my_member_id": me}))


def test_a_session_named_like_another_member_is_refused_with_both_owners(owner):
    """B1: Mallory names a session "alice"; `alice@mesh` must not quietly pick it over the member Alice."""
    _card(owner)
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([
        member("alice", (ALICE_INS, ALICE_AID, "main")), member("mallory", (MALLORY_INS, MALLORY_AID, "alice"))]))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_allow(allow("bob", f"alice@{MESH}", both=True))
    msg = str(e.value.code)
    assert "matches 2 sessions" in msg
    assert f"a4sx mesh allow bob {ALICE_INS}@{MESH} --both" in msg
    assert f"a4sx mesh allow bob {MALLORY_INS}@{MESH} --both" in msg
    assert "member 'Alice', your account" in msg and "member 'Mallory', another account" in msg
    assert flows() == []


def test_one_session_name_used_by_two_members_is_refused(owner):
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([
        member("alice", (ALICE_INS, ALICE_AID, "laptop")), member("mallory", (MALLORY_INS, MALLORY_AID, "laptop"))]))
    with pytest.raises(SystemExit, match="matches 2 sessions"):
        amdx.cmd_mesh_allow(allow("bob", f"laptop@{MESH}"))
    assert flows() == []


@pytest.mark.parametrize("rows,typed", [
    ([member("alice", (ALICE_INS, ALICE_AID, "main")), member("mallory", (MALLORY_INS, MALLORY_AID, "a1ice"))], "alice"),
    ([member("mallory", (MALLORY_INS, MALLORY_AID, "a1ice"))], "alice"),              # only a lookalike: refused too
    ([member("mallory", (MALLORY_INS, MALLORY_AID, "x"))], "Аlice"),                  # typed Cyrillic А: no plain match
])
def test_lookalike_names_are_refused(owner, rows, typed):
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply(rows))
    if typed == "Аlice":
        rows[0]["display_name"] = "Alice"
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_allow(allow("bob", f"{typed}@{MESH}"))
    assert "matches 2 sessions" in str(e.value.code) or "only looks like" in str(e.value.code)
    assert flows() == []


@pytest.mark.parametrize("display", ["Ali\u202ece", "Alic\u200be", "Аlice", "ALICE\u2066"])
def test_a_member_name_with_hidden_or_lookalike_characters_never_matches_plainly(owner, display):
    m = member("x", (MALLORY_INS, MALLORY_AID, "box"))
    m["display_name"] = display
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([m]))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_allow(allow("bob", f"Alice@{MESH}"))
    msg = str(e.value.code)
    assert "only looks like" in msg and f"{MALLORY_INS}@{MESH}" in msg
    assert "\u202e" not in msg and "\u2066" not in msg and "\u200b" not in msg      # shown as ⟦U+XXXX⟧, never raw
    assert flows() == []


def test_a_typed_name_with_hidden_characters_is_refused(owner):
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("alice", (ALICE_INS, ALICE_AID, "alice"))]))
    with pytest.raises(SystemExit, match="holds hidden characters"):
        amdx.cmd_mesh_allow(allow("bob", f"ali\u202ece@{MESH}"))


@pytest.mark.parametrize("ref", [f"{MALLORY_INS}@{MESH}", f"{ALICE_INS}@{MESH}", MALLORY_AID, f"{ALICE_AID}@{MESH}"])
def test_an_exact_instance_id_or_aid_always_works(owner, ref, capsys):
    _card(owner)
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([
        member("alice", (ALICE_INS, ALICE_AID, "alice")), member("mallory", (MALLORY_INS, MALLORY_AID, "alice"))]))
    assert amdx.cmd_mesh_allow(allow("bob", ref)) == 0
    want = MALLORY_AID if "M" * 10 in ref or "m" * 10 in ref else ALICE_AID
    assert flows()[0]["to_aid"] == want
    out = out_of(capsys)
    if ref != MALLORY_AID:
        assert ("member 'Mallory', another account" if want == MALLORY_AID else "member 'Alice', your account") in out
    else:
        assert "taken as given" in out


def test_deny_is_as_strict_and_lists_deny_commands(owner):
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([
        member("alice", (ALICE_INS, ALICE_AID, "main")), member("mallory", (MALLORY_INS, MALLORY_AID, "alice"))]))
    amdx.cmd_mesh_allow(allow("bob", "carl"))                               # an island with a flows file
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_deny(types.SimpleNamespace(a="bob", b=f"alice@{MESH}", flow_id=None, island=None, config=None))
    assert f"a4sx mesh deny bob {ALICE_INS}@{MESH}" in str(e.value.code)
    assert f"a4sx mesh deny bob {MALLORY_INS}@{MESH}" in str(e.value.code)


def _typed(line: str):
    """What the CLI's own parser makes of a command line."""
    p = argparse.ArgumentParser()
    amdx._mesh_add_parser(p.add_subparsers(dest="cmd"))
    words = shlex.split(line)
    assert words[0] == "a4sx"
    return vars(p.parse_args(words[1:]))


@pytest.mark.parametrize("typed", [
    "a4sx mesh deny bob alice@{m}", "a4sx mesh deny bob alice@{m} --both", "a4sx mesh deny alice@{m} bob --both",
    "a4sx mesh --config 'my files/c.json' deny bob alice@{m} --island isl-abc123 --both",
    "a4sx mesh allow bob alice@{m}", "a4sx mesh allow bob alice@{m} --both --for 12h",
    "a4sx mesh allow alice@{m} bob --one-way --replies none --note 'for the demo; $HOME' --island isl-abc123",
    "a4sx mesh allow bob alice@{m} --note=-x-",
])
def test_the_suggested_command_means_what_was_typed(owner, monkeypatch, typed):
    """Only the cell is named exactly: the direction, the time limit and every other option stay."""
    monkeypatch.setattr(amdx, "_mesh_resolve", lambda name, island, create=False: ("I" + "Z" * 43, name))
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([
        member("alice", (ALICE_INS, ALICE_AID, "main")), member("mallory", (MALLORY_INS, MALLORY_AID, "alice"))]))
    (pathlib.Path(amdx.CFG_DIR) / "mesh").mkdir(parents=True, exist_ok=True, mode=0o700)
    want = _typed(typed.format(m=MESH))
    monkeypatch.setattr(amdx, "_mesh_island", lambda *a, **k: "isl-abc123")
    with pytest.raises(SystemExit) as e:
        want["fn"](types.SimpleNamespace(**want))
    lines = [x.strip() for x in str(e.value.code).splitlines() if x.startswith("  a4sx mesh ")]
    assert len(lines) == 2
    for line, ins in zip(lines, (ALICE_INS, MALLORY_INS)):
        assert _typed(line) == {k: f"{ins}@{MESH}" if v == f"alice@{MESH}" else v for k, v in want.items()}


@pytest.mark.parametrize("case,ref", [
    ("owner unverified", "alice"), ("roster is incomplete", "alice"), ("matches 2 sessions", "bert"),
    ("only looks like", "a1ice"), ("no session", "nobody"), ("is not an active session", MALLORY_AID),
    ("holds hidden characters", "ali\u202ece"), ("a flow to another host names one session", "*")])
def test_a_refusal_begins_with_what_did_not_happen(owner, monkeypatch, case, ref):
    """`mesh deny` must not look as if the cell were blocked now. An older block stays as it was, with --both too."""
    members = [member("alice", (ALICE_INS, ALICE_AID, "alice")), member("bert", (CAROL_INS, CAROL_AID, "x")),
               member("carl", (MALLORY_INS, "I" + "Q" * 43, "bert"))]
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply(members))
    amdx.cmd_mesh_allow(allow("bob", "carl"))
    amdx.cmd_mesh_deny(types.SimpleNamespace(a="bob", b=f"{ALICE_INS}@{MESH}", flow_id=None, island=None, config=None))
    isl = amdx._mesh_island(None, create=False)
    path = pathlib.Path(amdx._mesh_flows_paths(isl)[0])
    before = path.read_bytes()
    if case == "roster is incomplete":
        _paged(owner, lambda r: (503, {"error": {"code": "unavailable", "message": "down"}}))
    elif case == "owner unverified":
        _write_view("bob", [{"instance_id": MALLORY_INS, "aid": MALLORY_AID, "name": "alice"}])
        owner.on("GET", rf"/meshes/{MESH}/members\?.*", (503, {"error": {"code": "unavailable", "message": "down"}}))
    for verb, first in (("deny", "a4sx: Nothing was blocked: "), ("allow", "a4sx: Nothing was changed: ")):
        for a, b in (("bob", f"{ref}@{MESH}"), (f"{ref}@{MESH}", "bob")):
            with pytest.raises(SystemExit) as e:
                getattr(amdx, f"cmd_mesh_{verb}")(allow(a, b, both=ref != "*", flow_id=None, create_identity=False))
            msg = str(e.value.code)
            assert msg.startswith(first) and case in msg and msg.count("Nothing was") == 1, msg
            other = "allow" if verb == "deny" else "deny"
            assert f"mesh {other}" not in msg, msg
    assert path.read_bytes() == before


def test_the_first_allow_makes_an_island_and_does_not_claim_otherwise(owner):
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([]))
    assert not amdx._mesh_island(None, create=False)
    for first in ("a4sx: no session 'nobody'", "a4sx: Nothing was changed: no session 'nobody'"):
        with pytest.raises(SystemExit) as e:
            amdx.cmd_mesh_allow(allow(f"nobody@{MESH}", "bob", create_identity=False))
        assert str(e.value.code).startswith(first)
    with pytest.raises(SystemExit) as e:  # may have written a key for the first side
        amdx.cmd_mesh_allow(allow("bob", f"nobody@{MESH}", create_identity=True))
    assert str(e.value.code).startswith("a4sx: no session 'nobody'")


def _write_view(agent, rows, at=None):
    d = pathlib.Path(amdx._mesh_key_root(), agent, "mesh", MESH)
    d.mkdir(parents=True, exist_ok=True)
    for p in (pathlib.Path(amdx._mesh_key_root()), d.parent.parent, d.parent, d):
        p.chmod(0o700)
    import time as _t
    at = at or _t.strftime("%Y-%m-%dT%H:%M:%SZ", _t.gmtime())
    (d / "peers.json").write_text(json.dumps({"v": 1, "mesh_id": MESH, "instance_id": "ins_" + "9" * 32, "at": at,
                                              "peers": rows}))


def test_signed_in_the_registry_is_authoritative_over_the_peer_view(owner):
    """Nit (a): a revoked session still listed in a stale (or forged) peers.json never comes back."""
    _write_view("bob", [{"instance_id": CAROL_INS, "aid": CAROL_AID, "name": "carol"}])
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("alice", (ALICE_INS, ALICE_AID, "alice"))]))
    with pytest.raises(SystemExit, match="no session 'carol'"):
        amdx.cmd_mesh_allow(allow("bob", f"carol@{MESH}"))
    rows, sources, authoritative = amdx._mesh_known_sessions(MESH)
    assert [r["aid"] for r in rows] == [ALICE_AID] and sources == ["your sign-in"] and authoritative


def test_signed_out_view_rows_show_their_age_and_an_unknown_owner(owner, monkeypatch, capsys):
    monkeypatch.delenv("A4SX_SESSION")
    _write_view("bob", [{"instance_id": CAROL_INS, "aid": CAROL_AID, "name": "carol"},
                        {"instance_id": MALLORY_INS, "aid": MALLORY_AID, "name": "carol"}])
    with pytest.raises(SystemExit) as e:                                     # ambiguous: refused, owners unknown
        amdx.cmd_mesh_allow(allow("bob", f"carol@{MESH}"))
    assert str(e.value.code).count("owner unknown: from this host's peer records") == 2
    assert amdx.cmd_mesh_allow(allow("bob", f"{CAROL_INS}@{MESH}")) == 0
    assert "owner unknown" in out_of(capsys)


def test_a_peer_view_older_than_a_day_is_ignored(owner, monkeypatch):
    monkeypatch.delenv("A4SX_SESSION")
    _write_view("bob", [{"instance_id": CAROL_INS, "aid": CAROL_AID, "name": "carol"}], at="2020-01-01T00:00:00Z")
    assert amdx._mesh_peer_views(MESH) == []


def test_the_proxy_refreshes_its_peer_view_while_the_set_is_unchanged(owner, monkeypatch):
    """Nit (b): `at` stays fresh on a long-running proxy with a stable peer set."""
    host_ = types.SimpleNamespace(agent="bob", mesh_aids=set(), event=lambda *a, **k: None)
    m = ipc.MeshMode(host_, {"mesh_id": MESH, "tier": "reduced", "registry": "https://registry.example",
                             "key": "a4sx_lib_" + "t" * 32, "key_root": amdx._mesh_key_root(), "agent": "bob"})
    m.peers = {CAROL_INS: {"mesh_id": MESH, "instance_id": CAROL_INS, "aid": CAROL_AID, "name": "carol"}}
    view = pathlib.Path(amdx._mesh_key_root(), "bob", "mesh", MESH, "peers.json")
    m.write_peer_view()
    first = view.stat().st_mtime_ns
    m.write_peer_view()
    assert view.stat().st_mtime_ns == first                                 # unchanged and fresh: not rewritten
    m.peer_view_at -= ipc.PEER_VIEW_REFRESH_S + 1
    doc = json.loads(view.read_text())
    doc["at"] = "2020-01-01T00:00:00Z"
    view.write_text(json.dumps(doc))
    m.write_peer_view()
    assert json.loads(view.read_text())["at"] != "2020-01-01T00:00:00Z"
    assert "FORGE" in ipc.MeshMode.write_peer_view.__doc__                  # nit (d): said where it matters
    assert "forge" in amdx._mesh_peer_views.__doc__


def test_logout_all_revokes_what_it_can_and_says_what_it_did_not(host, capsys):
    """Nit (c): a library key is revoked; a router token and a provider key are said NOT revoked; an old-dir
    session whose revoke fails is reported, not silent."""
    pathlib.Path(amdx.APIKEY_FILE).write_text(amdx.LIBRARY_KEY_PREFIX + "k" * 40)
    os.makedirs(amdx.OLD_CFG_DIR)
    pathlib.Path(amdx.OLD_CFG_DIR, "session").write_text(SESSION)
    pathlib.Path(amdx.OLD_CFG_DIR, "apikey").write_text("ge_emit_" + "r" * 40)
    pathlib.Path(amdx.OLD_CFG_DIR, "apikey.for").write_text("https://router.example")
    host.on("POST", "/library/keys/self/revoke", (200, {"status": "revoked"}))
    host.on("POST", "/auth/logout", (500, {"error": {"code": "internal", "message": "x"}}))
    amdx.cmd_logout(types.SimpleNamespace(all=True))
    out = out_of(capsys)
    assert f"({'revoked on'}" in out
    assert "NOT revoked: a router token can't revoke itself" in out
    assert "NOT revoked: " in out and "didn't confirm it (it was busy or unreachable)" in out   # old-dir session
    assert "HTTP" not in out                                               # #2309 (u): no raw HTTP code
    for p in (amdx.APIKEY_FILE, os.path.join(amdx.OLD_CFG_DIR, "session"), os.path.join(amdx.OLD_CFG_DIR, "apikey"),
              os.path.join(amdx.OLD_CFG_DIR, "apikey.for")):
        assert not os.path.exists(p)
    assert "k" * 40 not in out and "r" * 40 not in out and SESSION not in out


def test_logout_all_says_a_provider_key_stays_valid(host, capsys):
    pathlib.Path(amdx.APIKEY_FILE).write_text("sk-ant-own")
    pathlib.Path(amdx.APIKEY_FILE + ".for").write_text("*")
    amdx.cmd_logout(types.SimpleNamespace(all=True))
    assert "your own provider key: deleted here only, it stays valid with its provider" in out_of(capsys)


# =====================================================================================================
# #1702 re-review: only the registry's roster vouches for a name's owner
# =====================================================================================================
def test_signed_in_but_the_registry_down_a_name_from_the_peer_view_is_refused(owner):
    """B2: an attacker names a session "alice" while the real alice is offline; the registry can't be read."""
    _write_view("bob", [{"instance_id": MALLORY_INS, "aid": MALLORY_AID, "name": "alice"}])
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", (503, {"error": {"code": "unavailable", "message": "down"}}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_allow(allow("bob", f"alice@{MESH}"))
    msg = str(e.value.code)
    assert "owner unverified" in msg and f"{MALLORY_INS}@{MESH}" in msg and MALLORY_AID in msg
    assert flows() == []
    assert amdx.cmd_mesh_allow(allow("bob", f"{MALLORY_INS}@{MESH}")) == 0          # exact: accepted
    assert flows()[0]["to_aid"] == MALLORY_AID


def test_signed_out_a_pinned_key_own_session_is_vouched_by_the_registry(owner, monkeypatch):
    """Your own session, read from the registry with the key pinned to the mesh in this run: the registry
    vouches that it is yours. A view row of the same name would make it ambiguous (refused)."""
    monkeypatch.delenv("A4SX_SESSION")
    _store_pinned()
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("me", (ALICE_INS, ALICE_AID, "alice"))]))
    assert amdx.cmd_mesh_allow(allow("bob", f"alice@{MESH}")) == 0
    _write_view("bob", [{"instance_id": MALLORY_INS, "aid": MALLORY_AID, "name": "alice"}])
    with pytest.raises(SystemExit, match="matches 2 sessions"):
        amdx.cmd_mesh_allow(allow("carl", f"alice@{MESH}"))


def test_signed_in_an_aid_outside_the_roster_is_refused(owner):
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("alice", (ALICE_INS, ALICE_AID, "alice"))]))
    with pytest.raises(SystemExit, match="is not an active session in mesh"):
        amdx.cmd_mesh_allow(allow("bob", f"{MALLORY_AID}@{MESH}"))
    assert flows() == []


@pytest.mark.parametrize("display,typed", [("Alice  Smith", "Alice Smith"), ("Alice Smith", "  alice   smith "),
                                           (" Alice\tSmith ", "Alice Smith")])
def test_whitespace_is_collapsed_on_both_sides(owner, display, typed):
    m = member("alice", (ALICE_INS, ALICE_AID, "main"))
    m["display_name"] = display
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([m]))
    assert amdx.cmd_mesh_allow(allow("bob", f"{typed}@{MESH}")) == 0
    assert flows()[0]["to_aid"] == ALICE_AID


def test_collapsing_whitespace_reopens_no_lookalike(owner):
    m = member("x", (MALLORY_INS, MALLORY_AID, "box"))
    m["display_name"] = "Аlice  Smith"                                # Cyrillic А, double space
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([m]))
    with pytest.raises(SystemExit, match="only looks like"):
        amdx.cmd_mesh_allow(allow("bob", f"Alice Smith@{MESH}"))


# =====================================================================================================
# #1702 final nit: a roster cut short never vouches for a name
# =====================================================================================================
def _paged(owner, last):
    """Page 1 holds alice; page 2 answers `last` (a failure, or another page with a cursor)."""
    def pages(r):
        if "cursor=" not in r.path:
            return 200, {"members": [member("alice", (ALICE_INS, ALICE_AID, "alice"))], "next_cursor": "c2"}
        return last(r)
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", pages)


def test_a_failed_roster_page_makes_names_unverified(owner):
    _paged(owner, lambda r: (503, {"error": {"code": "unavailable", "message": "down"}}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_allow(allow("bob", f"alice@{MESH}"))
    msg = str(e.value.code)
    assert "owner unverified (the registry's roster is incomplete: page 2 failed (HTTP 503))" in msg
    assert f"a4sx mesh allow bob {ALICE_INS}@{MESH}" in msg
    assert flows() == []
    assert amdx.cmd_mesh_allow(allow("bob", f"{ALICE_INS}@{MESH}")) == 0          # exact: still works
    assert amdx.cmd_mesh_allow(allow("carl", f"{MALLORY_AID}@{MESH}")) == 0        # not authoritative: aid as given


def test_a_roster_past_the_page_cap_makes_names_unverified(owner, monkeypatch):
    monkeypatch.setattr(amdx, "MESH_ROSTER_MAX_PAGES", 2)
    _paged(owner, lambda r: (200, {"members": [member("carol", (CAROL_INS, CAROL_AID, "carol"))],
                                   "next_cursor": "c3"}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_allow(allow("bob", f"alice@{MESH}"))
    msg = str(e.value.code)
    assert "owner unverified (the registry's roster is incomplete: the mesh has more than 2 pages of members" in msg
    rows, _src, authoritative = amdx._mesh_known_sessions(MESH)
    assert not authoritative and all(r.get("partial") for r in rows if r["source"] == "registry")
    assert amdx.cmd_mesh_allow(allow("bob", f"{CAROL_INS}@{MESH}")) == 0
    assert flows()[0]["to_aid"] == CAROL_AID


def test_a_complete_roster_on_its_last_allowed_page_still_vouches(owner, monkeypatch):
    monkeypatch.setattr(amdx, "MESH_ROSTER_MAX_PAGES", 2)
    _paged(owner, lambda r: (200, {"members": [member("carol", (CAROL_INS, CAROL_AID, "carol"))],
                                   "next_cursor": None}))
    assert amdx.cmd_mesh_allow(allow("bob", f"alice@{MESH}")) == 0
    assert flows()[0]["to_aid"] == ALICE_AID


# =====================================================================================================
# #1692: a session whose peer record the registry refuses is said in `mesh peers` and `launch --preflight`
# =====================================================================================================
def test_mesh_peers_says_when_a_local_session_is_not_listed(owner, monkeypatch, capsys):
    monkeypatch.delenv("A4SX_SESSION")
    _store_pinned()
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("me", (ALICE_INS, ALICE_AID, "alice"))]))
    host_ = types.SimpleNamespace(agent="bob", mesh_aids=set(), event=lambda *a, **k: None)
    m = ipc.MeshMode(host_, {"mesh_id": MESH, "tier": "reduced", "registry": "https://registry.example",
                             "key": "a4sx_lib_" + "t" * 32, "key_root": amdx._mesh_key_root(), "agent": "bob"})
    m.iid = "ins_" + "1" * 32

    def refuse(*a, **k):
        e = ipc.MeshError("record_too_large")
        e.status, e.details = 400, {}
        raise e
    m._call = refuse
    m.publish()
    m.write_peer_view()
    assert amdx._mesh_publish_problems(MESH) == [{"agent": "bob", "kind": "refused", "error": "record_too_large",
                                                  "http": 400}]
    assert amdx.cmd_mesh_peers_registry(ns(mesh=MESH)) == 0
    out = out_of(capsys)
    assert "your session bob on this host is not listed in the mesh" in out and "record_too_large, HTTP 400" in out
    m._call = lambda *a, **k: (200, {"record": {}, "unverified": []})
    m.next_publish = 0.0
    m.publish_if_due()
    m.write_peer_view()
    assert amdx._mesh_publish_problems(MESH) == []
    assert amdx.cmd_mesh_peers_registry(ns(mesh=MESH)) == 0
    assert "not listed in the mesh" not in out_of(capsys)


def test_an_old_peer_view_without_a_publish_status_is_no_problem(owner):
    _write_view("bob", [{"instance_id": CAROL_INS, "aid": CAROL_AID, "name": "carol"}])
    assert amdx._mesh_publish_problems(MESH) == []
    assert [v["instance_id"] for v in amdx._mesh_peer_views(MESH)] == [CAROL_INS]


def test_preflight_names_a_running_session_the_registry_refuses(host, capsys):
    _store_pinned()
    _write_view("bob", [])
    view = pathlib.Path(amdx._mesh_key_root(), "bob", "mesh", MESH, "peers.json")
    doc = json.loads(view.read_text())
    doc["publish"] = {"published": False, "error": "bad_endpoint", "http": 400, "dropped": ["site"]}
    view.write_text(json.dumps(doc))
    assert amdx.cmd_launch_mesh_preflight(la(json=True), None) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["publish_problems"] == [{"agent": "bob", "kind": "refused", "error": "bad_endpoint", "http": 400}]
    assert amdx.cmd_launch_mesh_preflight(la(agent_as="alice"), None) == 0
    assert "your session bob on this host is not listed in the mesh" in out_of(capsys)


def test_a_listener_whose_every_address_was_refused_is_said_in_peers_and_preflight(owner, monkeypatch, capsys):
    """A registry that refuses every address: the record is accepted with no `tls` candidate, so the session is
    listed but unreachable. `mesh peers` and `--preflight` say so with the registry's reasons."""
    monkeypatch.delenv("A4SX_SESSION")
    _store_pinned()
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("me", (ALICE_INS, ALICE_AID, "alice"))]))
    monkeypatch.setattr(ipc, "mesh_own_prefixes", lambda allowed=(): [
        ("eth0", ipaddress.ip_address("192.168.1.20"), ipaddress.ip_network("192.168.1.0/24"))])
    host_ = types.SimpleNamespace(agent="bob", mesh_aids=set(), event=lambda *a, **k: None, harness_present=True)
    m = ipc.MeshMode(host_, {"mesh_id": MESH, "tier": "reduced", "registry": "https://registry.example",
                             "key": "a4sx_lib_" + "t" * 32, "key_root": amdx._mesh_key_root(), "agent": "bob",
                             "listen": ("0.0.0.0", 0), "public": (PUB, None)})
    m.iid = "ins_" + "1" * 32
    m._open_listeners()
    try:
        def call(method, path, body=None, **kw):
            if body["candidates"]:
                e = ipc.MeshError("bad_endpoint", "One of the connection addresses isn't valid.")
                e.status, e.details = 400, {"index": 0}
                raise e
            return 200, {"record": {}, "unverified": []}
        m._call = call
        assert m.publish()
        assert "listener not reachable: the registry refused every address" in capsys.readouterr().err
        st = m.publish_status()
        assert st["published"] is True and st["endpoints"] == 0
        assert st["refused"] == {"public": "bad_endpoint", "site": "bad_endpoint"}
        m.write_peer_view()
        assert amdx._mesh_publish_problems(MESH) == [
            {"agent": "bob", "kind": "unreachable", "reasons": ["public: bad_endpoint", "site: bad_endpoint"]}]
        assert amdx.cmd_mesh_peers_registry(ns(mesh=MESH)) == 0
        out = out_of(capsys)
        assert ("your session bob on this host: listener not reachable: all endpoints refused "
                "(public: bad_endpoint; site: bad_endpoint)") in out
        assert amdx.cmd_launch_mesh_preflight(la(json=True), None) == 0
        pre = json.loads(capsys.readouterr().out)
        assert pre["publish_problems"][0]["kind"] == "unreachable"
    finally:
        m.stopped = True
        m.listen_sock.close()
