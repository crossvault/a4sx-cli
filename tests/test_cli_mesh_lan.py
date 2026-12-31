"""CLI 0.15.0: "LAN path available to N peers" (specs/mesh-registry/v0.2 §8.1a) in `a4sx mesh peers MESH` and
`a4sx launch --mesh MESH --preflight`.

The count comes from the peer views (peers.json) that this host's running mesh proxies write: a peer is marked
`lan` when its record carries a LAN candidate (a `site` candidate served with a `net`) inside a prefix attached
to the proxy's own host. No running session: no line (the CLI can't know).
"""
from __future__ import annotations

import ipaddress
import json
import types

import pytest

import os
import pathlib

from tests.test_cli_mesh_0121 import (ALICE_AID, ALICE_INS, CAROL_AID, CAROL_INS, MESH, _store_pinned, amdx, cfg_set,  # noqa: F401
                                      host, ipc, la, members_reply, member, ns, out_of, owner, reg)

LAN_CAND = {"kind": "tls", "addr": "192.168.77.10", "port": 7443, "reach": "site", "sig": "s" * 86,
            "net": "192.168.77.0/24"}


def _running_proxy_saw(*recs):
    """What a running mesh proxy of agent `bob` on this host writes: its peer view of `MESH`."""
    host_ = types.SimpleNamespace(agent="bob", mesh_aids=set(), event=lambda *a, **k: None)
    m = ipc.MeshMode(host_, {"mesh_id": MESH, "tier": "reduced", "registry": "https://registry.example",
                             "key": "a4sx_lib_" + "t" * 32, "key_root": amdx._mesh_key_root(), "agent": "bob"})
    own = ipaddress.ip_address("192.168.77.20")
    m.own_prefixes = lambda allowed=(): [("eth0", own, ipaddress.ip_network("192.168.77.0/24"))]
    m.peers = {r["instance_id"]: r for r in recs}
    m.write_peer_view()
    return m


def _rec(iid, aid, name, cands):
    return {"mesh_id": MESH, "instance_id": iid, "aid": aid, "name": name, "seq": 5, "candidates": cands}


def test_mesh_peers_counts_the_lan_paths_a_running_session_sees(owner, monkeypatch, capsys):
    monkeypatch.delenv("A4SX_SESSION")
    _store_pinned()
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("me", (ALICE_INS, ALICE_AID, "alice"))]))
    _running_proxy_saw(_rec(CAROL_INS, CAROL_AID, "carol", [LAN_CAND]),
                       _rec(ALICE_INS, ALICE_AID, "alice", [dict(LAN_CAND, addr="192.168.78.10",
                                                                 net="192.168.78.0/24")]))   # not our subnet
    assert amdx.cmd_mesh_peers_registry(ns(mesh=MESH)) == 0
    assert "LAN path available to 1 peer," in out_of(capsys)
    assert amdx.cmd_mesh_peers_registry(ns(mesh=MESH, json=True)) == 0
    assert json.loads(capsys.readouterr().out)["lan_peers"] == 1


def test_mesh_peers_signed_in_prints_the_line_too(owner, capsys):
    owner.on("GET", rf"/meshes/{MESH}/instances", (200, {"instances": []}))
    _running_proxy_saw(_rec(CAROL_INS, CAROL_AID, "carol", [LAN_CAND]))
    assert amdx.cmd_mesh_peers_registry(ns(mesh=MESH)) == 0
    assert "LAN path available to 1 peer," in out_of(capsys)


def test_no_running_session_no_lan_line(owner, monkeypatch, capsys):
    monkeypatch.delenv("A4SX_SESSION")
    _store_pinned()
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("me", (ALICE_INS, ALICE_AID, "alice"))]))
    assert amdx.cmd_mesh_peers_registry(ns(mesh=MESH)) == 0
    assert "LAN path" not in out_of(capsys)
    assert amdx._mesh_lan_peers(MESH) is None


@pytest.mark.parametrize("cands,want", [([LAN_CAND], 1), ([{k: v for k, v in LAN_CAND.items() if k != "net"}], 0),
                                        ([], 0)])
def test_preflight_reports_lan_peers(host, capsys, cands, want):
    _running_proxy_saw(_rec(CAROL_INS, CAROL_AID, "carol", cands))
    _store_pinned()
    assert amdx.cmd_launch_mesh_preflight(la(json=True), None) == 0
    assert json.loads(capsys.readouterr().out)["lan_peers"] == want
    assert amdx.cmd_launch_mesh_preflight(la(agent_as="alice"), None) == 0
    plural = "peer " if want == 1 else "peers "
    assert f"LAN path available to {want} {plural}(as this host's running mesh sessions see it)" in out_of(capsys)


def test_preflight_without_a_running_session_says_nothing_about_the_lan(host, capsys):
    _store_pinned()
    assert amdx.cmd_launch_mesh_preflight(la(json=True), None) == 0
    assert json.loads(capsys.readouterr().out)["lan_peers"] is None
    assert amdx.cmd_launch_mesh_preflight(la(), None) == 0
    assert "LAN path" not in out_of(capsys)


# ---- mesh.lan_share_cross_account: off by default, from the sandbox's protected config only -------------------
def _launch_argv(tier, cfg, tmp_path):
    key = _store_pinned()
    pre = {"mesh": {"tier": tier, "key": str(key), "mesh_id": MESH, "registry": "https://r.example"},
           "cfg": cfg, "name": "alice"}
    argv, fds, _tick = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    return argv


def test_lan_share_cross_account_is_a_bool_and_off_by_default(reg, tmp_path, capsys):
    assert "--mesh-lan-share-cross-account" not in _launch_argv("sandbox", amdx._validate_config({"version": 1}),
                                                                tmp_path)
    assert cfg_set("mesh.lan_share_cross_account", "maybe") == 2
    assert cfg_set("mesh.lan_share_cross_account", "true") == 0
    err = out_of(capsys)
    assert "carrier-grade NAT" in err and "OTHER accounts" in err
    stored = json.loads(pathlib.Path(amdx._config_path()[0]).read_text())["mesh"]
    assert stored["lan_share_cross_account"] is True
    with pytest.raises(amdx.ConfigError, match="true or false"):
        amdx._validate_config({"version": 1, "mesh": {"lan_share_cross_account": "yes"}})


def test_lan_share_reaches_the_proxy_only_from_the_sandbox(reg, tmp_path, capsys, monkeypatch):
    cfg = amdx._validate_config({"version": 1, "mesh": {"lan_share_cross_account": True}})
    assert "--mesh-lan-share-cross-account" in _launch_argv("sandbox", cfg, tmp_path)
    out_of(capsys)
    assert "--mesh-lan-share-cross-account" not in _launch_argv("reduced", cfg, tmp_path)   # the agent could set it
    assert "lan_share_cross_account is ignored in isolation reduced" in out_of(capsys)
    # the shipped proxy's `run` takes the flag
    assert '"--mesh-lan-share-cross-account", action="store_true"' in pathlib.Path(ipc.__file__).read_text()
