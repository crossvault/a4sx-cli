"""CLI 0.24.0: "via a4sx relay" in `a4sx mesh peers MESH` and `a4sx mesh flows --running` (specs/mesh-registry/v0.5
§24.8).

The path comes from the peer views (peers.json) that this host's running mesh proxies write: each peer the proxy
has a link to carries `path` (island, lan, direct, punch, via, relay). A hint, like the rest of the view.
"""
from __future__ import annotations

import json
import types

from tests.test_cli_mesh_0121 import (ALICE_AID, ALICE_INS, CAROL_AID, CAROL_INS, MESH, _store_pinned, amdx, cfg_set,  # noqa: F401
                                      host, ipc, la, members_reply, member, ns, out_of, owner, reg)


class _L:
    def __init__(self, path):
        self.alive, self.path, self.kind = True, path, "relay" if path == "relay" else "tls"


def _running_proxy_with_links(links, agent="bob"):
    """A running proxy of `agent` on this host with links {instance id: path}, and its peer view of MESH."""
    host_ = types.SimpleNamespace(agent=agent, mesh_aids=set(), event=lambda *a, **k: None)
    m = ipc.MeshMode(host_, {"mesh_id": MESH, "tier": "reduced", "registry": "https://registry.example",
                             "key": "a4sx_lib_" + "t" * 32, "key_root": amdx._mesh_key_root(), "agent": agent})
    m.peers = {CAROL_INS: {"mesh_id": MESH, "instance_id": CAROL_INS, "aid": CAROL_AID, "name": "carol", "seq": 1,
                           "candidates": [{"kind": "relay"}]},
               ALICE_INS: {"mesh_id": MESH, "instance_id": ALICE_INS, "aid": ALICE_AID, "name": "alice", "seq": 1,
                           "candidates": []}}
    m.direct = {iid: _L(p) for iid, p in links.items()}
    m.write_peer_view()
    return m


def test_the_peer_view_names_each_links_path():
    m = _running_proxy_with_links({CAROL_INS: "relay"})
    rows = {r["instance_id"]: r for r in m.peer_view}
    assert rows[CAROL_INS]["path"] == "relay" and "path" not in rows[ALICE_INS]
    assert amdx._mesh_link_paths(MESH) == {CAROL_INS: "relay"}


def test_mesh_peers_marks_a_relayed_peer(owner, monkeypatch, capsys):
    monkeypatch.delenv("A4SX_SESSION")
    _store_pinned()
    owner.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("me", (ALICE_INS, ALICE_AID, "alice"))]))
    _running_proxy_with_links({CAROL_INS: "relay", ALICE_INS: "lan"})
    assert amdx.cmd_mesh_peers_registry(ns(mesh=MESH)) == 0
    out = out_of(capsys)
    carol = next(ln for ln in out.splitlines() if CAROL_INS in ln)
    alice = next(ln for ln in out.splitlines() if ALICE_INS in ln)
    assert carol.endswith("  via a4sx relay") and alice.endswith("  over the LAN")
    assert amdx.cmd_mesh_peers_registry(ns(mesh=MESH, json=True)) == 0
    assert json.loads(capsys.readouterr().out)["paths"] == {CAROL_INS: "relay", ALICE_INS: "lan"}


def test_mesh_peers_signed_in_marks_it_too(owner, capsys):
    owner.on("GET", rf"/meshes/{MESH}/instances", (200, {"instances": [
        {"instance_id": CAROL_INS, "name": "carol", "aid": CAROL_AID, "isolation": "reduced", "status": "active"}]}))
    _running_proxy_with_links({CAROL_INS: "relay"})
    assert amdx.cmd_mesh_peers_registry(ns(mesh=MESH)) == 0
    assert next(ln for ln in out_of(capsys).splitlines() if CAROL_INS in ln).endswith("  via a4sx relay")


def test_no_link_no_path(owner, capsys):
    owner.on("GET", rf"/meshes/{MESH}/instances", (200, {"instances": [
        {"instance_id": CAROL_INS, "name": "carol", "aid": CAROL_AID, "isolation": "reduced", "status": "active"}]}))
    _running_proxy_with_links({})
    assert amdx.cmd_mesh_peers_registry(ns(mesh=MESH)) == 0
    assert "via a4sx relay" not in out_of(capsys)
    assert amdx._mesh_link_paths(MESH) == {}


def test_a_forged_path_value_is_ignored():
    m = _running_proxy_with_links({CAROL_INS: "relay"})
    import os
    path = os.path.join(m.ident.dir, "peers.json")
    doc = json.load(open(path))
    for row in doc["peers"]:
        row["path"] = "\x1b[31mevil"
    open(path, "w").write(json.dumps(doc))
    assert amdx._mesh_link_paths(MESH) == {}


def test_the_agents_relayed_link_count():
    _running_proxy_with_links({CAROL_INS: "relay", ALICE_INS: "direct"})
    assert amdx._mesh_agent_links("bob") == (2, 1)
    assert amdx._mesh_agent_links("nobody") == (0, 0)
