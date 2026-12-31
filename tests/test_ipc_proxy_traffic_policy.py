"""ipc-proxy: mesh traffic policies (specs/mesh-registry/v0.4 §23.2, §23.3).

Adversarial first: the policy comes only from the OWN mesh's signed revocation list (a forged or re-signed list is
refused and the policy stays closed); it never covers a federated partner's session (by record or by link); a
local deny entry beats it; a stale or absent claim is closed; an older proxy against a registry that sends the
claim stays closed. Then two real proxies with no flows at all talk under `open`, and a deny still blocks.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import time
import types

import sys

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from tests._builders import load_python_module

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import (FAST, MESH, OTHER, StubHost, clean_store, ipc, make_proxy, nodes, reg,  # noqa: F401
                                 short_tmp, wait_for)  # noqa: E402
from _mesh_fake_registry import b64u  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
PEER = "I" + "P" * 43


@pytest.fixture(autouse=True)
def _host_sync(monkeypatch):
    """The stub host of test_ipc_proxy_mesh has no mirrors to sync; a policy change asks for a pass."""
    monkeypatch.setattr(StubHost, "request_sync", lambda self: None, raising=False)


def fake_link(aud, mbr, alive=True):
    return types.SimpleNamespace(mesh_link=True, alive=alive, info={"aud": aud, "mbr": mbr})


# ---- where the policy comes from -----------------------------------------------------------------------------
def test_the_policy_is_read_from_the_own_signed_list_only(nodes, reg):
    reg.traffic[MESH] = "open"
    a = nodes("alice", wants=False)
    b = nodes("bob", wants=False)
    assert wait_for(lambda: a.traffic_policy() == "open")
    assert wait_for(lambda: b.iid in a.peers, timeout=10)
    assert a.policy_covers(b.ident.aid)                                  # a record of our own mesh
    me = a.token_claims["mbr"]
    assert a.policy_covers(PEER, {"link": fake_link(MESH, "mbr_other")})
    assert not a.policy_covers(PEER, {"link": fake_link(OTHER, me)})     # §23.2: never across a federation
    assert not a.policy_covers(PEER, {"link": fake_link(MESH, me, alive=False)})
    assert not a.policy_covers(PEER, {"link": types.SimpleNamespace(mesh_link=False, alive=True)})   # island
    assert not a.policy_covers(PEER)                                     # no record, no link: nothing
    # `own`: only the same member's cells, from the verified token's mbr (and the registry's hint before a link)
    reg.set_traffic(MESH, "own")
    assert wait_for(lambda: a.traffic_policy() == "own")
    assert a.policy_covers(PEER, {"link": fake_link(MESH, me)})
    assert not a.policy_covers(PEER, {"link": fake_link(MESH, "mbr_other")})
    assert wait_for(lambda: a.peers.get(b.iid, {}).get("own") is False)
    assert not a.policy_covers(b.ident.aid)                              # another member in the fake registry
    # a stricter policy arrives with the next list (the seq moved: the long poll returns at once)
    t0 = time.monotonic()
    reg.set_traffic(MESH, "closed")
    assert wait_for(lambda: a.traffic_policy() == "closed", timeout=10)
    assert time.monotonic() - t0 < 10
    assert not a.policy_covers(PEER, {"link": fake_link(MESH, me)})
    assert [e for e in a.host.ev("traffic_policy") if e["policy"] == "closed"]
    # a registry without the claim (v0.3, or the flag off): closed
    reg.set_traffic(MESH, None)
    assert wait_for(lambda: "traffic" not in a.lists[MESH]) and a.traffic_policy() == "closed"


def test_an_unknown_value_a_stale_list_or_an_inactive_mesh_is_closed(nodes, reg):
    reg.traffic[MESH] = "everyone"
    a = nodes("alice", wants=False)
    assert wait_for(lambda: a.lists.get(MESH, {}).get("traffic") == "everyone")
    assert a.traffic_policy() == "closed"
    good = dict(a.lists[MESH], traffic="open")
    a.lists[MESH] = dict(good, exp=int(time.time()) - 1)
    assert a.traffic_policy() == "closed"
    a.lists[MESH] = dict(good, mesh_status="archived")
    assert a.traffic_policy() == "closed"
    a.lists[MESH] = good
    assert a.traffic_policy() == "open"


def test_a_partner_list_is_never_read_for_the_policy(nodes, reg):
    a = nodes("alice", wants=False)
    assert wait_for(lambda: MESH in a.lists)
    now = int(time.time())
    a.lists[OTHER] = {"aud": OTHER, "seq": 1, "mesh_status": "active", "entries": [], "feds": {}, "kids_revoked": [],
                      "iat": now, "exp": now + 900, "traffic": "open"}
    assert a.traffic_policy() == "closed"                               # our own list says nothing
    a.lists[MESH] = dict(a.lists[MESH], traffic="open")
    a.peers["ins_" + "9" * 32] = {"mesh_id": OTHER, "instance_id": "ins_" + "9" * 32, "aid": PEER, "own": True}
    assert not a.policy_covers(PEER)                                    # a partner's record: never covered
    a.peers["ins_" + "8" * 32] = {"mesh_id": MESH, "instance_id": "ins_" + "8" * 32, "aid": PEER}
    assert not a.policy_covers(PEER)                                    # the same aid in both: still not


def _forge(reg, claims, *, key=None, keep_sig_of=None):
    h = {"alg": "RS256", "typ": "a4sx-mesh-revocations+jwt", "kid": "k1"}
    si = f"{b64u(json.dumps(h).encode())}.{b64u(json.dumps(claims).encode())}"
    if keep_sig_of is not None:
        return f"{si}.{keep_sig_of.split('.')[2]}"
    k = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return f"{si}.{b64u(k.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256()))}"


def test_a_forged_policy_is_ignored(nodes, reg):
    a = nodes("alice", wants=False)
    assert wait_for(lambda: MESH in a.lists)
    real = reg.revocation_list(MESH)
    claims = json.loads(ipc.mesh_b64u_decode(real.split(".")[1]))
    forged = dict(claims, traffic="open", seq=claims["seq"] + 5)
    a.apply_lists([_forge(reg, forged)])                                # signed by a key the JWKS doesn't hold
    a.apply_lists([_forge(reg, forged, keep_sig_of=real)])              # the real signature over other claims
    assert a.traffic_policy() == "closed" and "traffic" not in a.lists[MESH]
    assert len(a.host.ev("revocation_list_refused")) >= 2
    # nothing a peer sends is read for it: a peer frame naming a policy changes nothing
    assert not hasattr(ipc.MeshLink, "traffic")


# ---- the proxy's flow decision: deny beats the policy ---------------------------------------------------------
def _proxy_with_policy(tmp, covers=True):
    flows = tmp / "flows.json"
    q = make_proxy(tmp, "erin", flows=None, flows_file=str(flows))
    q.mesh = types.SimpleNamespace(policy_covers=lambda aid, route=None: covers and aid == PEER,
                                   stop=lambda: None)
    q.by_name["bob"] = PEER
    q.mesh_aids.add(PEER)
    return q, flows


def write_flows(path, flows=(), denies=()):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"version": 1, "rev": 1, "flows": list(flows), "denies": list(denies)}))
    tmp.replace(path)


def test_a_deny_under_open_still_blocks(short_tmp):
    q, flows = _proxy_with_policy(short_tmp)
    write_flows(flows)
    q.flows.poll()
    assert q.flow("bob", "erin") == "direct" and q.flow("erin", "bob") == "direct"   # open, no flow at all
    assert q.want_link(PEER)
    write_flows(flows, denies=[{"id": "d-1", "from_aid": PEER, "to_aid": q.aid}])
    q.flows.poll()
    assert q.flow("bob", "erin") is None                                # the deny wins over the policy
    assert q.flow("erin", "bob") == "direct"                            # the other direction is untouched
    assert q.want_link(PEER)
    write_flows(flows, denies=[{"id": "d-1", "from_aid": PEER, "to_aid": q.aid},
                               {"id": "d-2", "from_aid": q.aid, "to_aid": "*"}])
    q.flows.poll()
    assert q.flow("erin", "bob") is None and not q.want_link(PEER)      # `*` covers mesh sessions for a deny
    # a deny beats an explicit flow too
    write_flows(flows, flows=[{"from_aid": PEER, "to_aid": q.aid, "direction": "both"}],
                denies=[{"id": "d-1", "from_aid": PEER, "to_aid": q.aid}])
    q.flows.poll()
    assert q.flow("bob", "erin") is None
    # a malformed deny list makes the whole file invalid: deny all (fail closed), the policy included
    flows.write_text(json.dumps({"version": 1, "flows": [], "denies": [{"from_aid": "*", "to_aid": "*"}]}))
    q.flows.poll(force=True)
    assert q.flows.state == "invalid"
    q.mesh = types.SimpleNamespace(policy_covers=lambda aid, route=None: False, stop=lambda: None)
    assert q.flow("bob", "erin") is None


def test_the_policy_never_grants_between_two_other_agents_or_without_a_mesh(short_tmp):
    q, flows = _proxy_with_policy(short_tmp)
    write_flows(flows)
    q.flows.poll()
    q.by_name["carol"] = "I" + "Q" * 43
    assert q.flow("bob", "carol") is None                               # only this proxy's own agent
    q.mesh = None
    assert q.flow("bob", "erin") is None                                # local mode: flows only, as before


# ---- two real proxies, no flows, an open mesh --------------------------------------------------------------------
def test_two_real_proxies_talk_under_open_with_no_flows_and_a_deny_still_blocks(short_tmp, reg):
    tmp_path = short_tmp
    reg.traffic[MESH] = "open"
    ids = {n: ipc.MeshIdentity(ipc.mesh_key_dir(str(tmp_path / "keys"), n, MESH)) for n in ("alice", "bob")}
    pa = make_proxy(tmp_path, "alice", [])
    bflows = tmp_path / "bob-flows.json"
    write_flows(bflows)
    pb = make_proxy(tmp_path, "bob", None, flows_file=str(bflows))
    for p in (pa, pb):
        p.harness_present = True
        p.conf["mesh"] = {"mesh_id": MESH, "tier": "reduced", "registry": reg.origin, "key": "a4sx_lib_" + "t" * 32,
                          "key_root": str(tmp_path / "keys"), "listen": ("127.0.0.1", 0), "allow_loopback": True,
                          "timing": FAST}
        p.start_mesh()

    def ev(p, kind):
        f = pathlib.Path(p.state) / "proxy.log"
        return [json.loads(x) for x in f.read_text().splitlines() if json.loads(x)["ev"] == kind] if f.exists() else []

    def send(mid):
        link = pa.links[pb.mesh.iid]
        frame = {"v": 1, "op": "msg", "msg_id": mid, "origin_proxy": pa.mesh.iid, "delivery": "any",
                 "to": {"aid": ids["bob"].aid, "slot": "s1", "launch": "x", "name": "bob"},
                 "from": {"aid": ids["alice"].aid, "slot": "s1", "launch": pa.launch, "name": "alice"},
                 "seq": 1, "epoch": 1, "ts": 0, "body": "hello", "sig": "", "hop": {"ttl": 16, "count": 1,
                                                                                     "path": [pa.mesh.iid]}}
        link.send(frame)
        return wait_for(lambda: [e for e in ev(pb, "drop") if e.get("msg_id") == mid])

    try:
        assert wait_for(lambda: pa.mesh.started.is_set() and pb.mesh.started.is_set())
        # no flow on either side: the policy alone opens the link and the routes
        assert wait_for(lambda: pa.by_name.get("bob") == ids["bob"].aid and pb.by_name.get("alice") == ids["alice"].aid,
                        timeout=20), (ev(pa, "traffic_policy"), ev(pb, "traffic_policy"))
        assert pa.flow("alice", "bob") == "direct" and pb.flow("alice", "bob") == "direct"
        (got,) = send("tp-1")
        assert got["reason"] == "offline"                               # through the flow check; no harness here
        # bob's owner denies alice locally: the policy no longer lets her messages in
        write_flows(bflows, denies=[{"id": "d-1", "from_aid": ids["alice"].aid, "to_aid": pb.aid}])
        pb.flows.poll()
        (got,) = send("tp-2")
        assert got["reason"] == "denied"
        # the peer view tells `a4sx mesh flows` the policy this proxy enforces
        view = json.loads((pathlib.Path(pa.mesh.ident.dir) / "peers.json").read_text())
        assert view["traffic"] == "open"
    finally:
        for p in (pa, pb):
            if p.mesh:
                p.mesh.stop()
