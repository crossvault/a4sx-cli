"""Deterministic concurrency tests for MeshMode.apply_lists monotonic lock re-check."""
from __future__ import annotations

import json
import pathlib
import threading
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from tests._mesh_fake_registry import b64u
from tests.test_ipc_proxy_mesh import MESH, StubHost, clean_store, ipc, nodes, reg  # noqa: F401


def _sign_list(priv, claims: dict, kid: str = "k1") -> str:
    hdr = {"alg": "RS256", "typ": ipc.MESH_REVOCATIONS_TYP, "kid": kid}
    si = f"{b64u(json.dumps(hdr).encode())}.{b64u(json.dumps(claims).encode())}"
    sig = priv.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{si}.{b64u(sig)}"


def _base_claims(issuer: str, seq: int, now: int, *, exp: int | None = None, traffic: str = "closed",
                 entries: list | None = None, kids_revoked: list | None = None,
                 policy_mode: str = "preset", rules: dict | None = None) -> dict:
    doc = {
        "iss": issuer,
        "aud": MESH,
        "seq": seq,
        "iat": now - 5,
        "exp": now + 600 if exp is None else exp,
        "mesh_status": "active",
        "entries": list(entries or []),
        "feds": {},
        "kids_revoked": list(kids_revoked or []),
        "traffic": traffic,
        "policy_mode": policy_mode,
    }
    if rules is not None:
        doc["rules"] = rules
    return doc


def _setup_cell(nodes, monkeypatch):
    monkeypatch.setattr(StubHost, "request_sync", lambda self: None, raising=False)
    m = nodes("alice", start=False, listen=False, wants=False)
    m.register()
    m.mint()
    m.poll_revocations(wait=0)
    m.write_peer_view()
    return m


def _read_peers_json(m) -> dict:
    return json.loads((pathlib.Path(m.ident.dir) / "peers.json").read_text(encoding="utf-8"))


def test_stale_list_cannot_overwrite_newer_list_under_concurrent_apply(nodes, reg, monkeypatch):
    """Thread A verifies v1 (seq=base+1) after reading base seq and pauses before acquiring m.lock;
    Thread B commits v2 (seq=base+2, revoking bob and closing traffic); Thread A resumes and MUST NOT
    roll back in-memory state, revocation enforcement, policy, or persisted peers.json."""
    m = _setup_cell(nodes, monkeypatch)
    base_seq = m.list_seq[MESH]
    s1, s2 = base_seq + 1, base_seq + 2
    now = int(time.time())
    bob_iid = "ins_" + "b" * 32
    bob_info = {"aud": MESH, "sub": bob_iid, "mbr": "mbr_bob", "iat": now - 10, "exp": now + 300, "kid": "k1"}

    v1 = _sign_list(reg.keys["k1"], _base_claims(m.reg.issuer, s1, now, traffic="open", entries=[]))
    v2 = _sign_list(
        reg.keys["k1"],
        _base_claims(
            m.reg.issuer,
            s2,
            now,
            traffic="closed",
            entries=[{"kind": "instance", "id": bob_iid, "at": now + 10}],
        ),
    )

    real_verify = ipc.mesh_verify_revocation_list
    a_verified = threading.Event()
    b_committed = threading.Event()

    def hook_verify(jws, jwks, issuer, mesh_id, last_seq=None, now=None, revoked_kids=()):
        claims = real_verify(jws, jwks, issuer, mesh_id, last_seq=last_seq, now=now, revoked_kids=revoked_kids)
        if claims["seq"] == s1:
            a_verified.set()
            assert b_committed.wait(timeout=5.0), "timed out waiting for thread B to commit v2"
        return claims

    monkeypatch.setattr(ipc, "mesh_verify_revocation_list", hook_verify)

    errors: list[BaseException] = []

    def run_a():
        try:
            m.apply_lists([v1])
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    ta = threading.Thread(target=run_a, daemon=True)
    ta.start()
    assert a_verified.wait(timeout=5.0), "timed out waiting for thread A to verify v1"

    # Thread B commits v2 while Thread A is paused between verify and acquiring m.lock.
    tb = threading.Thread(target=lambda: m.apply_lists([v2]), daemon=True)
    tb.start()
    tb.join(timeout=5.0)
    assert not tb.is_alive()
    assert m.list_seq[MESH] == s2
    assert m.step8(bob_info) == "revoked"
    assert m.traffic_policy() == "closed"

    b_committed.set()
    ta.join(timeout=5.0)
    assert not ta.is_alive()
    assert not errors, errors

    # In-memory state, revocation enforcement, policy, and on-disk peers.json must still hold v2.
    assert m.list_seq[MESH] == s2
    assert m.lists[MESH]["seq"] == s2
    assert m.step8(bob_info) == "revoked"
    assert m.traffic_policy() == "closed"
    assert _read_peers_json(m)["traffic"] == "closed"
    assert any(e.get("mesh") == MESH for e in m.host.ev("revocation_list_refused"))


def test_equal_seq_concurrent_delivery_keeps_newer_expiry_and_is_safe(nodes, reg, monkeypatch):
    """At equal seq, an older-expiry list paused after verify must not overwrite a fresher-expiry list,
    and concurrent delivery of identical v2 lists must preserve v2 cleanly."""
    m = _setup_cell(nodes, monkeypatch)
    s2 = m.list_seq[MESH] + 2
    now = int(time.time())
    bob_iid = "ins_" + "b" * 32
    bob_info = {"aud": MESH, "sub": bob_iid, "mbr": "mbr_bob", "iat": now - 10, "exp": now + 300, "kid": "k1"}

    exp_older = now + 300
    exp_newer = now + 850
    v2_older_exp = _sign_list(
        reg.keys["k1"],
        _base_claims(m.reg.issuer, s2, now, exp=exp_older, traffic="closed",
                     entries=[{"kind": "instance", "id": bob_iid, "at": now + 10}]),
    )
    v2_newer_exp = _sign_list(
        reg.keys["k1"],
        _base_claims(m.reg.issuer, s2, now, exp=exp_newer, traffic="closed",
                     entries=[{"kind": "instance", "id": bob_iid, "at": now + 10}]),
    )

    real_verify = ipc.mesh_verify_revocation_list
    a_verified = threading.Event()
    b_committed = threading.Event()

    def hook_verify(jws, jwks, issuer, mesh_id, last_seq=None, now=None, revoked_kids=()):
        claims = real_verify(jws, jwks, issuer, mesh_id, last_seq=last_seq, now=now, revoked_kids=revoked_kids)
        if claims["exp"] == exp_older:
            a_verified.set()
            assert b_committed.wait(timeout=5.0), "timed out waiting for thread B"
        return claims

    monkeypatch.setattr(ipc, "mesh_verify_revocation_list", hook_verify)

    ta = threading.Thread(target=lambda: m.apply_lists([v2_older_exp]), daemon=True)
    ta.start()
    assert a_verified.wait(timeout=5.0)

    m.apply_lists([v2_newer_exp])
    b_committed.set()
    ta.join(timeout=5.0)
    assert not ta.is_alive()

    assert m.list_seq[MESH] == s2
    assert m.lists[MESH]["exp"] == exp_newer
    assert m.step8(bob_info) == "revoked"

    # Concurrent identical v2 delivery synchronized at a barrier.
    barrier = threading.Barrier(2)

    def barrier_verify(jws, jwks, issuer, mesh_id, last_seq=None, now=None, revoked_kids=()):
        claims = real_verify(jws, jwks, issuer, mesh_id, last_seq=last_seq, now=now, revoked_kids=revoked_kids)
        barrier.wait(timeout=5.0)
        return claims

    monkeypatch.setattr(ipc, "mesh_verify_revocation_list", barrier_verify)
    t1 = threading.Thread(target=lambda: m.apply_lists([v2_newer_exp]), daemon=True)
    t2 = threading.Thread(target=lambda: m.apply_lists([v2_newer_exp]), daemon=True)
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)
    assert not t1.is_alive() and not t2.is_alive()
    assert m.list_seq[MESH] == s2
    assert m.lists[MESH]["exp"] == exp_newer
    assert m.step8(bob_info) == "revoked"


def test_concurrent_kid_revocation_refuses_stale_signer(nodes, reg, monkeypatch):
    """If Thread B commits a list revoking kid k1 while Thread A is paused after verifying a list
    signed by k1 (even at the same seq/exp), Thread A must refuse to store it."""
    m = _setup_cell(nodes, monkeypatch)
    s2 = m.list_seq[MESH] + 2
    k2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    reg.keys["k2"] = k2
    m.jwks.fetch()
    now = int(time.time())

    v_k1 = _sign_list(reg.keys["k1"], _base_claims(m.reg.issuer, s2, now, exp=now + 600, kids_revoked=[]), kid="k1")
    v_k2 = _sign_list(k2, _base_claims(m.reg.issuer, s2, now, exp=now + 600, kids_revoked=["k1"]), kid="k2")

    real_verify = ipc.mesh_verify_revocation_list
    a_verified = threading.Event()
    b_committed = threading.Event()

    def hook_verify(jws, jwks, issuer, mesh_id, last_seq=None, now=None, revoked_kids=()):
        claims = real_verify(jws, jwks, issuer, mesh_id, last_seq=last_seq, now=now, revoked_kids=revoked_kids)
        if not claims.get("kids_revoked"):
            a_verified.set()
            assert b_committed.wait(timeout=5.0)
        return claims

    monkeypatch.setattr(ipc, "mesh_verify_revocation_list", hook_verify)

    ta = threading.Thread(target=lambda: m.apply_lists([v_k1]), daemon=True)
    ta.start()
    assert a_verified.wait(timeout=5.0)

    m.apply_lists([v_k2])
    b_committed.set()
    ta.join(timeout=5.0)
    assert not ta.is_alive()

    assert m.list_seq[MESH] == s2
    assert m.lists[MESH]["kids_revoked"] == ["k1"]


def test_normal_forward_progression_and_grants_monotonic(nodes, reg, monkeypatch):
    """Sequential v1 -> v2 updates both in-memory state and persisted peers.json, and grants
    policy_rev updates advance monotonically."""
    m = _setup_cell(nodes, monkeypatch)
    base_seq = m.list_seq[MESH]
    s1, s2, s3, s4 = base_seq + 1, base_seq + 2, base_seq + 3, base_seq + 4
    now = int(time.time())
    bob_iid = "ins_" + "b" * 32
    bob_info = {"aud": MESH, "sub": bob_iid, "mbr": "mbr_bob", "iat": now - 10, "exp": now + 300, "kid": "k1"}

    v1 = _sign_list(reg.keys["k1"], _base_claims(m.reg.issuer, s1, now, traffic="open", entries=[]))
    v2 = _sign_list(
        reg.keys["k1"],
        _base_claims(
            m.reg.issuer,
            s2,
            now,
            traffic="closed",
            entries=[{"kind": "instance", "id": bob_iid, "at": now + 10}],
        ),
    )

    m.apply_lists([v1])
    assert m.list_seq[MESH] == s1
    assert m.traffic_policy() == "open"
    assert m.step8(bob_info) is None
    assert _read_peers_json(m)["traffic"] == "open"

    m.apply_lists([v2])
    assert m.list_seq[MESH] == s2
    assert m.traffic_policy() == "closed"
    assert m.step8(bob_info) == "revoked"
    assert _read_peers_json(m)["traffic"] == "closed"

    # Forward grants progression: v3 (policy_rev=1 granting bob) -> v4 (policy_rev=2 revoking bob)
    v3 = _sign_list(
        reg.keys["k1"],
        _base_claims(
            m.reg.issuer,
            s3,
            now,
            policy_mode="grants",
            rules={"v": 1, "sub": m.iid, "policy_rev": 1, "attended": True, "peers": {"b" * 32: 3}},
        ),
    )
    v4 = _sign_list(
        reg.keys["k1"],
        _base_claims(
            m.reg.issuer,
            s4,
            now,
            policy_mode="grants",
            rules={"v": 1, "sub": m.iid, "policy_rev": 2, "attended": True, "peers": {}},
        ),
    )
    m.apply_lists([v3])
    assert m.rules_rev == 1 and m.rules_now()["peers"] == {"b" * 32: 3}
    m.apply_lists([v4])
    assert m.rules_rev == 2 and m.rules_now()["peers"] == {}
    assert _read_peers_json(m)["policy_mode"] == "grants"
