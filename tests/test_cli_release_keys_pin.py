"""The owner's real release signing PUBLIC keys are pinned in TRUSTED_RELEASE_KEYS (0.59.123).

Created by the 2026-12-09. Each pinned JWK is rebuilt into a DER
SubjectPublicKeyInfo and its sha256 must equal the fingerprint the owner published. Require-mode stays OFF.
The TEST keys live in the tests only (injected with `keys=` or monkeypatch), never in the pinned constant."""
from __future__ import annotations

import base64
import hashlib
import pathlib
import time

import pytest
from tests._builders import load_python_module

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[1]


def _load(name: str, path: pathlib.Path):
    return load_python_module(path, name, cache=False)


amdx = _load("amdx_cli_release_keys_pin", REPO / "cli" / "amdx.py")

#: key id -> (role, sha256 of the DER SubjectPublicKeyInfo), as published by the owner
EXPECTED = {
    "a4sx-cli-release-2026-12":
        ("primary", "74a207c6451bbcc008b344ef9bcc569452a327e051d59da1bffdba79cf25c960"),
    "a4sx-cli-release-2026-12-backup":
        ("backup", "ee6837a0d3aa41101a12fc8c379c0bac1fade5ea325e14966ca3558d80708fd4"),
}


def _int(b64u: str) -> int:
    return int.from_bytes(amdx.mesh_b64u_decode(b64u), "big")


def _pub(jwk: dict) -> rsa.RSAPublicKey:
    return rsa.RSAPublicNumbers(_int(jwk["e"]), _int(jwk["n"])).public_key()


def _der_sha256(jwk: dict) -> str:
    der = _pub(jwk).public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def test_a_exactly_the_two_owner_keys_are_pinned():
    assert set(amdx.TRUSTED_RELEASE_KEYS) == set(EXPECTED)
    for kid, (role, _fp) in EXPECTED.items():
        k = amdx.TRUSTED_RELEASE_KEYS[kid]
        assert k["role"] == role
        assert set(k) == {"kty", "alg", "n", "e", "test", "role"}       # a public key only: no d, p, q, ...
        assert (k["kty"], k["alg"]) == ("RSA", "RS256")


@pytest.mark.parametrize("kid", sorted(EXPECTED))
def test_b_der_sha256_of_each_pinned_key_matches_the_owners_fingerprint(kid):
    assert _der_sha256(amdx.TRUSTED_RELEASE_KEYS[kid]) == EXPECTED[kid][1]


def test_b_the_fingerprints_are_in_the_comment_next_to_the_constant():
    src = (REPO / "cli" / "amdx.py").read_text(encoding="utf-8")
    head = src[:src.index("\nTRUSTED_RELEASE_KEYS = {")]
    head = head[head.rindex("\nRELEASE_SIG_REQUIRED = "):]
    for kid, (_role, fp) in EXPECTED.items():
        assert fp in head and kid in head


def test_c_no_pinned_key_is_a_test_key():
    for kid, k in amdx.TRUSTED_RELEASE_KEYS.items():
        assert k["test"] is False, kid
        assert "TEST" not in kid.upper(), kid


@pytest.mark.parametrize("kid", sorted(EXPECTED))
def test_d_each_is_rsa_3072_with_e_65537(kid):
    k = amdx.TRUSTED_RELEASE_KEYS[kid]
    assert _int(k["n"]).bit_length() == 3072
    assert _int(k["e"]) == 65537
    assert _pub(k).key_size == 3072


def test_the_two_keys_differ():
    assert len({k["n"] for k in amdx.TRUSTED_RELEASE_KEYS.values()}) == 2


def test_e_require_mode_is_on():
    assert amdx.RELEASE_SIG_REQUIRED is True


# ---- the verifier against the pinned keys (review of #2892, nit 3) -------------------------------------

PRIMARY = "a4sx-cli-release-2026-12"


def _signed_by_a_stranger(kid: str) -> tuple[bytes, bytes, bytes]:
    """A well-formed manifest naming `kid`, signed with a fresh key that is not the owner's (same size as the pinned
    keys, so the signature has the right length and only the maths can fail)."""
    stranger = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    cli = b'__version__ = "9.9.9"\nIPC_PROXY_SHA = "' + b"a" * 64 + b'"\n'
    m = amdx.release_manifest_canonical({
        "version": "9.9.9", "files": {"amdx.py": hashlib.sha256(cli).hexdigest(), "ipc_proxy.py": "a" * 64},
        "ipc_proxy_sha": "a" * 64, "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "key_id": kid, "alg": "RS256"})
    sig = stranger.sign(amdx.release_signing_input(m), padding.PKCS1v15(), hashes.SHA256())
    return m, base64.urlsafe_b64encode(sig).rstrip(b"=") + b"\n", cli


def test_a_non_owner_signature_under_the_primary_id_is_refused_by_the_pinned_keys():
    m, sig, cli = _signed_by_a_stranger(PRIMARY)
    code, info = amdx.release_check(m, sig, cli, current="0.0.1")           # keys=None: the pinned constant
    assert (code, info["key_id"], info["test"]) == ("bad_signature", PRIMARY, False)


def test_the_old_test_key_id_is_an_unknown_key():
    m, sig, cli = _signed_by_a_stranger("TEST-a4sx-cli-release-2026-12")
    assert amdx.release_check(m, sig, cli, current="0.0.1")[0] == "unknown_key"
