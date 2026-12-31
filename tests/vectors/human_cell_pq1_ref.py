"""Reference construction and checks for the human cell's suites (spec mesh-registry v0.12 §34.15): the suite registry,
selection without downgrade, and the hybrid post-quantum suites, for the shared vectors only (`human-cell-pq1.json`).
The default suite of this draft is `a4sx-hc-pqk1` (hybrid key exchange, classical Ed25519 signatures, §34.15.1a);
`a4sx-hc-pq1` (hybrid for both) is specified with vectors but not enabled, so a registry of this draft refuses its
records (`suite_pq1_not_yet`, `registry_admits` below). Most vectors in the file are pq1 objects; PQ-9 holds a pqk1
chain and frame. Every primitive is pyca `cryptography`'s (>= 50: HPKE with the MLKEM768-X25519 KEM 0x647a,
ML-KEM-768, ML-DSA-65, Ed25519, X25519) or hashlib's (SHA-256, SHA-512, SHAKE256). This module lays out bytes as
§34.15 says and applies its checks in its order; it implements no primitive. It is not the product code.

The legacy suite `a4sx-hc-c1` is the v0.12 format exactly; its layout and checks stay in `human_cell_v1_ref`.
"""
from __future__ import annotations

import hashlib
import json
import struct
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hpke
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, x25519

from tests.vectors import human_cell_v1_ref as v1
from tests.vectors.human_cell_v1_ref import Refused, b64u, jcs, lp, sha, u64, unb64u

# --- the registry (§34.15.1) ----------------------------------------------------------------------------------------
PQ1 = "a4sx-hc-pq1"
PQK1 = "a4sx-hc-pqk1"
C1 = "a4sx-hc-c1"
_AEAD2 = {"chacha20poly1305": hpke.AEAD.CHACHA20_POLY1305, "aes256gcm": hpke.AEAD.AES_256_GCM}
#: §34.15.1's table. `status`: pqk1 is the default of this draft (and interim); pq1 is specified with vectors but not
#: enabled (a registry refuses its records, `suite_pq1_not_yet`); c1 is legacy (a new c1 human cell only where the
#: operator allows it, `suite_legacy_off`, §34.13).
REGISTRY: dict[str, dict[str, Any]] = {
    PQ1: {"rank": 3, "pq_kem": True, "pq_sig": True, "status": "specified, not enabled", "enabled": False,
          "wire_v": 2, "aead": _AEAD2, "max_records": 32, "sig_len": 3373, "sign_pk_len": 1984},
    PQK1: {"rank": 2, "pq_kem": True, "pq_sig": False, "status": "default", "interim": True, "enabled": True,
           "wire_v": 2, "aead": _AEAD2, "max_records": 64, "sig_len": 64, "sign_pk_len": 32},
    C1: {"rank": 1, "pq_kem": False, "pq_sig": False, "status": "legacy", "enabled": True, "wire_v": 1, "sig_len": 64,
         "aead": {"x25519-sha256-chacha20poly1305": hpke.AEAD.CHACHA20_POLY1305,
                  "x25519-sha256-aes128gcm": hpke.AEAD.AES_128_GCM},
         "max_records": 64},
}
V2_SUITES = {s for s, r in REGISTRY.items() if r["wire_v"] == 2}

# --- sizes (§34.15.6) -----------------------------------------------------------------------------------------------
MLDSA65_PK, MLDSA65_SIG = 1952, 3309
ED_PK, ED_SIG = 32, 64
COMP_PK = MLDSA65_PK + ED_PK                  # 1984
COMP_SIG = MLDSA65_SIG + ED_SIG               # 3373
XWING_PK, XWING_ENC = 1184 + 32, 1088 + 32    # 1216, 1120
AEAD_TAG = 16
FRAME_RESERVE = 1280                          # the frame's own JSON fields (1024) + the listen notice (256), §34.6.4


def b64u_len(n: int) -> int:
    """Length of base64url without padding of n bytes."""
    return (4 * n + 2) // 3


def body_max(suite: str, frame_max: int = 65536) -> int:
    """The largest body whose frame (plus the 256-byte listen notice) fits `frame_max` (§34.15.6)."""
    if suite == C1:
        return (frame_max - FRAME_RESERVE) * 3 // 4 - (4 + ED_SIG + AEAD_TAG)
    over = 4 + REGISTRY[suite]["sig_len"] + AEAD_TAG
    room = frame_max - FRAME_RESERVE - b64u_len(XWING_ENC)
    n = room * 3 // 4 - over
    while b64u_len(n + over) > room:          # b64u rounds up; step down to the exact bound
        n -= 1
    return n


# --- composite signatures: id-MLDSA65-Ed25519-SHA512 (RFC 10073) ---------------------------------------------------
COMP_PREFIX = b"CompositeAlgorithmSignatures2025"
COMP_LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"


class CompSK:
    """A composite private key: the 32-byte ML-DSA-65 seed and the 32-byte Ed25519 seed (RFC 10073 encoding)."""

    def __init__(self, mldsa_seed: bytes, ed_seed: bytes):
        self.m = mldsa.MLDSA65PrivateKey.from_seed_bytes(mldsa_seed)
        self.e = ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed)

    def pk(self) -> bytes:
        return self.m.public_key().public_bytes_raw() + self.e.public_key().public_bytes_raw()


def comp_mprime(msg: bytes, ctx: bytes) -> bytes:
    if len(ctx) > 255:
        raise ValueError("ctx")
    return COMP_PREFIX + COMP_LABEL + bytes([len(ctx)]) + ctx + hashlib.sha512(msg).digest()


def comp_sign(sk: CompSK, msg: bytes, ctx: bytes) -> bytes:
    mp = comp_mprime(msg, ctx)
    return sk.m.sign(mp, COMP_LABEL) + sk.e.sign(mp)


def comp_key_ok(pk: bytes) -> bool:
    """§34.15.4: exact length, the ML-DSA-65 half decodes, the Ed25519 half passes the strict key rules of §34.6.2."""
    if len(pk) != COMP_PK:
        return False
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(pk[:MLDSA65_PK])
    except ValueError:
        return False
    return v1.ed25519_key_ok(pk[MLDSA65_PK:])


def comp_verify(pk: bytes, sig: bytes, msg: bytes, ctx: bytes) -> bool:
    """Both halves must verify (RFC 10073 Verify); the Ed25519 half strictly (§34.6.2)."""
    if not comp_key_ok(pk) or len(sig) != COMP_SIG:
        return False
    mp = comp_mprime(msg, ctx)
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(pk[:MLDSA65_PK]).verify(sig[:MLDSA65_SIG], mp, COMP_LABEL)
    except (InvalidSignature, ValueError):
        return False
    return v1.ed_verify(pk[MLDSA65_PK:], sig[MLDSA65_SIG:], mp)


# --- per-suite signatures -----------------------------------------------------------------------------------------
def do_sign(suite: str, sk: Any, msg: bytes) -> bytes:
    """pq1: the composite with ctx = the suite id; pqk1 / c1: Ed25519 (the suite id is inside every v2 input)."""
    if suite == PQ1:
        return comp_sign(sk, msg, suite.encode())
    return sk.sign(msg)


def sign_key_ok(suite: str, pk: bytes) -> bool:
    return comp_key_ok(pk) if suite == PQ1 else v1.ed25519_key_ok(pk)


def do_verify(suite: str, pk: bytes, sig: bytes, msg: bytes) -> bool:
    if suite == PQ1:
        return comp_verify(pk, sig, msg, suite.encode())
    return v1.ed_verify(pk, sig, msg)


def ed_half(pk: bytes) -> bytes:
    """The Ed25519 component of a signing key (the whole key outside pq1)."""
    return pk[MLDSA65_PK:] if len(pk) == COMP_PK else pk


# --- the KEM: MLKEM768-X25519 (HPKE KEM 0x647a, X-Wing) -------------------------------------------------------------
def xwing_sk(seed: bytes) -> hpke.MLKEM768X25519PrivateKey:
    """The 32-byte X-Wing decapsulation key, expanded as X-Wing / draft-ietf-hpke-pq DeriveKeyPair(seed) does:
    SHAKE256(seed, 96) = ML-KEM-768 seed (d ‖ z, 64 bytes) ‖ X25519 private key (32 bytes)."""
    e = hashlib.shake_256(seed).digest(96)
    return hpke.MLKEM768X25519PrivateKey(mlkem.MLKEM768PrivateKey.from_seed_bytes(e[:64]),
                                         x25519.X25519PrivateKey.from_private_bytes(e[64:]))


def xwing_pk(seed: bytes) -> bytes:
    e = hashlib.shake_256(seed).digest(96)
    return (mlkem.MLKEM768PrivateKey.from_seed_bytes(e[:64]).public_key().public_bytes_raw()
            + v1.x_pk_raw(x25519.X25519PrivateKey.from_private_bytes(e[64:])))


def xwing_pk_ok(pk: bytes) -> bool:
    """§34.15.4: exact length; the ML-KEM-768 encapsulation key passes FIPS 203's input check (pyca refuses it on
    import); the X25519 half is not of small order."""
    if len(pk) != XWING_PK:
        return False
    try:
        mlkem.MLKEM768PublicKey.from_public_bytes(pk[:1184])
    except ValueError:
        return False
    return v1.x25519_ok(pk[1184:])


def xwing_pub(pk: bytes) -> hpke.MLKEM768X25519PublicKey:
    return hpke.MLKEM768X25519PublicKey(mlkem.MLKEM768PublicKey.from_public_bytes(pk[:1184]),
                                        x25519.X25519PublicKey.from_public_bytes(pk[1184:]))


def hpke_suite(suite: str, aead: str) -> hpke.Suite:
    if suite in (PQ1, PQK1):
        return hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, REGISTRY[suite]["aead"][aead])
    raise ValueError(suite)


# --- selection and downgrade (§34.15.3) -----------------------------------------------------------------------------
def strongest_common(sender: list[str], recipients: list[list[str]]) -> str:
    """The strongest registered suite the sender holds and EVERY recipient device advertises; unknown ids are
    ignored in advertisements. No common suite: nothing is sent (never a weaker fallback)."""
    common = {s for s in sender if s in REGISTRY}
    for adv in recipients:
        common &= {s for s in adv if s in REGISTRY}
    if not common:
        raise Refused("no_common_suite")
    return max(common, key=lambda s: REGISTRY[s]["rank"])


def frame_suite(fr: dict[str, Any]) -> str:
    """The suite a frame names: `v: 1` frames are c1 (their `suite` names the c1 AEAD), `v: 2` frames name it."""
    if fr.get("v") == 1:
        return C1
    if fr.get("v") == 2:
        s = fr.get("suite")
        if s not in V2_SUITES:
            raise Refused("suite_unknown")
        return s
    raise Refused("shape")


def registry_admits(rec: dict[str, Any], *, legacy_allowed: bool = False) -> None:
    """§34.13, the registry's suite gate at an append (a deployment rule, not part of a record's validity): every
    record of a suite that isn't enabled (`a4sx-hc-pq1` in this draft: root, add, upgrade or grant) is refused
    (`400 bad_chain`, reason `suite_pq1_not_yet`); a new c1 human cell only where the operator allows it
    (`suite_legacy_off`)."""
    suite = C1 if rec.get("v") == 1 else rec.get("suite")
    if suite not in REGISTRY:
        raise Refused("suite_unknown")
    if not REGISTRY[suite]["enabled"]:
        raise Refused("suite_pq1_not_yet")
    if suite == C1 and rec.get("t") == "root" and not legacy_allowed:
        raise Refused("suite_legacy_off")


def check_suite(got: str, expected: str) -> None:
    """Step 1b: the frame's suite must be the pair's suite, computed by the receiver from its own pins."""
    if got == expected:
        return
    if REGISTRY[got]["rank"] < REGISTRY[expected]["rank"]:   # ranks order (pq_kem, pq_sig) first
        raise Refused("suite_downgrade")
    raise Refused("suite_mismatch")


# --- sealed frames, v2 (§34.15.5) -----------------------------------------------------------------------------------
def hdr2(suite: str, aead: str, mesh_id: str, from_iid: str, from_dev: str, to_iid: str, msg_id: str,
         exp: int) -> bytes:
    return (b"a4sx-mesh-sealed/2\x00" + lp(suite) + lp(aead) + lp(mesh_id) + lp(from_iid) + lp(from_dev)
            + lp(to_iid) + lp(msg_id) + u64(exp))


def info2(hdr: bytes, rcpt_dev: str) -> bytes:
    return b"a4sx-sealed/2\x00" + sha(hdr + lp(rcpt_dev))


def sig_input2(hdr: bytes, body: bytes) -> bytes:
    return b"a4sx-mesh-sealed-sig/2\x00" + hdr + sha(body)


def pt2(body: bytes, sig: bytes) -> bytes:
    return struct.pack(">I", len(body)) + body + sig


FRAME2_KEYS = v1.FRAME_KEYS | {"aead"}


def seal2(suite: str, aead: str, body: bytes, signer: Any, rcpt_pk: bytes, *, mesh_id: str, from_iid: str,
          from_dev: str, to_iid: str, msg_id: str, exp: int, rcpt_dev: str, pt_override: bytes | None = None,
          frame_max: int = 65536) -> dict[str, Any]:
    if len(body) > body_max(suite, frame_max):
        raise Refused("body_too_large")                       # the sender refuses; it never splits
    hdr = hdr2(suite, aead, mesh_id, from_iid, from_dev, to_iid, msg_id, exp)
    sig = do_sign(suite, signer, sig_input2(hdr, body))
    pt = pt_override if pt_override is not None else pt2(body, sig)
    out = hpke_suite(suite, aead).encrypt(pt, xwing_pub(rcpt_pk), info2(hdr, rcpt_dev))
    return {"v": 2, "t": "sealed", "suite": suite, "aead": aead, "mesh_id": mesh_id, "from_iid": from_iid,
            "from_dev": from_dev, "to_iid": to_iid, "msg_id": msg_id, "exp": exp, "rcpt_dev": rcpt_dev,
            "enc": b64u(out[:XWING_ENC]), "ct": b64u(out[XWING_ENC:])}


def frame_len(fr: dict[str, Any]) -> int:
    """The frame as one WebSocket text message (compact JSON, UTF-8)."""
    return len(json.dumps(fr, separators=(",", ":"), ensure_ascii=False).encode())


def open_frame2(fr: dict[str, Any], *, expected_suite: str, my_mesh: str, my_iid: str, my_dev: str,
                my_seal_seed: bytes, sender_pk: bytes, now: int, max_ahead_s: int, seen: set,
                frame_max: int = 65536) -> bytes:
    """§34.6.4 for a receiver whose pair suite is pq1: step 0 (size), 1a-1c (suite, then shape), then 2-10."""
    if frame_len(fr) > frame_max:
        raise Refused("frame_too_large")
    check_suite(frame_suite(fr), expected_suite)              # 1a, 1b: before any key is touched
    if set(fr) != FRAME2_KEYS or fr["t"] != "sealed" or fr["aead"] not in REGISTRY[fr["suite"]]["aead"]:
        raise Refused("shape")                                # 1c
    if fr["mesh_id"] != my_mesh:
        raise Refused("mesh_id")
    if fr["to_iid"] != my_iid or fr["rcpt_dev"] != my_dev:
        raise Refused("recipient")
    if fr["exp"] < now - v1.DELIVERY_SKEW_S:
        raise Refused("expired")
    if fr["exp"] > now + max_ahead_s + v1.DELIVERY_SKEW_S:
        raise Refused("exp_too_far")
    key = (fr["from_iid"], fr["from_dev"], fr["msg_id"])
    if key in seen:
        raise Refused("replay")
    enc = unb64u(fr["enc"])
    if len(enc) != XWING_ENC or not v1.x25519_ok(enc[1088:]):
        raise Refused("bad_enc")                              # the X25519 half of enc must not be small-order
    hdr = hdr2(fr["suite"], fr["aead"], fr["mesh_id"], fr["from_iid"], fr["from_dev"], fr["to_iid"], fr["msg_id"],
               fr["exp"])
    try:
        pt = hpke_suite(fr["suite"], fr["aead"]).decrypt(enc + unb64u(fr["ct"]), xwing_sk(my_seal_seed),
                                                         info2(hdr, my_dev))
    except Exception:  # noqa: BLE001 — any failure to open is one answer
        raise Refused("open") from None
    sl = REGISTRY[fr["suite"]]["sig_len"]
    if len(pt) < 4 + sl:
        raise Refused("pt_length")
    n = struct.unpack(">I", pt[:4])[0]
    if len(pt) != 4 + n + sl:
        raise Refused("pt_length")
    body, sig = pt[4:4 + n], pt[4 + n:]
    if not do_verify(fr["suite"], sender_pk, sig, sig_input2(hdr, body)):
        raise Refused("signature")
    seen.add(key)
    return body


# --- presence (§34.16): WebAuthn / CTAP2 assertions, ES256 ---------------------------------------------------------
KEY_ORIGIN_HOST = "key.a4sx.example"            # the vectors' key origin; a deployment pins its own (§34.16.2)
KEYSTORES = {"webcrypto", "windows-hello", "macos-keychain", "secret-service", "kernel-keyring", "dpapi",
             "vscode-secretstorage", "file"}
NO_PRESENCE_KEYSTORES = {"secret-service", "kernel-keyring", "dpapi", "vscode-secretstorage", "file"}
UP, UV = 0x01, 0x04


def binding(kind: str, human_iid_: str, key_origin_host: str = KEY_ORIGIN_HOST) -> tuple[str, str]:
    """(rp_id, origin) a credential of this kind must use (§34.16.2): the browser's key origin, or the CLI's
    per-human-cell strings."""
    if kind == "browser":
        return key_origin_host, "https://" + key_origin_host
    if kind == "cli":
        return human_iid_.removeprefix("ins_") + ".hc.a4sx.invalid", "a4sx-cli:" + human_iid_
    raise Refused("presence_binding")


def presence_reg_challenge(suite: str, human_iid_: str, dev: str, sign_pk: bytes, seal_pk: bytes) -> bytes:
    """`reg/2` (§34.16.1, v0.12.1): the registration challenge covers the suite keys only (the credential id and key
    only exist after the `create` call that takes it)."""
    return sha(b"a4sx-human-presence-reg/2\x00" + lp(suite) + lp(human_iid_) + lp(dev) + sign_pk + seal_pk)


def presence_reg_challenge1(suite: str, human_iid_: str, dev: str, sign_pk: bytes, seal_pk: bytes, cred_id: bytes,
                            pk: bytes) -> bytes:
    """v0.12's `reg/1`, refused since v0.12.1 (`presence_challenge`); kept for the negative that shows it."""
    return sha(b"a4sx-human-presence-reg/1\x00" + lp(suite) + lp(human_iid_) + lp(dev) + sign_pk + seal_pk
               + lp(b64u(cred_id)) + pk)


def presence_chain_challenge(rec: dict[str, Any]) -> bytes:
    return sha(b"a4sx-human-presence-chain/1\x00"
               + jcs({k: v for k, v in rec.items() if k not in ("sig", "sig_old", "by_presence")}))


def decision_hash(suite: str, fr: dict[str, Any], body: dict[str, Any]) -> bytes:
    """Recomputed by every verifier from the frame and the body (never taken from the assertion): covers the mesh, the
    human cell, the device, the frame's msg_id (the nonce), and the decision (item hash, cell, hold, decision, exp)."""
    return sha(b"a4sx-human-decision/2\x00" + lp(suite) + lp(fr["mesh_id"]) + lp(fr["from_iid"]) + lp(fr["from_dev"])
               + lp(fr["msg_id"]) + jcs({k: v for k, v in body.items() if k != "presence"}))


def p256_sk(seed: bytes) -> ec.EllipticCurvePrivateKey:
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    return ec.derive_private_key(int.from_bytes(seed, "big") % (n - 1) + 1, ec.SECP256R1())


def p256_pk(sk: ec.EllipticCurvePrivateKey) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return sk.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def make_assertion(sk: ec.EllipticCurvePrivateKey, cred_id: bytes, rp_id: str, origin: str, challenge: bytes, *,
                   flags: int = UP | UV, count: int = 0) -> dict[str, Any]:
    """What an authenticator returns (the client builds clientDataJSON; a CTAP2 caller hashes the same JSON)."""
    cdj = json.dumps({"type": "webauthn.get", "challenge": b64u(challenge), "origin": origin, "crossOrigin": False},
                     separators=(",", ":")).encode()
    ad = sha(rp_id.encode()) + bytes([flags]) + struct.pack(">I", count)
    sig = sk.sign(ad + sha(cdj), ec.ECDSA(hashes.SHA256()))
    return {"cred_id": b64u(cred_id), "authenticator_data": b64u(ad), "client_data_json": b64u(cdj),
            "signature": b64u(sig)}


def check_assertion(a: dict[str, Any] | None, cred: dict[str, Any], challenge: bytes, human_iid_: str, *,
                    last_count: int, key_origin_host: str = KEY_ORIGIN_HOST) -> int:
    """§34.16.3 in order; returns the assertion's signCount (the new high-water mark)."""
    if not isinstance(a, dict):
        raise Refused("presence_required")
    if a.get("cred_id") != cred["cred_id"]:
        raise Refused("presence_unregistered")
    rp_id, origin = binding(cred["kind"], human_iid_, key_origin_host)
    if cred["rp_id"] != rp_id or cred["origin"] != origin:
        raise Refused("presence_binding")
    try:
        cd = json.loads(unb64u(a["client_data_json"]))
    except ValueError:
        raise Refused("presence_client_data") from None
    if not isinstance(cd, dict) or cd.get("type") != "webauthn.get" or cd.get("crossOrigin", False) is not False:
        raise Refused("presence_client_data")
    if cd.get("origin") != origin:
        raise Refused("presence_binding")
    if cd.get("challenge") != b64u(challenge):
        raise Refused("presence_challenge")
    ad = unb64u(a["authenticator_data"])
    if len(ad) < 37 or ad[:32] != sha(rp_id.encode()):
        raise Refused("presence_binding")
    if not ad[32] & UP:
        raise Refused("presence_up")
    if cred.get("uv") and not ad[32] & UV:
        raise Refused("presence_uv")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64u(cred["pk"])).verify(
            unb64u(a["signature"]), ad + sha(unb64u(a["client_data_json"])), ec.ECDSA(hashes.SHA256()))
    except Exception:  # noqa: BLE001
        raise Refused("presence_signature") from None
    count = struct.unpack(">I", ad[33:37])[0]
    if (count or last_count) and count <= last_count:
        raise Refused("presence_counter")              # clone detection; 0 forever means "no clone detection"
    return count


AT, BE, BS = 0x40, 0x08, 0x10
AAGUID_OID = x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")
LEAF_OU = "Authenticator Attestation"                 # the attestation leaf's subject OU (WebAuthn §8.2.1)


ED = 0x80                                     # authenticator data: extension data follows (WebAuthn §6.1)
CRED_ID_MAX = 1023                            # WebAuthn: a credential id is at most 1023 bytes
CBOR_DEPTH_MAX = 8


def _cbor_end(b: bytes, i: int, depth: int = 0) -> int:
    """The offset just past the one CBOR data item starting at `b[i]` (RFC 8949, definite lengths only; an
    indefinite length, a reserved additional-information value or a truncated item is a ValueError). Only finds the
    item's boundary; it decodes nothing."""
    if depth > CBOR_DEPTH_MAX or i >= len(b):
        raise ValueError("cbor")
    mt, ai = b[i] >> 5, b[i] & 31
    i += 1
    if ai < 24:
        val = ai
    elif ai in (24, 25, 26, 27):
        k = 1 << (ai - 24)
        if i + k > len(b):
            raise ValueError("cbor")
        val = int.from_bytes(b[i:i + k], "big")
        i += k
    else:
        raise ValueError("cbor")                      # 28-30 reserved, 31 indefinite: never in CTAP2 canonical CBOR
    if mt in (0, 1, 7):
        return i
    if mt in (2, 3):
        if i + val > len(b):
            raise ValueError("cbor")
        return i + val
    if mt == 6:
        return _cbor_end(b, i, depth + 1)
    if val > len(b) - i:                              # every item takes at least one byte
        raise ValueError("cbor")
    for _ in range(val * (2 if mt == 5 else 1)):
        i = _cbor_end(b, i, depth + 1)
    return i


def attested_credential(ad: bytes) -> tuple[bytes, bytes]:
    """(credential id, credentialPublicKey bytes) from authenticator data with AT set (WebAuthn §6.5.1): the key is
    exactly one CBOR item; after it comes nothing, or, with the ED flag, exactly one CBOR map (the extensions).
    Anything else is a ValueError."""
    if len(ad) < 55:
        raise ValueError("auth_data")
    n = struct.unpack(">H", ad[53:55])[0]
    if not 1 <= n <= CRED_ID_MAX or 55 + n > len(ad):
        raise ValueError("cred_id")
    end = _cbor_end(ad, 55 + n)
    if ad[32] & ED:
        if end >= len(ad) or ad[end] >> 5 != 5 or _cbor_end(ad, end) != len(ad):
            raise ValueError("extensions")
    elif end != len(ad):
        raise ValueError("trailing bytes")
    return ad[55:55 + n], ad[55 + n:end]


def cose_ec2(pk65: bytes) -> bytes:
    """The COSE_Key of an ES256 credential in CTAP2 canonical CBOR (kty 2, alg -7, crv 1, x, y): 77 bytes."""
    return bytes.fromhex("a5010203262001215820") + pk65[1:33] + bytes.fromhex("225820") + pk65[33:65]


def make_attestation(fmt: str, cred_sk: ec.EllipticCurvePrivateKey, cred_id: bytes, aaguid: bytes, rp_id: str,
                     origin: str, challenge: bytes, *, att_sk: ec.EllipticCurvePrivateKey | None = None,
                     x5c: list[bytes] | None = None, flags: int = UP | UV | AT, count: int = 0) -> dict[str, Any]:
    """What a client lays out from a WebAuthn create() / CTAP2 makeCredential answer (the attStmt in JSON)."""
    cdj = json.dumps({"type": "webauthn.create", "challenge": b64u(challenge), "origin": origin, "crossOrigin": False},
                     separators=(",", ":")).encode()
    ad = (sha(rp_id.encode()) + bytes([flags]) + struct.pack(">I", count) + aaguid + struct.pack(">H", len(cred_id))
          + cred_id + cose_ec2(p256_pk(cred_sk)))
    out: dict[str, Any] = {"fmt": fmt, "auth_data": b64u(ad), "client_data_json": b64u(cdj)}
    if fmt == "packed":
        signer = att_sk if x5c else cred_sk                    # without x5c: self attestation
        out["alg"] = -7
        out["sig"] = b64u(signer.sign(ad + sha(cdj), ec.ECDSA(hashes.SHA256())))
        if x5c:
            out["x5c"] = [b64u(c) for c in x5c]
    elif fmt == U2F_FMT:
        # WebAuthn §8.6: the U2F key signs 0x00 ‖ rpIdHash ‖ clientDataHash ‖ credentialId ‖ public key point with its
        # attestation key; the client builds `auth_data` (AAGUID zero, counter 0 for an honest client)
        assert att_sk is not None and x5c
        data = b"\x00" + sha(rp_id.encode()) + sha(cdj) + cred_id + p256_pk(cred_sk)
        out["sig"] = b64u(att_sk.sign(data, ec.ECDSA(hashes.SHA256())))
        out["x5c"] = [b64u(c) for c in x5c]
    return out


U2F_FMT = "fido-u2f"


def acki_of(cert: x509.Certificate) -> str:
    """FIDO MDS3 `attestationCertificateKeyIdentifiers`: the lowercase hex SHA-1 of the attestation certificate's
    subjectPublicKey bit string (RFC 5280 §4.2.1.2 method 1), here for P-256 keys: the uncompressed point. A key that
    isn't P-256 is a ValueError."""
    from cryptography.hazmat.primitives import serialization as _ser
    pk = cert.public_key()
    if not isinstance(pk, ec.EllipticCurvePublicKey) or not isinstance(pk.curve, ec.SECP256R1):
        raise ValueError("acki key")
    point = pk.public_bytes(_ser.Encoding.X962, _ser.PublicFormat.UncompressedPoint)
    return hashlib.sha1(point).hexdigest()  # noqa: S324 — the identifier MDS3 defines, not a security hash


def _valid_at(chain: list[x509.Certificate], at: int) -> None:
    import datetime as _dt
    t = _dt.datetime.fromtimestamp(at, _dt.timezone.utc)
    for c in chain:
        if not c.not_valid_before_utc <= t <= c.not_valid_after_utc:
            raise ValueError("validity")


def check_attestation(att: dict[str, Any] | None, cred: dict[str, Any], challenge: bytes, human_iid_: str,
                      mds: dict[str, Any], now: int, key_origin_host: str, *, at: int | None = None) -> int:
    """§34.16.1: a decide credential's registration (create) with direct attestation, in order, for `fmt` `packed`
    and `fido-u2f`. Certificates are checked at `at`, the registering record's signed time (§34.16.1 check 6); an
    `at` more than the delivery skew ahead of the verifier's clock `now` is `record_time_ahead` (the registry's
    answer; a proxy gives such a record no verdict yet). `at` None: `now` (a caller without a record)."""
    if not isinstance(att, dict):
        raise Refused("presence_required")
    fmt = att.get("fmt")
    if fmt == "none":
        raise Refused("attestation_none")
    if fmt not in ("packed", U2F_FMT):
        raise Refused("attestation_format")                    # tpm: WebAuthn §8.3, not accepted in this draft
    if not att.get("x5c"):
        raise Refused("attestation_self")
    if fmt == U2F_FMT:
        try:
            u2f_leaf = x509.load_der_x509_certificate(unb64u(att["x5c"][0])) if len(att["x5c"]) == 1 else None
            acki = acki_of(u2f_leaf) if u2f_leaf is not None else None
        except Exception:  # noqa: BLE001
            acki = None
        if acki is None:
            raise Refused("attestation_format")                # exactly one certificate, a P-256 key
    if at is None:
        at = now
    if at > now + v1.DELIVERY_SKEW_S:
        raise Refused("record_time_ahead")
    rp_id, origin = binding(cred["kind"], human_iid_, key_origin_host)
    if cred["rp_id"] != rp_id or cred["origin"] != origin:
        raise Refused("presence_binding")
    cd = json.loads(unb64u(att["client_data_json"]))
    if cd.get("type") != "webauthn.create" or cd.get("origin") != origin or cd.get("crossOrigin", False) is not False:
        raise Refused("presence_binding")
    if cd.get("challenge") != b64u(challenge):
        raise Refused("presence_challenge")
    ad = unb64u(att["auth_data"])
    if len(ad) < 55 or ad[:32] != sha(rp_id.encode()):
        raise Refused("presence_binding")
    fl = ad[32]
    if not fl & UP or not fl & AT:
        raise Refused("presence_up")
    if cred.get("uv") and not fl & UV:
        raise Refused("presence_uv")
    if fl & (BE | BS):
        raise Refused("attestation_synced")                   # a synced passkey is never level 2 (level 1: §34.16.1)
    count = struct.unpack(">I", ad[33:37])[0]
    aaguid = ad[37:53]
    try:
        cred_id, key = attested_credential(ad)
    except ValueError:
        raise Refused("attestation_mismatch") from None
    if b64u(cred_id) != cred["cred_id"] or key != cose_ec2(unb64u(cred["pk"])):
        raise Refused("attestation_mismatch")
    if fmt == U2F_FMT:
        _check_u2f(att, cred, ad, cred_id, u2f_leaf, acki, mds, at)
        return count
    if aaguid.hex() not in mds["allow"] or aaguid.hex() in mds.get("compromised", ()):
        raise Refused("aaguid_not_allowed")
    try:
        chain = [x509.load_der_x509_certificate(unb64u(c)) for c in att["x5c"]]
        roots = [x509.load_der_x509_certificate(unb64u(c)) for c in mds["roots"].get(aaguid.hex(), [])]
        leaf = chain[0]
        from cryptography.x509.oid import NameOID
        if [a.value for a in leaf.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)] != [LEAF_OU]:
            raise ValueError("leaf OU")                         # WebAuthn §8.2.1, enforced since v0.12.1
        try:
            ext = leaf.extensions.get_extension_for_oid(AAGUID_OID).value.value
            if ext[-16:] != aaguid:                            # an OCTET STRING holding the 16 bytes
                raise Refused("attestation_mismatch")
        except x509.ExtensionNotFound:
            pass
        _valid_at(chain, at)                                   # at the registration's signed `at`, not the clock
        for a, b in zip(chain, chain[1:]):
            a.verify_directly_issued_by(b)
        top = chain[-1]
        if not any(_issued_or_same(top, r_) for r_ in roots):
            raise ValueError("root")
    except Refused:
        raise
    except Exception:  # noqa: BLE001
        raise Refused("attestation_chain") from None
    try:
        leaf.public_key().verify(unb64u(att["sig"]), ad + sha(unb64u(att["client_data_json"])),
                                 ec.ECDSA(hashes.SHA256()))
    except Exception:  # noqa: BLE001
        raise Refused("attestation_signature") from None
    return count


def _check_u2f(att: dict[str, Any], cred: dict[str, Any], ad: bytes, cred_id: bytes, leaf: x509.Certificate,
               acki: str, mds: dict[str, Any], at: int) -> None:
    """§34.16.1 "U2F-only security keys at level 2" (WebAuthn §8.6), after the checks `packed` shares: touch only
    (`uv` false, else `presence_uv`); counter 0 and AAGUID all zeros (`attestation_mismatch`: the client builds
    `auth_data`, the U2F signature doesn't cover it); the ACKI on `allow_acki` and not on `compromised_acki`, which
    wins (`aaguid_not_allowed`); the one certificate valid at `at` and issued by (or being) a root `roots_acki` lists
    for that ACKI (`attestation_chain`); the U2F signature (`attestation_signature`). The early-Yubico certificate fix
    (informative in §34.16.1) isn't applied here: such a certificate is `attestation_chain`."""
    if cred.get("uv") is not False:
        raise Refused("presence_uv")                           # U2F can't verify the user
    if ad[33:37] != bytes(4) or any(ad[37:53]):
        raise Refused("attestation_mismatch")
    if acki not in mds.get("allow_acki", ()) or acki in mds.get("compromised_acki", ()):
        raise Refused("aaguid_not_allowed")
    try:
        roots = [x509.load_der_x509_certificate(unb64u(c)) for c in mds.get("roots_acki", {}).get(acki, [])]
        _valid_at([leaf], at)
        if not any(_issued_or_same(leaf, r_) for r_ in roots):
            raise ValueError("root")
    except Exception:  # noqa: BLE001
        raise Refused("attestation_chain") from None
    data = b"\x00" + ad[:32] + sha(unb64u(att["client_data_json"])) + cred_id + unb64u(cred["pk"])
    try:
        leaf.public_key().verify(unb64u(att["sig"]), data, ec.ECDSA(hashes.SHA256()))
    except Exception:  # noqa: BLE001
        raise Refused("attestation_signature") from None


def _issued_or_same(cert: x509.Certificate, root: x509.Certificate) -> bool:
    if cert.fingerprint(hashes.SHA256()) == root.fingerprint(hashes.SHA256()):
        return True
    try:
        cert.verify_directly_issued_by(root)
        return True
    except Exception:  # noqa: BLE001
        return False


def check_creation(att: dict[str, Any] | None, cred: dict[str, Any], challenge: bytes, human_iid_: str,
                   key_origin_host: str) -> int:
    """§34.17.3, levels 1 and 3: the creation's binding only, any `fmt` (`none` included); `x5c`, `sig`, the AAGUID
    and BE / BS are not checked."""
    if not isinstance(att, dict):
        raise Refused("presence_required")
    rp_id, origin = binding(cred["kind"], human_iid_, key_origin_host)
    if cred["rp_id"] != rp_id or cred["origin"] != origin:
        raise Refused("presence_binding")
    cd = json.loads(unb64u(att["client_data_json"]))
    if cd.get("type") != "webauthn.create" or cd.get("origin") != origin or cd.get("crossOrigin", False) is not False:
        raise Refused("presence_binding")
    if cd.get("challenge") != b64u(challenge):
        raise Refused("presence_challenge")
    ad = unb64u(att["auth_data"])
    if len(ad) < 55 or ad[:32] != sha(rp_id.encode()):
        raise Refused("presence_binding")
    fl = ad[32]
    if not fl & UP or not fl & AT:
        raise Refused("presence_up")
    if cred.get("uv") and not fl & UV:
        raise Refused("presence_uv")
    try:
        cred_id, key = attested_credential(ad)
    except ValueError:
        raise Refused("attestation_mismatch") from None
    if b64u(cred_id) != cred["cred_id"] or key != cose_ec2(unb64u(cred["pk"])):
        raise Refused("attestation_mismatch")
    return struct.unpack(">I", ad[33:37])[0]


def presence_level(r: dict[str, Any], *, root: bool) -> int | None:
    """§34.17.1: shape and pairing of a record's credential; its level, or None without one."""
    pr = r.get("presence")
    decide = "decide" in (r.get("caps") or [])
    if pr is None:
        if decide or root:
            raise Refused("presence_required")               # every root carries a passkey (§34.17)
        return None
    if not isinstance(pr, dict):
        raise Refused("presence_registration")
    lvl = pr.get("level")
    if not isinstance(lvl, int) or isinstance(lvl, bool) or lvl not in (1, 2, 3):
        raise Refused("presence_level")
    if decide != (lvl in (1, 2)):
        raise Refused("presence_level")                      # decide with 1 or 2; read with 3 (or none)
    kind, auth, ks = pr.get("kind"), pr.get("authenticator"), r.get("keystore")
    if lvl == 1 and (kind != "browser" or auth != "phone" or ks != "webcrypto"):
        raise Refused("presence_level")
    if lvl != 1 and auth == "phone":
        raise Refused("presence_level")
    if lvl == 3 and (kind != "browser" or ks != "webcrypto"):
        raise Refused("presence_level")
    if ks in NO_PRESENCE_KEYSTORES and auth != "roaming":
        raise Refused("decide_needs_presence")
    if pr.get("alg") != -7 or kind not in ("browser", "cli") or auth not in ("platform", "roaming", "phone") \
            or not isinstance(pr.get("uv"), (bool, type(None))):
        raise Refused("presence_registration")
    try:
        cid = unb64u(pr.get("cred_id"))
    except (TypeError, ValueError):
        cid = b""
    if not 1 <= len(cid) <= CRED_ID_MAX:
        raise Refused("presence_registration")             # a credential id is 1 to 1023 bytes
    if lvl != 2 and pr.get("uv") is not True:
        raise Refused("presence_uv")                         # UV on every use at levels 1 and 3
    return lvl


def check_presence_reg(r: dict[str, Any], lvl: int | None, suite: str, human_iid_: str, key_origin_host: str,
                       mds: dict[str, Any] | None, now: int) -> int:
    """§34.16.1 / §34.17.3: the registration at its level: level 2 by direct attestation against the snapshot,
    levels 1 and 3 by the creation's binding."""
    if lvl is None:
        return 0
    pr = r["presence"]
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64u(pr["pk"]))
    except ValueError:
        raise Refused("bad_key") from None
    ch = presence_reg_challenge(suite, human_iid_, r["dev"], unb64u(r["sign_pk"]), unb64u(r["seal_pk"]))
    if lvl == 2:
        if mds is None:
            raise Refused("snapshot_unavailable")             # no usable MDS snapshot: no new level 2
        at = r.get("at")
        return check_attestation(pr.get("attestation"), pr, ch, human_iid_, mds, now, key_origin_host,
                                 at=at if isinstance(at, int) and not isinstance(at, bool) else None)
    return check_creation(pr.get("attestation"), pr, ch, human_iid_, key_origin_host)


# --- the device chain, v2 (§34.15.5) --------------------------------------------------------------------------------
RECORD_MAX = 12288


def chain_sig_input2(rec: dict[str, Any]) -> bytes:
    return b"a4sx-human-chain/2\x00" + jcs({k: v for k, v in rec.items() if k != "sig"})


def sign_rec2(rec: dict[str, Any], sk: Any) -> dict[str, Any]:
    return {**rec, "sig": b64u(do_sign(rec["suite"], sk, chain_sig_input2(rec)))}


def upgrade_old_input(rec: dict[str, Any]) -> bytes:
    return b"a4sx-human-chain-upgrade/1\x00" + jcs({k: v for k, v in rec.items() if k not in ("sig", "sig_old")})


def sign_upgrade(rec: dict[str, Any], old_sk: Any, new_sk: Any) -> dict[str, Any]:
    """Both keys sign: the old one (its own suite) over the upgrade input, the new one over the whole record."""
    r = {**rec, "sig_old": b64u(do_sign(rec["from_suite"], old_sk, upgrade_old_input(rec)))}
    return sign_rec2(r, new_sk)


def human_iid2(suite: str, mesh_id: str, member_id: str, sign_pk: bytes, seal_pk: bytes) -> str:
    return "ins_" + sha(b"a4sx-human-iid/2\x00" + lp(suite) + lp(mesh_id) + lp(member_id) + sign_pk
                        + seal_pk).hex()[:32]


def _components(r: dict[str, Any]) -> set[str]:
    """Every public component of a record's keys, for the no-reuse rule (components count separately)."""
    s, x = unb64u(r["sign_pk"]), unb64u(r["seal_pk"])
    out = {b64u(ed_half(s)), b64u(x[:1184]), b64u(x[1184:])}
    if len(s) == COMP_PK:
        out.add(b64u(s[:MLDSA65_PK]))
    return out


def _rank(suite: str) -> int:
    return REGISTRY[suite]["rank"]


def verify_chain2(recs: list[dict[str, Any]], *, mesh_id: str, member_id: str,
                  pinned: dict[str, Any] | None = None, key_origin_host: str = KEY_ORIGIN_HOST,
                  mds: dict[str, Any] | None = None, now: int = 0) -> dict[str, Any]:
    """§34.2 validity for a chain of `v: 2` records, optionally after a `v: 1` (c1) prefix: in-chain upgrades and
    grants (§34.15.7), the suite rules of §34.15.3, attested presence (§34.16, against the MDS snapshot `mds` at `now`)
    and the pins of §34.3 with the suite floor compared to the highest suite the chain has reached."""
    if not recs:
        raise Refused("chain_size")
    root = recs[0]
    rsuite = C1 if root.get("v") == 1 else root.get("suite")
    if rsuite not in REGISTRY:
        raise Refused("suite_unknown")
    top = max([rsuite] + [r.get("suite") for r in recs if r.get("t") == "upgrade" and r.get("suite") in REGISTRY],
              key=_rank)
    if pinned is not None and _rank(top) < _rank(pinned["suite_floor"]):
        raise Refused("suite_downgrade")                      # the HIGHEST suite reached, never just the root's
    if len(recs) > REGISTRY[top]["max_records"]:
        raise Refused("chain_size")
    n1 = 0
    if rsuite == C1:                                          # the c1 prefix: verified by the v0.12 rules
        while n1 < len(recs) and recs[n1].get("v") == 1:
            n1 += 1
        v1ch = v1.verify_chain(recs[:n1], mesh_id=mesh_id, member_id=member_id)
    for r in recs[n1:]:
        # G6 (v0.12.1): after the first v2 record, a `v: 1` record may only be a c1 device's own removal
        c1_self_removal = rsuite == C1 and r.get("v") == 1 and r.get("t") == "remove" and r.get("dev") == r.get("by")
        if not c1_self_removal and (r.get("v") != 2 or r.get("suite") not in V2_SUITES):
            raise Refused("suite_mixed")
        if len(jcs(r)) > RECORD_MAX:
            raise Refused("record_too_large")
    if rsuite == C1:
        hiid = v1ch["human_iid"]
        live = {d: {**x, "suite": C1} for d, x in v1ch["live"].items()}
        used = {x[k] for x in recs[:n1] for k in ("sign_pk", "seal_pk") if k in x}
        used_devs = {x["dev"] for x in recs[:n1]}
        prev = v1ch["head"]
    else:
        if root.get("t") != "root" or root.get("seq") != 0:
            raise Refused("root")
        spk, xpk = unb64u(root["sign_pk"]), unb64u(root["seal_pk"])
        if root.get("mesh_id") != mesh_id or root.get("member_id") != member_id \
                or root.get("human_iid") != human_iid2(rsuite, mesh_id, member_id, spk, xpk):
            raise Refused("root_binding")
        hiid = root["human_iid"]
        live, used, used_devs, prev = {}, set(), set(), None
    if pinned is not None and (pinned["human_iid"] != hiid or pinned["root_sign_pk"] != root["sign_pk"]
                               or pinned["root_seal_pk"] != root["seal_pk"]):
        raise Refused("pin_mismatch")
    counts: dict[str, int] = {}
    floor = rsuite
    level: dict[str, int | None] = {d: None for d in live}      # §34.17.1; c1 devices have no credential
    vouched: dict[str, bool] = {d: False for d in live}
    held = False                                                # §34.17.4: ever a level-1 or level-2 device?

    def new_keys(r: dict[str, Any], lvl: int | None, *, register: bool = True) -> None:
        """The new keys' rules, then the credential's registration at its level. `register=False`: an `upgrade` that
        keeps its credential, whose creation (and at level 2 its attestation) is never checked again (§34.17.1)."""
        if not sign_key_ok(r["suite"], unb64u(r["sign_pk"])) or not xwing_pk_ok(unb64u(r["seal_pk"])):
            raise Refused("bad_key")
        if len(unb64u(r["sign_pk"])) != REGISTRY[r["suite"]]["sign_pk_len"]:
            raise Refused("bad_key")
        if r.get("keystore") not in KEYSTORES:
            raise Refused("keystore")
        comps = _components(r)
        if comps & used:
            raise Refused("key_reused")
        used.update(comps)
        if not register:
            try:
                ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64u(r["presence"]["pk"]))
            except ValueError:
                raise Refused("bad_key") from None
            return
        counts[r["dev"]] = check_presence_reg(r, lvl, r["suite"], hiid, key_origin_host, mds, now)

    def by_presence(r: dict[str, Any], signer_dev: str) -> None:
        cred = live[signer_dev].get("presence")
        if cred is None:
            raise Refused("presence_required")
        counts[signer_dev] = check_assertion(r.get("by_presence"), cred, presence_chain_challenge(r), hiid,
                                             last_count=counts.get(signer_dev, 0), key_origin_host=key_origin_host)

    for i in range(n1, len(recs)):
        r = recs[i]
        # (1) structure, (2) the record's signature(s), (3) the signer's presence, (4) the new keys and the new
        # credential's registration at its level (§34.2, G4)
        if r.get("seq") != i or r.get("mesh_id") != mesh_id or r.get("human_iid") != hiid:
            raise Refused("binding")
        t = r.get("t")
        if i and (t not in ("add", "remove", "upgrade", "grant") or r.get("prev") != prev):
            raise Refused("prev")
        if r.get("v") == 1:                                  # G6: a c1 device's own removal in a mixed chain
            by = live.get(r.get("by"))
            if by is None:
                raise Refused("by_not_live")
            if by["suite"] != C1:
                raise Refused("suite_mixed")
            if not v1.ed_verify(unb64u(by["sign_pk"]), unb64u(r.get("sig", "")), v1.chain_sig_input(r)):
                raise Refused("signature")
            del live[r["dev"]]
            prev = v1.rec_hash(r)
            continue
        if t == "upgrade":
            old = live.get(r.get("dev"))
            if old is None or r.get("by") != r.get("dev"):
                raise Refused("by_not_live")
            if r.get("from_suite") != old["suite"]:
                raise Refused("suite_mixed")
            if _rank(r["suite"]) <= _rank(r["from_suite"]):
                raise Refused("upgrade_not_higher")
            # a c1 device never has a credential, whatever a v1 record carries (#2634 review nit)
            had = old["suite"] != C1 and old.get("presence") is not None
            if not had and r.get("caps") != ["read"]:
                raise Refused("upgrade_caps")                 # no credential (c1): the upgrade keeps only read
            if not had and r.get("presence") is not None:
                raise Refused("presence_unexpected")          # B-1: an upgrade never adds a credential
            if had and r.get("presence") is not None and any(
                    (r["presence"] if isinstance(r["presence"], dict) else {}).get(k) != old["presence"].get(k)
                    for k in ("cred_id", "pk", "kind", "authenticator", "uv")):
                raise Refused("presence_unexpected")          # #2634 review: the SAME credential, never another
            if not set(r.get("caps", [])) <= set(old["caps"]) or "read" not in r.get("caps", []):
                raise Refused("caps")
            lvl = presence_level(r, root=False)
            if had and lvl is not None and lvl != level.get(r["dev"]):
                raise Refused("presence_level")               # registered again at the same level only
            if not do_verify(r["from_suite"], unb64u(old["sign_pk"]), unb64u(r.get("sig_old", "")),
                             upgrade_old_input(r)):
                raise Refused("upgrade_signature")
            if not do_verify(r["suite"], unb64u(r["sign_pk"]), unb64u(r.get("sig", "")), chain_sig_input2(r)):
                raise Refused("upgrade_signature")
            if had:
                by_presence(r, r["dev"])                      # the CURRENTLY registered credential approves it
            mark = counts.get(r["dev"], 0)
            # §34.17.1 "How a credentialed upgrade is checked": a kept credential is compared with the stored one
            # (above) and bound to the new keys by `by_presence`; its creation and attestation are never re-run
            # (they were over the old keys, and the certificates may have expired since)
            kept = had and r.get("presence") is not None
            new_keys(r, lvl, register=not kept)
            if had:
                counts[r["dev"]] = max(mark, counts.get(r["dev"], 0))  # never lower the clone-detection mark
            live[r["dev"]] = r
            vouched[r["dev"]] = bool(lvl is not None and had and vouched.get(r["dev"]))
            level[r["dev"]] = lvl
            held = held or lvl in (1, 2)
            floor = max(floor, r["suite"], key=_rank)
            prev = v1.rec_hash(r)
            continue
        self_remove = t == "remove" and r.get("dev") == r.get("by")
        if i == 0:
            signer, ssuite = unb64u(root["sign_pk"]), rsuite
        else:
            by = live.get(r.get("by"))
            if by is None:
                raise Refused("by_not_live")
            if by["suite"] == C1 or r["suite"] != by["suite"]:
                raise Refused("suite_mixed")                  # a record is in its signer's suite; G6 for c1 devices
            if not self_remove:
                blvl = level.get(r["by"])
                if blvl in (1, 2) and "decide" in by["caps"]:
                    pass                                      # levels 1 and 2: the same chain authority
                elif t in ("add", "remove") and blvl == 3 and vouched.get(r["by"]) and not held:
                    pass                                      # the bootstrap of a read-only root (§34.17.4)
                else:
                    raise Refused("by_cannot_sign")
            signer, ssuite = unb64u(by["sign_pk"]), by["suite"]
            if t == "add" and _rank(r["suite"]) < _rank(floor):
                raise Refused("suite_downgrade")              # no new device below the chain's suite
        lvl = None
        if t == "grant":                                     # decide again, approved by another decide device
            tgt = live.get(r.get("dev"))
            if tgt is None or r["dev"] == r["by"] or "decide" in tgt["caps"] or r.get("caps") != ["read", "decide"]:
                raise Refused("caps")
            lvl = presence_level(r, root=False)
        elif t in ("root", "add"):
            caps = r.get("caps")
            if not isinstance(caps, list) or not caps or "read" not in caps or not set(caps) <= set(v1.CAPS) \
                    or len(set(caps)) != len(caps):
                raise Refused("caps")
            if r["dev"] in used_devs:
                raise Refused("dev_reused")
            if len(live) >= v1.MAX_LIVE:
                raise Refused("device_limit")
            lvl = presence_level(r, root=t == "root")
        elif t == "remove":
            if r.get("dev") not in live:
                raise Refused("remove_unknown")
        else:
            raise Refused("shape")
        if not do_verify(ssuite, signer, unb64u(r.get("sig", "")), chain_sig_input2(r)):
            raise Refused("signature")
        if i and not self_remove:
            by_presence(r, r["by"])
        if t == "grant":
            tgt = live[r["dev"]]
            if r.get("keystore") not in KEYSTORES:
                raise Refused("keystore")                     # #2634 review: as for an add
            g = {**tgt, "caps": r["caps"], "keystore": r.get("keystore"), "presence": r.get("presence")}
            counts[r["dev"]] = check_presence_reg(g, lvl, tgt["suite"], hiid, key_origin_host, mds, now)
            live[r["dev"]] = g
            level[r["dev"]], vouched[r["dev"]] = lvl, True
        elif t in ("root", "add"):
            new_keys(r, lvl)
            used_devs.add(r["dev"])
            live[r["dev"]] = r
            level[r["dev"]], vouched[r["dev"]] = lvl, lvl is not None
        else:
            del live[r["dev"]]
        held = held or lvl in (1, 2)
        prev = v1.rec_hash(r)
    seq = len(recs) - 1
    if pinned is not None:
        if seq < pinned["seq"]:
            raise Refused("rollback")
        if v1.rec_hash(recs[pinned["seq"]]) != pinned["head"]:
            raise Refused("fork")
    return {"human_iid": hiid, "suite": floor, "seq": seq, "head": prev, "live": live, "root": root,
            "heads": [v1.rec_hash(r) for r in recs], "counts": counts, "levels": {d: level.get(d) for d in live},
            "pq_signatures": all(x["suite"] == PQ1 for x in live.values() if "decide" in x["caps"])}


# --- fingerprints, PoP, device auth, cell keys, v2 ------------------------------------------------------------------
def root_fingerprint2(suite: str, mesh_id: str, member_id: str, sign_pk: bytes, seal_pk: bytes) -> bytes:
    return sha(b"a4sx-human-root/2\x00" + lp(suite) + lp(mesh_id) + lp(member_id) + sign_pk + seal_pk)


def device_fingerprint2(suite: str, human_iid_: str, dev: str, sign_pk: bytes, seal_pk: bytes,
                        presence: dict[str, Any] | None = None) -> bytes:
    """D; for a decide add it also covers the presence credential (cred_id and its public key)."""
    extra = lp(presence["cred_id"]) + unb64u(presence["pk"]) if presence else b""
    return sha(b"a4sx-human-dev/2\x00" + lp(suite) + lp(human_iid_) + lp(dev) + sign_pk + seal_pk + extra)


def pop_input2(suite: str, method: str, path_q: str, ts: int, nonce: str, body: bytes) -> bytes:
    return ("a4sx-mesh-device-pop/2\n" + suite + "\n" + method + "\n" + path_q + "\n" + str(ts) + "\n" + nonce + "\n"
            + hashlib.sha256(body).hexdigest()).encode()


def auth_input2(suite: str, mesh_id: str, human_iid_: str, dev: str, nonce: bytes) -> bytes:
    return b"a4sx-mesh-device-auth/2\x00" + lp(suite) + lp(mesh_id) + lp(human_iid_) + lp(dev) + nonce


def cell_bind_input(suite: str, mesh_id: str, instance_id: str, inst_pk: bytes, sign_pk: bytes) -> bytes:
    return b"a4sx-mesh-cell-keys-bind/2\x00" + lp(suite) + lp(mesh_id) + lp(instance_id) + inst_pk + sign_pk


def cell_keys_input2(suite: str, mesh_id: str, instance_id: str, kseq: int, inst_pk: bytes, sign_pk: bytes,
                     seal_pk: bytes) -> bytes:
    return (b"a4sx-mesh-cell-keys/2\x00" + lp(suite) + lp(mesh_id) + lp(instance_id) + u64(kseq) + inst_pk + sign_pk
            + seal_pk)


def keys_hash(keys: dict[str, Any]) -> str:
    return b64u(sha(jcs(keys)))


ENTRY_MAX = 10240
KEYS_MAX_ENTRIES = 3


def check_cell_keys2(keys: dict[str, Any], *, mesh_id: str, instance_id: str, inst_pk: bytes,
                     pinned: dict[str, Any] | None, my_suite: str = PQ1,
                     keys_ref: dict[str, Any] | None = None) -> dict[str, Any]:
    """A device's check of a cell's `keys` document (§34.15.5): fetched from the keys route, matched to the peer
    record's `keys_ref`; per-entry caps; no reuse with the instance key or across entries; the pins (I4: only the
    device's own suite or a higher one vanishing is a downgrade). Returns the entry for `my_suite`."""
    if keys_ref is not None and (keys_hash(keys) != keys_ref["hash"] or keys.get("kseq") != keys_ref["kseq"]):
        raise Refused("keys_hash")
    lst = keys.get("suites", [])
    if len(lst) > KEYS_MAX_ENTRIES or any(len(jcs(e)) > ENTRY_MAX for e in lst):
        raise Refused("keys_too_large")
    entries = {e.get("suite"): e for e in lst if e.get("suite") in REGISTRY}
    if pinned is not None:
        for s_ in pinned["suites"]:
            if _rank(s_) >= _rank(my_suite) and s_ not in entries:
                raise Refused("suite_downgrade")             # own or a stronger pinned suite vanished
    e = entries.get(my_suite)
    if e is None:
        raise Refused("suite_downgrade" if pinned else "no_common_suite")
    # no reuse (named check, §34.15.4): no entry's Ed25519 half is the instance key; no key component twice
    seen: set[bytes] = {inst_pk}
    for x in entries.values():
        parts = [unb64u(x["seal_pk"])]
        if "sign_pk" in x:
            sp = unb64u(x["sign_pk"])
            parts += [ed_half(sp)] + ([sp[:MLDSA65_PK]] if len(sp) == COMP_PK else [])
        if len(parts[0]) == XWING_PK:
            parts = [parts[0][:1184], parts[0][1184:]] + parts[1:]
        for c in parts:
            if c in seen:
                raise Refused("key_reused")
            seen.add(c)
    spk, xpk = unb64u(e["sign_pk"]), unb64u(e["seal_pk"])
    if not sign_key_ok(my_suite, spk) or not xwing_pk_ok(xpk):
        raise Refused("bad_key")
    if not v1.ed_verify(inst_pk, unb64u(e["bind"]), cell_bind_input(my_suite, mesh_id, instance_id, inst_pk, spk)):
        raise Refused("bind")
    if pinned is not None and my_suite in pinned["suites"]:
        p_ = pinned["suites"][my_suite]
        if p_["sign_pk"] != e["sign_pk"]:
            raise Refused("pin_mismatch")
        if e["kseq"] < p_["kseq"] or (e["kseq"] == p_["kseq"] and e["seal_pk"] != p_["seal_pk"]):
            raise Refused("kseq_rollback")
    if not do_verify(my_suite, spk, unb64u(e["ksig"]),
                     cell_keys_input2(my_suite, mesh_id, instance_id, e["kseq"], inst_pk, spk, xpk)):
        raise Refused("signature")
    return e


# --- decisions, pq1 (§34.16.3) --------------------------------------------------------------------------------------
DECISION2_KEYS = {"v", "t", "mesh_id", "cell_iid", "hold_id", "item_sha256", "decision", "exp", "chain_seq",
                  "chain_head", "presence"}


def check_decision2(body: dict[str, Any], fr: dict[str, Any], *, hold: dict[str, Any], chain: dict[str, Any],
                    now: int, last_count: int | None = None, gate: dict[str, Any] | None = None) -> int:
    """§34.9 step 5 for a pq1 decision (body `v: 2`), then the presence assertion. Returns the new signCount. The
    decision layer: it treats `pad` and `presence.pad` as optional (the decision-layer vectors HC-3 / PQ-3 carry
    none); on the wire `check_frame_body` has already dropped every body that isn't a padded step (§34.6.5)."""
    if set(body) - {"presence", "pad"} != DECISION2_KEYS - {"presence"} or body["v"] != 2 or body["t"] != "decision":
        raise Refused("shape")
    if "pad" in body:    # §34.6.5: JCS(the decision without `presence`) exactly 512 bytes (PQ-3 predates it)
        if not isinstance(body["pad"], str) or body["pad"].strip(" ") \
                or len(jcs({k: x for k, x in body.items() if k != "presence"})) != DECISION_PAD:
            raise Refused("shape")
    pp = body.get("presence", {}).get("pad") if isinstance(body.get("presence"), dict) else None
    if pp is not None:   # v0.12.6: the whole decision is one of the steps (`presence.pad`, outside the decision hash)
        if not isinstance(pp, str) or pp.strip(" ") or len(jcs(body)) not in msg_sizes(fr["suite"]):
            raise Refused("shape")
    v1.check_decision({**{k: x for k, x in body.items() if k not in ("presence", "pad")}, "v": 1}, fr, hold=hold,
                      chain=chain, now=now, gate=gate)
    cred = chain["live"][fr["from_dev"]].get("presence")
    if cred is None:
        raise Refused("presence_required")
    lc = chain["counts"].get(fr["from_dev"], 0) if last_count is None else last_count
    return check_assertion(body.get("presence"), cred, decision_hash(fr["suite"], fr, body), chain["human_iid"],
                           last_count=lc)


# --- chat bodies (v0.12.6, §34.19) ----------------------------------------------------------------------------------
#: the padded sizes of a `msg` body (JCS bytes, §34.19.2): the smallest that holds it; above the largest one that fits
#: under the suite's body cap, the body is padded to the cap itself
MSG_BUCKETS = (2048, 4096, 16384)
#: v0.12.6 (§34.6.5): every body between a device and a cell is exactly one of the steps (2 048, 4 096, 16 384, the
#: chat cap), so size alone doesn't tell its kind: `decision_result`, `withdrawn` and `ack` are 2 048, a `msg`, an
#: `approval_request` and a whole `decision` (with `presence`) the smallest step that holds them
BODY_MIN = 2048
DECISION_PAD = 512                               # JCS(the decision without `presence`), its hashed `pad` (v0.12.1)
ACK_SIZE = BODY_MIN                              # every `ack`, both ways (§34.19.2)
ACK_STATUSES = ("inbox", "waiting", "held", "released", "denied", "expired", "refused", "dropped")
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def ulid(ts_ms: int, rand: bytes) -> str:
    """A ULID (48-bit milliseconds, 80 random bits, Crockford base32, 26 characters): a `conv` (§26.8, §34.19.3)."""
    assert len(rand) == 10 and 0 <= ts_ms < 1 << 48
    n = (ts_ms << 80) | int.from_bytes(rand, "big")
    return "".join(CROCKFORD[(n >> (5 * i)) & 31] for i in reversed(range(26)))


def is_ulid(s: Any) -> bool:
    return isinstance(s, str) and len(s) == 26 and s[0] in "01234567" and all(c in CROCKFORD for c in s)


def padded(body: dict[str, Any], size: int) -> bytes:
    """JCS(body) with `pad` (spaces) making it exactly `size` bytes; `body_too_large` when it can't fit."""
    base = len(jcs({**body, "pad": ""}))
    if base > size:
        raise Refused("body_too_large")
    return jcs({**body, "pad": " " * (size - base)})


def chat_cap(suite: str, frame_max: int = 65536) -> int:
    """The largest `msg` body, both ways (§34.19.2): the body cap at the frame size a device may send, the relay's
    `frame_max` less the 1 280-byte reserve (what `ready` announces, §34.7), so a device's frame at the cap passes."""
    return body_max(suite, frame_max - FRAME_RESERVE)


def msg_sizes(suite: str, frame_max: int = 65536) -> list[int]:
    cap = chat_cap(suite, frame_max)
    return [b for b in MSG_BUCKETS if b < cap] + [cap]


def pad_msg(body: dict[str, Any], suite: str, frame_max: int = 65536) -> bytes:
    """A `msg` body padded to the smallest size of §34.19.2 that holds it; over the cap, the sender refuses."""
    base = len(jcs({**body, "pad": ""}))
    for size in msg_sizes(suite, frame_max):
        if base <= size:
            return padded(body, size)
    raise Refused("body_too_large")


def check_chat_body(raw: bytes, *, direction: str, suite: str, frame_max: int = 65536) -> dict[str, Any]:
    """§34.19.2 for an opened body whose `t` is `msg` or `ack`: the fields, their types and the padded size.
    `direction` is `to_cell` (a device's body at a proxy) or `to_device` (a cell's body at a device). v0.12.7: the
    frame layer runs first (`check_frame_body`: the smallest step, the pads), so a size error is `bad_frame`."""
    check_formats(check_frame_body(raw, suite, frame_max))
    try:
        b = json.loads(raw)
    except ValueError:
        raise Refused("bad_body") from None
    if not isinstance(b, dict) or b.get("v") != 1 or not isinstance(b.get("pad"), str) or b["pad"].strip(" "):
        raise Refused("bad_body")
    if b.get("t") == "msg":
        if len(raw) not in msg_sizes(suite, frame_max):
            raise Refused("bad_body")
        if not isinstance(b.get("text"), str) or not b["text"] or not is_ulid(b.get("conv")):
            raise Refused("bad_body")
        if not isinstance(b.get("ts"), int) or isinstance(b.get("ts"), bool) or b["ts"] < 0:
            raise Refused("bad_body")
        if "reply" in b and b["reply"] is not True:
            raise Refused("bad_body")
        if "in_reply_to" in b and not (isinstance(b["in_reply_to"], str) and len(b["in_reply_to"]) == 22):
            raise Refused("bad_body")
        return b
    if b.get("t") == "ack":
        if len(raw) != ACK_SIZE or not (isinstance(b.get("of"), str) and len(b["of"]) == 22):
            raise Refused("bad_body")
        if direction == "to_device" and b.get("status") not in ACK_STATUSES:
            raise Refused("bad_body")
        if direction == "to_cell" and "status" in b:
            raise Refused("bad_body")
        return b
    raise Refused("bad_body")


def pad_step(body: dict[str, Any], suite: str, frame_max: int = 65536) -> bytes:
    """Any body between a device and a cell (§34.6.5, v0.12.6): `pad` making it the smallest step that holds it."""
    return pad_msg(body, suite, frame_max)


def pad_decision(body: dict[str, Any]) -> dict[str, Any]:
    """A decision (without `presence`) with its hashed `pad` making its JCS exactly 512 bytes (§34.6.5, §34.9 step 3)."""
    return json.loads(padded(body, DECISION_PAD))


def pad_presence(dec: dict[str, Any], suite: str, frame_max: int = 65536) -> dict[str, Any]:
    """v0.12.6: `presence.pad` (spaces, outside the decision hash and the assertion) making JCS(the whole decision)
    the smallest step that holds it."""
    base = len(jcs({**dec, "presence": {**dec["presence"], "pad": ""}}))
    for size in msg_sizes(suite, frame_max):
        if base <= size:
            return {**dec, "presence": {**dec["presence"], "pad": " " * (size - base)}}
    raise Refused("body_too_large")


def check_padded(raw: bytes) -> dict[str, Any]:
    """§34.6.5 (v0.12.6) for `withdrawn`, `decision_result` and `approval_request` as a pqk1 device receives them."""
    b = json.loads(raw)
    if b.get("t") in OUTCOMES or b.get("t") == "approval_request":
        check_formats(b)                                      # v0.12.8: every value in its format
    if b.get("t") in ("withdrawn", "decision_result"):
        if len(raw) != BODY_MIN or not isinstance(b.get("pad"), str) or b["pad"].strip(" "):
            raise Refused("bad_body")
    elif b.get("t") == "approval_request":
        if len(raw) not in msg_sizes(PQK1) or not isinstance(b.get("pad"), str) or b["pad"].strip(" "):
            raise Refused("bad_body")
    return b


def check_ack(b: dict[str, Any], fr: dict[str, Any], sent: dict[str, str]) -> None:
    """§34.19.2: an `ack` counts only for a `msg` this side sent, to the party that answers (`sent`: msg_id -> the
    `to_iid` it went to); `of` and the frame's `from_iid` together, never `of` alone."""
    if sent.get(b["of"]) != fr["from_iid"]:
        raise Refused("ack_unknown")


#: v0.12.8 (§34.6.5): each padded device <-> cell body kind: its version (`v`), its REQUIRED and its OPTIONAL fields
#: (the kind's table). The sets are CLOSED at every nesting level: a field outside them, a missing required field, or a
#: `v` that isn't the kind's is `bad_frame` (an unknown field whatever `v` says). An ill-typed value stays with the
#: layer that reads the body; so does an `ack`'s `status` in the wrong direction (`bad_body`, §34.19.2). Forward
#: compatibility comes through `v`. A decision's `presence` is required on the wire (its `presence.pad` is, PQ-N77);
#: the decision-layer vectors HC-3 and PQ-3 carry none and never pass this layer.
BODY_KINDS: dict[str, tuple[int, frozenset[str], frozenset[str]]] = {
    "msg": (1, frozenset({"v", "t", "text", "conv", "ts", "pad"}), frozenset({"reply", "in_reply_to"})),
    "ack": (1, frozenset({"v", "t", "of", "pad"}), frozenset({"status"})),
    "withdrawn": (1, frozenset({"v", "t", "hold_id", "outcome", "pad"}), frozenset({"reason", "item_sha256"})),
    "decision_result": (1, frozenset({"v", "t", "of", "outcome", "pad"}), frozenset({"reason"})),
    "approval_request": (1, frozenset({"v", "t", "hold_id", "item", "item_sha256", "hold_exp", "chain_seq",
                                       "chain_head", "pad"}), frozenset()),
    "decision": (2, frozenset({"v", "t", "mesh_id", "cell_iid", "hold_id", "item_sha256", "decision", "exp",
                               "chain_seq", "chain_head", "pad", "presence"}), frozenset()),
}
#: the objects inside them, closed the same way (all fields required): a decision's `presence` (§34.16.3), an
#: approval request's `item` and its `sender` (§34.9 step 1)
PRESENCE_FIELDS = frozenset({"cred_id", "authenticator_data", "client_data_json", "signature", "pad"})
ITEM_FIELDS = frozenset({"id", "sender", "where", "mode", "text"})
SENDER_FIELDS = frozenset({"instance_id", "name", "person"})
SAFE_INT = 2 ** 53 - 1
#: v0.12.8 (§34.6.5): `reason` is closed, and only with `outcome: "refused"` (frame layer)
WITHDRAWN_REASONS = frozenset({"sender_revoked", "sender_paused", "out_of_reach"})
RESULT_REASONS = frozenset({
    "shape", "cell_iid", "hold_id", "item_sha256", "exp_cap", "expired", "chain_ahead", "chain_fork",
    "presence_required", "presence_unregistered", "presence_binding", "presence_client_data", "presence_challenge",
    "presence_up", "presence_uv", "presence_signature", "presence_counter", "presence_registration", "presence_level",
    "presence_unexpected", "decide_needs_presence", "bad_key", "attestation_none", "attestation_self",
    "attestation_format", "attestation_synced", "attestation_mismatch", "attestation_chain", "attestation_signature",
    "aaguid_not_allowed", "internal"})


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise Refused("bad_frame")
    return dict(pairs)


def _no_float(_s: str) -> Any:
    raise Refused("bad_frame")      # the bodies carry no fractions or exponents; JCS writes integers plainly


def _safe_int(s: str) -> int:
    n = int(s)
    if abs(n) > SAFE_INT:            # outside I-JSON's range JCS can't round-trip it (RFC 8785 §3.2.2.3)
        raise Refused("bad_frame")
    return n


def parse_canonical(raw: bytes) -> Any:
    """v0.12.8 (§34.6.5): canonical bytes are normative at the frame layer. The body parses (UTF-8 JSON, no duplicate
    keys, integers only and within the safe range) and its bytes equal JCS(parse(raw)): no extra whitespace, keys in
    JCS order, numbers and strings as JCS writes them. Else `bad_frame`."""
    try:
        b = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_keys, parse_float=_no_float,
                       parse_int=_safe_int, parse_constant=_no_float)
    except (ValueError, UnicodeDecodeError):
        raise Refused("bad_frame") from None
    try:
        canon = jcs(b)
    except UnicodeEncodeError:       # a lone surrogate (an escaped "\ud800"): no UTF-8, so no JCS form (PQ-N98)
        raise Refused("bad_frame") from None
    if canon != raw:
        raise Refused("bad_frame")
    return b


def _closed(b: dict[str, Any]) -> None:
    """v0.12.8 (§34.6.5): the kind is known, `v` is the kind's version (decision 2, every other kind 1), the fields are
    exactly the kind's (required all there, nothing outside required + optional) at every nesting level, and
    `presence` (with its `pad`) only on a decision. Else `bad_frame`."""
    kind = BODY_KINDS.get(b.get("t")) if isinstance(b.get("t"), str) else None
    if kind is None:
        raise Refused("bad_frame")
    version, required, optional = kind
    if type(b.get("v")) is not int or b["v"] != version or not required <= set(b) <= required | optional:
        raise Refused("bad_frame")
    if b["t"] == "decision" and not (isinstance(b["presence"], dict) and set(b["presence"]) == PRESENCE_FIELDS):
        raise Refused("bad_frame")
    if b["t"] == "msg" and (("reply" in b) != ("in_reply_to" in b) or b.get("reply", True) is not True):
        raise Refused("bad_frame")                     # together or not at all; `reply` is always `true`
    if "reason" in b:
        codes = WITHDRAWN_REASONS if b["t"] == "withdrawn" else RESULT_REASONS
        if b.get("outcome") != "refused" or not isinstance(b["reason"], str) or b["reason"] not in codes:
            raise Refused("bad_frame")
    if b["t"] == "approval_request":
        item = b["item"]
        if not (isinstance(item, dict) and set(item) == ITEM_FIELDS and isinstance(item["sender"], dict)
                and set(item["sender"]) == SENDER_FIELDS):
            raise Refused("bad_frame")


def check_frame_body(raw: bytes, suite: str, frame_max: int = 65536) -> dict[str, Any]:
    """§34.6.5 "the wire wins": the frame layer, right after a device <-> cell frame opens and before any decision,
    approval or chat logic: the body is one of the steps and carries its `pad` (a decision also `presence.pad`);
    else `bad_frame`. The pads' content: checked here for every body but a decision; a decision's pads are the
    decision layer's (`check_decision2`, `shape`, PQ-N76). v0.12.8: first the canonical bytes, the kind's `v` and its
    closed field set (`presence` only on a decision), all `bad_frame`."""
    b = parse_canonical(raw)
    if not isinstance(b, dict):
        raise Refused("bad_frame")
    _closed(b)
    if len(raw) not in msg_sizes(suite, frame_max):
        raise Refused("bad_frame")
    pads = [b.get("pad")]
    if b.get("t") == "decision":
        pads.append(b["presence"].get("pad") if isinstance(b.get("presence"), dict) else None)
    if any(not isinstance(p, str) for p in pads):
        raise Refused("bad_frame")
    # v0.12.7: the SMALLEST step that holds it (a decision: its hashed pad in place, presence.pad empty)
    empty = ({**b, "presence": {**b["presence"], "pad": ""}} if b.get("t") == "decision" else {**b, "pad": ""})
    base = len(jcs(empty))
    if len(raw) != next((z for z in msg_sizes(suite, frame_max) if z >= base), -1):
        raise Refused("bad_frame")
    if b.get("t") != "decision" and pads[0].strip(" "):
        raise Refused("bad_frame")
    return b


def present_text(raw: str) -> str:
    """SF5: normalize and present plain text; preserve only the three whole RGI subdivision flags."""
    import re
    raw = raw.replace("\r\n", "\n").replace("\r", "\n").replace("\u000b", "\n").replace("\u000c", "\n").replace("\u0085", "\n").replace("\u2028", "\n").replace("\u2029", "\n")
    out=[]; i=0
    allowed={"gbeng","gbsct","gbwls"}
    tags="0123456789abcdefghijklmnopqrstuvwx"
    while i < len(raw):
        if raw[i] == "\U0001f3f4":
            j=i+1; chars=[]
            while j<len(raw) and 0xE0000<=ord(raw[j])<0xE007F: chars.append(chr(ord(raw[j])-0xE0000)); j+=1
            if j<len(raw) and raw[j]=="\U000e007f" and ''.join(chars) in allowed:
                out.append(raw[i:j+1]); i=j+1; continue
        cp=ord(raw[i])
        if 0xE0000<=cp<=0xE007F or cp in {0x061c,0x200e,0x200f} or 0x202a<=cp<=0x202e or 0x2066<=cp<=0x2069 or 0xE0000<=cp<=0xE007f or (cp<32 and cp not in (9,10)) or 0x7f<=cp<=0x9f: i+=1; continue
        out.append(raw[i]); i+=1
    return '\n'.join('> '+line for line in ''.join(out).split('\n'))


# --- v0.12.8: the field formats (§34.6.5 "Field formats"); a broken value is refused by the reading layer ----------
import re as _re

_B64U = _re.compile(r"[A-Za-z0-9_-]+")
_HEX32 = _re.compile(r"[0-9a-f]{32}")
_MESH_NAME = _re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
STATUS = frozenset(ACK_STATUSES)
OUTCOMES = {"withdrawn": frozenset({"released", "denied", "expired", "refused"}),
            "decision_result": frozenset({"accepted", "refused"})}
MODES = frozenset({"accept", "hold", "bypass", "prompting"})


def _b64u(x: Any, n: int | None = None) -> bool:
    return isinstance(x, str) and bool(_B64U.fullmatch(x)) and (n is None or len(x) == n)


def _uint(x: Any) -> bool:
    return type(x) is int and x >= 0


def _prefixed(x: Any, prefix: str) -> bool:
    return isinstance(x, str) and x.startswith(prefix) and bool(_HEX32.fullmatch(x[len(prefix):]))


def _text(x: Any) -> bool:
    return isinstance(x, str) and x != ""


def is_hold_id(x: Any) -> bool:
    """A human cell's hold id (§1.5): `h_` + 22 base64url characters (128 random bits), as the proxy makes it."""
    return isinstance(x, str) and x.startswith("h_") and _b64u(x[2:], 22)


def is_item_id(x: Any) -> bool:
    """`item.id` (§1.5): the held message's id as its sending proxy made it: a ULID, `.`, the 16 lowercase hex of
    that proxy's launch."""
    return (isinstance(x, str) and len(x) == 43 and x[26] == "." and is_ulid(x[:26])
            and bool(_re.fullmatch(r"[0-9a-f]{16}", x[27:])))


def is_person(x: Any) -> bool:
    """`item.sender.person` (§34.9 step 1): the per-mesh handle (`uid_h`, `h_` + 16 base64url, §1.5) or the
    `member_id` (`mbr_` + 32 lowercase hex)."""
    return (isinstance(x, str) and x.startswith("h_") and _b64u(x[2:], 16)) or _prefixed(x, "mbr_")


def check_formats(b: dict[str, Any]) -> dict[str, Any]:
    """§34.6.5 "Field formats" for a body that passed the frame layer: every value of the kind's table in its format,
    else refused (`shape` for a decision, `bad_body` otherwise), never ignored."""
    step = "shape" if b["t"] == "decision" else "bad_body"
    checks: dict[str, Any] = {
        "text": _text, "conv": is_ulid, "ts": _uint, "exp": _uint, "hold_exp": _uint, "chain_seq": _uint,
        "in_reply_to": lambda x: _b64u(x, 22), "of": lambda x: _b64u(x, 22), "hold_id": is_hold_id,
        "item_sha256": lambda x: _b64u(x, 43), "chain_head": lambda x: _b64u(x, 43),
        "mesh_id": lambda x: _prefixed(x, "msh_"), "cell_iid": lambda x: _prefixed(x, "ins_"),
        "status": lambda x: x in STATUS, "decision": lambda x: x in ("deliver", "decline"),
        "outcome": lambda x: x in OUTCOMES.get(b["t"], ()),
    }
    for k, ok in checks.items():
        if k in b and not ok(b[k]):
            raise Refused(step)
    if b["t"] == "approval_request":
        it = b["item"]
        if not (is_item_id(it["id"]) and _text(it["text"]) and isinstance(it["where"], str)
                and (_MESH_NAME.fullmatch(it["where"]) or _prefixed(it["where"], "msh_")) and it["mode"] in MODES
                and _prefixed(it["sender"]["instance_id"], "ins_") and isinstance(it["sender"]["name"], str)
                and _MESH_NAME.fullmatch(it["sender"]["name"]) and is_person(it["sender"]["person"])):
            raise Refused(step)
    if b["t"] == "decision":
        pr = b["presence"]
        if not all(_b64u(pr[k]) for k in ("cred_id", "authenticator_data", "client_data_json", "signature")):
            raise Refused(step)
    return b
