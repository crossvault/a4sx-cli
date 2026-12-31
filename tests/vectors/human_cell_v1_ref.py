"""Reference construction and checks for the human cell's wire formats (spec mesh-registry v0.12 §34), for the shared
test vectors only (`human-cell-v1.json`). Every primitive is pyca `cryptography`'s (HPKE RFC 9180, Ed25519, X25519,
SHA-256); this module only lays out bytes as §34 says and applies its checks in its order. It is not the product code
(the proxy, H4, and the tab, H3, implement §34 themselves and must pass the same vectors).
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hpke, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

SUITES = {"x25519-sha256-chacha20poly1305": hpke.AEAD.CHACHA20_POLY1305,
          "x25519-sha256-aes128gcm": hpke.AEAD.AES_128_GCM}
DELIVERY_SKEW_S = 60   # §34.6.4: sealed frames and decisions (`exp` checks)
POP_SKEW_S = 120       # §34.4: the PoP and device-auth `ts` window (±120 s)
DECISION_MAX_S = 600
CAPS = ("read", "decide")
MAX_LIVE = 5
MAX_RECORDS = 64
P = 2 ** 255 - 19


class Refused(Exception):
    """A check of §34 failed; `step` names it."""

    def __init__(self, step: str):
        super().__init__(step)
        self.step = step


# --- encodings (§34.6.1) --------------------------------------------------------------------------------------------
def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def lp(s: str) -> bytes:
    b = s.encode()
    assert len(b) < 65536
    return struct.pack(">H", len(b)) + b


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def jcs(obj: Any) -> bytes:
    """RFC 8785 for the values §34 uses (strings, safe integers, lists, objects; no floats)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


# --- keys -------------------------------------------------------------------------------------------------------------
def ed_sk(seed: bytes) -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed)


def ed_pk_raw(sk: ed25519.Ed25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def x_sk(raw: bytes) -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.from_private_bytes(raw)


def x_pk_raw(sk: x25519.X25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def x25519_ok(pk: bytes) -> bool:
    """§34.6.2: a small-order X25519 public key (the DH result would be all zeros) is refused."""
    try:
        x25519.X25519PrivateKey.from_private_bytes(b"\x01" * 32).exchange(x25519.X25519PublicKey.from_public_bytes(pk))
    except ValueError:
        return False
    return True


def ed25519_key_ok(pk: bytes) -> bool:
    """§34.6.2 strict keys: canonical (y < p) and not one of the 8 small-order points. A point is small-order iff it is
    the identity (y = 1) or its Montgomery form u = (1 + y) / (1 - y) is a small-order X25519 point."""
    if len(pk) != 32:
        return False
    y = int.from_bytes(pk, "little") & ((1 << 255) - 1)
    if y >= P:
        return False
    if y == 1:
        return False
    u = (1 + y) * pow((1 - y) % P, P - 2, P) % P
    return x25519_ok(u.to_bytes(32, "little"))


def ed_verify(pk: bytes, sig: bytes, msg: bytes) -> bool:
    """Strict RFC 8032 (§34.6.2): the key check above, then OpenSSL's verify (which refuses S >= L and non-canonical
    encodings)."""
    if not ed25519_key_ok(pk) or len(sig) != 64:
        return False
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
    except (InvalidSignature, ValueError):
        return False
    return True


# --- sealed frames (§34.6.3, §34.6.4) -------------------------------------------------------------------------------
def hdr_bytes(mesh_id: str, from_iid: str, from_dev: str, to_iid: str, msg_id: str, exp: int) -> bytes:
    return (b"a4sx-mesh-sealed/1\x00" + lp(mesh_id) + lp(from_iid) + lp(from_dev) + lp(to_iid) + lp(msg_id)
            + u64(exp))


def info_bytes(hdr: bytes, rcpt_dev: str) -> bytes:
    return b"a4sx-sealed/1\x00" + sha(hdr + lp(rcpt_dev))


def sig_input(hdr: bytes, body: bytes) -> bytes:
    return b"a4sx-mesh-sealed-sig/1\x00" + hdr + sha(body)


def pt_bytes(body: bytes, sig: bytes) -> bytes:
    return struct.pack(">I", len(body)) + body + sig


def seal(suite: str, body: bytes, signer: ed25519.Ed25519PrivateKey, rcpt_pk: bytes, *, mesh_id: str, from_iid: str,
         from_dev: str, to_iid: str, msg_id: str, exp: int, rcpt_dev: str, pt_override: bytes | None = None
         ) -> dict[str, Any]:
    hdr = hdr_bytes(mesh_id, from_iid, from_dev, to_iid, msg_id, exp)
    sig = signer.sign(sig_input(hdr, body))
    pt = pt_override if pt_override is not None else pt_bytes(body, sig)
    out = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, SUITES[suite]).encrypt(
        pt, x25519.X25519PublicKey.from_public_bytes(rcpt_pk), info_bytes(hdr, rcpt_dev))
    return {"v": 1, "t": "sealed", "suite": suite, "mesh_id": mesh_id, "from_iid": from_iid, "from_dev": from_dev,
            "to_iid": to_iid, "msg_id": msg_id, "exp": exp, "rcpt_dev": rcpt_dev, "enc": b64u(out[:32]),
            "ct": b64u(out[32:])}


FRAME_KEYS = {"v", "t", "suite", "mesh_id", "from_iid", "from_dev", "to_iid", "msg_id", "exp", "rcpt_dev", "enc", "ct"}


def open_frame(fr: dict[str, Any], *, my_mesh: str, my_iid: str, my_dev: str, my_sk: bytes, sender_pk: bytes,
               now: int, max_ahead_s: int, seen: set) -> bytes:
    """§34.6.4 in order; returns `body`. `seen` holds (from_iid, from_dev, msg_id) of frames that passed EVERY check
    (it is updated only at the end)."""
    if set(fr) != FRAME_KEYS or fr["v"] != 1 or fr["t"] != "sealed" or fr["suite"] not in SUITES:
        raise Refused("shape")
    if fr["mesh_id"] != my_mesh:
        raise Refused("mesh_id")
    if fr["to_iid"] != my_iid or fr["rcpt_dev"] != my_dev:
        raise Refused("recipient")
    if fr["exp"] < now - DELIVERY_SKEW_S:
        raise Refused("expired")
    if fr["exp"] > now + max_ahead_s + DELIVERY_SKEW_S:
        raise Refused("exp_too_far")
    key = (fr["from_iid"], fr["from_dev"], fr["msg_id"])
    if key in seen:
        raise Refused("replay")
    enc = unb64u(fr["enc"])
    if len(enc) != 32 or not x25519_ok(enc):
        raise Refused("bad_enc")                 # §34.6.2: a small-order enc is refused before OpenBase
    hdr = hdr_bytes(fr["mesh_id"], fr["from_iid"], fr["from_dev"], fr["to_iid"], fr["msg_id"], fr["exp"])
    try:
        pt = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, SUITES[fr["suite"]]).decrypt(
            unb64u(fr["enc"]) + unb64u(fr["ct"]), x_sk(my_sk), info_bytes(hdr, my_dev))
    except Exception:  # noqa: BLE001 — any failure to open is one answer
        raise Refused("open") from None
    if len(pt) < 4 + 64:
        raise Refused("pt_length")
    n = struct.unpack(">I", pt[:4])[0]
    if len(pt) != 4 + n + 64:
        raise Refused("pt_length")
    body, sig = pt[4:4 + n], pt[4 + n:]
    if not ed_verify(sender_pk, sig, sig_input(hdr, body)):
        raise Refused("signature")
    seen.add(key)
    return body


# --- the device chain (§34.2) ---------------------------------------------------------------------------------------
def chain_sig_input(rec: dict[str, Any]) -> bytes:
    return b"a4sx-human-chain/1\x00" + jcs({k: v for k, v in rec.items() if k != "sig"})


def rec_hash(rec: dict[str, Any]) -> str:
    return b64u(sha(jcs(rec)))


def sign_rec(rec: dict[str, Any], sk: ed25519.Ed25519PrivateKey) -> dict[str, Any]:
    return {**rec, "sig": b64u(sk.sign(chain_sig_input(rec)))}


def human_iid(mesh_id: str, member_id: str, sign_pk: bytes, seal_pk: bytes) -> str:
    return "ins_" + sha(b"a4sx-human-iid/1\x00" + lp(mesh_id) + lp(member_id) + sign_pk + seal_pk).hex()[:32]


def verify_chain(recs: list[dict[str, Any]], *, mesh_id: str, member_id: str,
                 pinned: dict[str, Any] | None = None) -> dict[str, Any]:
    """§34.2 validity and §34.3 pinning/rollback. Returns {human_iid, seq, head, live: {dev: rec}, root}."""
    if not recs or len(recs) > MAX_RECORDS:
        raise Refused("chain_size")
    root = recs[0]
    if root.get("t") != "root" or root.get("seq") != 0 or root.get("v") != 1:
        raise Refused("root")
    spk, xpk = unb64u(root["sign_pk"]), unb64u(root["seal_pk"])
    if root.get("mesh_id") != mesh_id or root.get("member_id") != member_id \
            or root.get("human_iid") != human_iid(mesh_id, member_id, spk, xpk):
        raise Refused("root_binding")
    if pinned is not None and (pinned["human_iid"] != root["human_iid"] or pinned["root_sign_pk"] != root["sign_pk"]
                               or pinned["root_seal_pk"] != root["seal_pk"]):
        raise Refused("pin_mismatch")
    live: dict[str, dict[str, Any]] = {}
    used_keys: set[str] = set()
    used_devs: set[str] = set()
    prev = None
    for i, r in enumerate(recs):
        if r.get("v") != 1 or r.get("seq") != i or r.get("mesh_id") != mesh_id \
                or r.get("human_iid") != root["human_iid"]:
            raise Refused("binding")
        t = r.get("t")
        if i == 0:
            signer = spk
        else:
            if t not in ("add", "remove") or r.get("prev") != prev:
                raise Refused("prev")
            by = live.get(r.get("by"))
            if by is None:
                raise Refused("by_not_live")
            if "decide" not in by["caps"] and not (t == "remove" and r.get("dev") == r.get("by")):
                raise Refused("by_cannot_sign")
            signer = unb64u(by["sign_pk"])
        if not ed_verify(signer, unb64u(r.get("sig", "")), chain_sig_input(r)):
            raise Refused("signature")
        if t in ("root", "add"):
            caps = r.get("caps")
            if not isinstance(caps, list) or not caps or "read" not in caps or not set(caps) <= set(CAPS) \
                    or len(set(caps)) != len(caps):
                raise Refused("caps")
            if t == "root" and "decide" not in caps:
                raise Refused("caps")
            if t == "add" and "decide" in caps and "decide" not in live[r["by"]]["caps"]:
                raise Refused("caps")
            if r["dev"] in used_devs:
                raise Refused("dev_reused")
            for k in ("sign_pk", "seal_pk"):
                if r[k] in used_keys:
                    raise Refused("key_reused")
            if r["sign_pk"] == r["seal_pk"] or not ed25519_key_ok(unb64u(r["sign_pk"])) \
                    or not x25519_ok(unb64u(r["seal_pk"])):
                raise Refused("bad_key")
            used_keys |= {r["sign_pk"], r["seal_pk"]}
            used_devs.add(r["dev"])
            live[r["dev"]] = r
            if len(live) > MAX_LIVE:
                raise Refused("device_limit")
        else:
            if r.get("dev") not in live:
                raise Refused("remove_unknown")
            del live[r["dev"]]
        prev = rec_hash(r)
    seq = len(recs) - 1
    if pinned is not None:
        if seq < pinned["seq"]:
            raise Refused("rollback")
        if rec_hash(recs[pinned["seq"]]) != pinned["head"]:
            raise Refused("fork")
    return {"human_iid": root["human_iid"], "seq": seq, "head": prev, "live": live, "root": root,
            "heads": [rec_hash(r) for r in recs]}


# --- fingerprints, PoP, device auth, cell keys ---------------------------------------------------------------------
def words(digest: bytes, n: int, wordlist: list[str]) -> list[str]:
    bits = int.from_bytes(digest, "big")
    total = len(digest) * 8
    return [wordlist[(bits >> (total - 11 * (i + 1))) & 0x7FF] for i in range(n)]


def root_fingerprint(mesh_id: str, member_id: str, sign_pk: bytes, seal_pk: bytes) -> bytes:
    return sha(b"a4sx-human-root/1\x00" + lp(mesh_id) + lp(member_id) + sign_pk + seal_pk)


def device_fingerprint(human_iid_: str, dev: str, sign_pk: bytes, seal_pk: bytes) -> bytes:
    return sha(b"a4sx-human-dev/1\x00" + lp(human_iid_) + lp(dev) + sign_pk + seal_pk)


def pop_input(method: str, path_q: str, ts: int, nonce: str, body: bytes) -> bytes:
    return ("a4sx-mesh-device-pop/1\n" + method + "\n" + path_q + "\n" + str(ts) + "\n" + nonce + "\n"
            + hashlib.sha256(body).hexdigest()).encode()


def auth_input(mesh_id: str, human_iid_: str, dev: str, nonce: bytes) -> bytes:
    return b"a4sx-mesh-device-auth/1\x00" + lp(mesh_id) + lp(human_iid_) + lp(dev) + nonce


def cell_keys_input(mesh_id: str, instance_id: str, kseq: int, sign_pk: bytes, seal_pk: bytes) -> bytes:
    return b"a4sx-mesh-cell-keys/1\x00" + lp(mesh_id) + lp(instance_id) + u64(kseq) + sign_pk + seal_pk


# --- decisions (§34.9) -----------------------------------------------------------------------------------------------
CHAIN_FRESH_S = 60


def check_decision(body: dict[str, Any], fr: dict[str, Any], *, hold: dict[str, Any], chain: dict[str, Any],
                   now: int, gate: dict[str, Any] | None = None) -> None:
    """§34.9 steps 4 and 5 after the frame opened (its signer was a live device of `chain`). `gate`: the proxy's
    state for that human cell — {paused, confirmed, fetched_at} (default: not paused, confirmed, fetched now)."""
    g = {"paused": False, "confirmed": True, "fetched_at": now, **(gate or {})}
    if g["paused"]:
        raise Refused("paused")
    if not g["confirmed"]:
        raise Refused("unconfirmed")
    if now - g["fetched_at"] > CHAIN_FRESH_S:
        raise Refused("stale_chain")
    want = {"v", "t", "mesh_id", "cell_iid", "hold_id", "item_sha256", "decision", "exp", "chain_seq", "chain_head"}
    if set(body) != want or body["v"] != 1 or body["t"] != "decision" or body["decision"] not in ("deliver", "decline"):
        raise Refused("shape")
    if body["mesh_id"] != fr["mesh_id"] or body["cell_iid"] != fr["to_iid"]:
        raise Refused("cell_iid")
    dev = chain["live"].get(fr["from_dev"])
    if dev is None:
        raise Refused("device_not_live")
    if "decide" not in dev["caps"]:
        raise Refused("device_cannot_decide")
    if body["hold_id"] != hold["hold_id"]:
        raise Refused("hold_id")
    if body["item_sha256"] != b64u(sha(jcs(hold["item"]))):
        raise Refused("item_sha256")
    if body["exp"] > fr["exp"] or body["exp"] > hold["hold_exp"] \
            or body["exp"] > now + DECISION_MAX_S + DELIVERY_SKEW_S:
        raise Refused("exp_cap")
    if body["exp"] < now - DELIVERY_SKEW_S:
        raise Refused("expired")
    if not isinstance(body["chain_seq"], int) or not 0 <= body["chain_seq"] <= chain["seq"]:
        raise Refused("chain_ahead")
    if body["chain_head"] != chain["heads"][body["chain_seq"]]:
        raise Refused("chain_fork")


def check_cell_keys(keys: dict[str, Any], *, mesh_id: str, instance_id: str, pinned: dict[str, Any]) -> None:
    """§34.5: a device's check of a cell's published `keys` against its pin {sign_pk (raw b64u), kseq}."""
    spk = unb64u(pinned["sign_pk"])
    seal_pk = unb64u(keys["seal_pk"])
    if not x25519_ok(seal_pk):
        raise Refused("bad_key")
    if not ed_verify(spk, unb64u(keys["ksig"]), cell_keys_input(mesh_id, instance_id, keys["kseq"], spk, seal_pk)):
        raise Refused("signature")
    if keys["kseq"] < pinned["kseq"]:
        raise Refused("kseq_rollback")
