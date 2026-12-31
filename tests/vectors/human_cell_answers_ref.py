"""Reference for the answer to a cell's question (mesh-registry v0.12.45 §34.21.6, §34.21.7): the body `answer`, its hash, the
cell's checks in the spec's order, and the bodies `decision_result` and `withdrawn` that follow. Written from the spec text
alone. This version of the cell asks for a Yes only, so `[[1]]` is the only yes there is."""
from __future__ import annotations

import json
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from tests.vectors import human_cell_pq1_ref as pq
from tests.vectors.human_cell_questions_ref import STEPS, b64u, item_sha256, jcs, sha
from tests.vectors.human_cell_v1_ref import lp

SKEW_S = 60                                   # §28.8: the clock allowance of a frame
FIELDS = {"v", "t", "mesh_id", "cell_iid", "hold_id", "item_sha256", "picks", "exp", "chain_seq", "chain_head", "pad"}


def spaces(o: dict, field: str, size: int, inner: dict | None = None) -> None:
    """Fill `field` of `inner` (part of `o`) with spaces until JCS(o) has `size` bytes."""
    inner = o if inner is None else inner
    inner[field] = ""
    inner[field] = " " * (size - len(jcs(o)))


def hashed(body: dict) -> dict:
    return {k: v for k, v in body.items() if k not in ("presence", "pad2")}


def answer_hash(fr: dict, body: dict, label: bytes = b"a4sx-human-answer/1") -> bytes:
    return sha(label + b"\x00" + b"".join(lp(fr[k]) for k in ("suite", "mesh_id", "from_iid", "from_dev", "msg_id")) + jcs(hashed(body)))


def assertion(sk, cred: dict, challenge: bytes, *, flags: int = pq.UP | pq.UV, count: int = 0) -> dict:
    """What the authenticator returns, with a deterministic signature so that the file can be made again."""
    cdj = json.dumps({"type": "webauthn.get", "challenge": b64u(challenge), "origin": cred["origin"], "crossOrigin": False},
                     separators=(",", ":")).encode()
    ad = sha(cred["rp_id"].encode()) + bytes([flags]) + struct.pack(">I", count)
    sig = sk.sign(ad + sha(cdj), ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    return {"cred_id": cred["cred_id"], "authenticator_data": b64u(ad), "client_data_json": b64u(cdj), "signature": b64u(sig)}


def finish(body: dict, presence: dict | None) -> str:
    """The body as it is sealed: 2 048 bytes (or the next step) through `presence.pad`, or through `pad2` without one."""
    out = dict(body)
    if presence is None:
        spaces(out, "pad2", 2048)
    else:
        out["presence"] = dict(presence, pad="")
        spaces(out, "pad", next(s for s in STEPS if s >= len(jcs(out))), out["presence"])
    return jcs(out).decode()


def check(raw: str, fr: dict, *, question: dict | None, chain: dict, now: int, rule: str, covers: bool) -> str | None:
    """§34.21.6, checks 2 to 6 in their order, then the connection's scope. None: accepted; else the reason."""
    b = json.loads(raw)
    dev, level = chain["live"][fr["from_dev"]], chain["levels"][fr["from_dev"]]
    extra = set(b) - FIELDS
    if not FIELDS <= set(b) or extra not in ({"presence"}, {"pad2"}) or len(jcs(hashed(b))) != 512 or len(raw.encode()) not in STEPS:
        return "shape"
    if b["pad"].strip(" ") or (b.get("pad2") or (b.get("presence") or {}).get("pad") or "").strip(" "):
        return "shape"
    p = b["picks"]
    if not isinstance(p, list) or not all(isinstance(x, list) and x and all(type(n) is int and n >= 1 for n in x)
                                          and x == sorted(set(x)) for x in p):
        return "shape"
    if (b["mesh_id"], b["cell_iid"]) != (fr["mesh_id"], fr["to_iid"]):
        return "cell_iid"
    if question is None or b["hold_id"] != question["hold_id"]:
        return "hold_id"
    if b["item_sha256"] != item_sha256(question["item"]):
        return "item_sha256"
    if p not in ([], [[1]]):
        return "shape"
    strict = level == 3 and "presence" in b
    if b["exp"] > min(fr["exp"], question["hold_exp"], now + (180 if strict else 600 + SKEW_S)):
        return "exp_cap"
    if b["exp"] < now - (0 if strict else SKEW_S):
        return "expired"
    if not 0 <= b["chain_seq"] < len(chain["heads"]):
        return "chain_ahead"
    if b["chain_head"] != chain["heads"][b["chain_seq"]]:
        return "chain_fork"
    if not p:
        return "presence_unexpected" if "presence" in b else None
    if "presence" not in b:
        return "presence_required"
    if level == 3 and rule != "any":
        return "presence_level"
    try:
        pq.check_assertion(b["presence"], dev["presence"], answer_hash(fr, b), fr["from_iid"], last_count=0)
    except pq.Refused as e:
        return e.step
    return None if covers else "scope"


def result(of: str, reason: str | None = None) -> str:
    b = {"v": 1, "t": "decision_result", "of": of, "outcome": "refused" if reason else "accepted", **({"reason": reason} if reason else {})}
    spaces(b, "pad", 2048)
    return jcs(b).decode()


def withdrawn(hold_id: str, outcome: str, **more) -> str:
    b = {"v": 1, "t": "withdrawn", "hold_id": hold_id, "outcome": outcome, **more}
    spaces(b, "pad", 2048)
    return jcs(b).decode()
