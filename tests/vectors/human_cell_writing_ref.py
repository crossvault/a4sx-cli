"""Reference for opening writing (mesh-registry v0.12.47 §34.21.12): the body `writing`, what the passkey signs for it, the
cell's checks, and the signature on a line. Written from the spec text alone."""
from __future__ import annotations

import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from tests.vectors import human_cell_pq1_ref as pq
from tests.vectors.human_cell_answers_ref import hashed
from tests.vectors.human_cell_questions_ref import STEPS, jcs, sha
from tests.vectors.human_cell_v1_ref import lp, unb64u

BASE = {"v", "t", "mesh_id", "dev", "at", "pad"}
OPEN, END = BASE | {"write_pk", "until", "presence"}, BASE | {"end", "pad2"}
P25519 = 2 ** 255 - 19


def writing_hash(fr: dict, body: dict, label: bytes = b"a4sx-human-writing/1") -> bytes:
    return sha(label + b"\x00" + lp(fr["suite"]) + jcs({"v": 1, "mesh_id": body["mesh_id"], "human_iid": fr["from_iid"], "dev": body["dev"],
                                                      "write_pk": body["write_pk"], "at": body["at"], "until": body["until"]}))


def line_input(fr: dict, body: dict, label: bytes = b"a4sx-human-line/1") -> bytes:
    return (label + b"\x00" + b"".join(lp(fr[k]) for k in ("mesh_id", "from_iid", "from_dev", "to_iid", "msg_id"))
            + fr["exp"].to_bytes(8, "big") + jcs({k: v for k, v in body.items() if k not in ("write_sig", "pad")}))


def good_key(text: object) -> bool:
    """43 characters of canonical b64u, a point below p, and not the neutral one (the examples' only small-order point)."""
    try:
        raw = unb64u(text)
    except (ValueError, TypeError, AttributeError):
        return False
    y = int.from_bytes(raw, "little") & (2 ** 255 - 1)
    return len(raw) == 32 and y < P25519 and y != 1


def check(raw: str, fr: dict, *, chain: dict, now: int, rule: str, prompts: bool, ended: int, resumed_at: int) -> str | None:
    """None: it opens (or ends) writing; else the reason."""
    b = json.loads(raw)
    is_end = "end" in b
    if set(b) != (END if is_end else OPEN) or len(jcs(hashed(b))) != 512 or len(raw.encode()) not in STEPS:
        return "shape"
    if b["pad"].strip(" ") or (b["pad2"] if is_end else b["presence"]["pad"]).strip(" "):
        return "shape"
    if type(b["v"]) is not int or b["v"] != 1 or type(b["at"]) is not int or b["at"] < 0:
        return "shape"
    if not is_end and b["dev"] != fr["from_dev"]:
        return "shape"
    if b["mesh_id"] != fr["mesh_id"]:
        return "cell_iid"
    if is_end:
        if b["end"] is not True or b["at"] > now + 120:
            return "shape"
        return None if b["dev"] in chain["live"] else "device_not_live"
    if type(b["until"]) is not int or not b["at"] < b["until"] <= b["at"] + 43200 or not good_key(b["write_pk"]):
        return "shape"
    if chain["levels"][b["dev"]] == 3 and rule != "any":
        return "presence_level"
    if b["at"] > now + 120:
        return "exp_cap"
    if b["until"] <= now or (not prompts and b["at"] + 3600 <= now):
        return "expired"
    try:
        pq.check_assertion(b["presence"], chain["live"][b["dev"]]["presence"], writing_hash(fr, b), fr["from_iid"], last_count=0)
    except pq.Refused as e:
        return e.step
    return "ended" if b["at"] <= max(ended, resumed_at) else None


def line_fits(pk: str, fr: dict, body: dict) -> bool:
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(unb64u(pk)).verify(unb64u(body["write_sig"]), line_input(fr, body))
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False
    return True
