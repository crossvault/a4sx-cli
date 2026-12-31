"""Reference for connecting a computer to its person (mesh-registry v0.12.43 §34.22, `person_chat`): the MAC over the link's
key, the cell's MAC back, and the check value in a copied command. Written from the spec text alone, so the client and
the page are checked against something neither of them uses. The cell's MAC covers its keys document's `pop_spki` and
`suites` exactly as they stand there; only a MAC that fits counts, and `ok` and `waits` are never believed for more than a text.
"""
from __future__ import annotations

import hashlib
import hmac
import re

from tests.vectors.human_cell_v1_ref import b64u, jcs, sha, unb64u

CONNECT = b"a4sx-human-connect/1\x00"
CONNECT_CELL = b"a4sx-human-connect-cell/1\x00"
CHECK = b"a4sx-human-check/1\x00"
KEY_LEN = 32
AHEAD_S = 120
CHECK_FRESH_S = 24 * 3600

PERSON_FIELDS = ("id", "mesh_id", "member_id", "cell_iid", "human_iid", "root_sign_pk", "root_seal_pk", "key_origin", "dev", "here",
                 "approve", "rev")
CELL_FIELDS = ("id", "mesh_id", "human_iid", "cell_iid", "pop_spki", "suites")
CHECK_FIELDS = ("mesh_id", "member_id", "human_iid", "root_sign_pk", "root_seal_pk", "key_origin", "approve", "rev", "made")
_NUM = r"(?:0|[1-9][0-9]{0,11})"
_VALUE = re.compile(rf"a4sx-hc1-([as])\.({_NUM})\.({_NUM})\.([A-Za-z0-9_-]{{43}})")


def _mac(key: bytes, label: bytes, doc: dict) -> str:
    if len(key) != KEY_LEN:
        raise ValueError("connect_key")
    return b64u(hmac.new(key, label + jcs(doc), hashlib.sha256).digest())


def person_mac(key: bytes, f: dict) -> str:
    return _mac(key, CONNECT, {"v": 1, **{k: f[k] for k in PERSON_FIELDS}})


def cell_mac(key: bytes, f: dict) -> str:
    return _mac(key, CONNECT_CELL, {"v": 1, **{k: f[k] for k in CELL_FIELDS}})


def check_value(f: dict) -> str:
    h = b64u(sha(CHECK + jcs({"v": 1, **{k: f[k] for k in CHECK_FIELDS}})))
    return f"a4sx-hc1-{ {'any': 'a', 'strong': 's'}[f['approve']] }.{f['rev']}.{f['made']}.{h}"


def check_command(value: str, root: dict, now: int) -> tuple[bool, str]:
    """(confirmed, rule): the value against the root the chain shows, and the rule that counts then."""
    m = _VALUE.fullmatch(value)
    if not m:
        return False, "unknown"
    approve, rev, made = {"a": "any", "s": "strong"}[m[1]], int(m[2]), int(m[3])
    if not hmac.compare_digest(check_value({**root, "approve": approve, "rev": rev, "made": made}), value):
        return False, "unknown"
    fresh = now - CHECK_FRESH_S <= made <= now + AHEAD_S and rev <= now + AHEAD_S
    return True, approve if fresh else "unknown"


def link(key_origin: str, ident: str, key: bytes) -> str:
    return f"https://{key_origin}/connect#i={ident}&k={b64u(key)}"


__all__ = ["b64u", "cell_mac", "check_command", "check_value", "link", "person_mac", "unb64u"]
