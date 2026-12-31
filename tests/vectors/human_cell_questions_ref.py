"""Reference for a cell's question to its person (mesh-registry v0.12.45 §34.21.4, §34.6.5; `own`, via `a4sx`): the item, its hash
and the body `question`. Written from the spec text alone, so the proxy and the page are checked against something neither of
them uses. This version asks for a Yes only: one question, one option "Yes" whose `note` says what happens after it."""
from __future__ import annotations

import re
import unicodedata

from tests.vectors.human_cell_v1_ref import b64u, jcs, sha

TEXT_MAX, AFTER_MAX, CONTEXT_MAX, FACTS_MAX, NAME_MAX, VALUE_MAX = 1000, 500, 1000, 6, 40, 800
STEPS = (2048, 4096, 16384, 46027)          # §34.6.5 with the chat cap of pqk1 at a relay `frame_max` of 65 536
FLAGS = ["\U0001f3f4" + "".join(chr(0xE0000 + ord(c)) for c in code) + "\U000e007f" for code in ("gbeng", "gbsct", "gbwls")]


def normalise(s: str) -> str:
    """§26.20 steps 1 and 2."""
    s = re.sub("\r\n|[\r\v\f\x85\u2028\u2029]", "\n", s)
    out, i = "", 0
    while i < len(s):
        flag = next((f for f in FLAGS if s.startswith(f, i)), None)
        if flag:
            out, i = out + flag, i + len(flag)
            continue
        c, o = s[i], ord(s[i])
        bidi = o in (0x61C, 0x200E, 0x200F) or 0x202A <= o <= 0x202E or 0x2066 <= o <= 0x2069
        if not (bidi or 0xE0000 <= o <= 0xE007F or (unicodedata.category(c) == "Cc" and c not in "\n\t")):
            out += c
        i += 1
    return out


def item(*, question: str, after: str, context: str = "", facts: list | None = None, cell: str, where: str, host: str, asked_at: int) -> dict:
    return {"sort": "own", "cell": cell, "where": where, "host": host, "asked_at": asked_at, "via": "a4sx",
            "questions": [{"text": normalise(question), "options": [{"label": "Yes", "note": normalise(after)}], "many": False}],
            "context": normalise(context),
            "facts": [{"name": normalise(f["name"]), "value": normalise(f["value"])} for f in facts or []]}


def item_sha256(it: dict) -> str:
    return b64u(sha(jcs(it)))


def body(it: dict, *, hold_id: str, hold_exp: int, chain_seq: int, chain_head: str) -> str:
    b = {"v": 1, "t": "question", "hold_id": hold_id, "item": it, "item_sha256": item_sha256(it), "hold_exp": hold_exp,
         "chain_seq": chain_seq, "chain_head": chain_head, "pad": ""}
    n = len(jcs(b))
    b["pad"] = " " * (next(s for s in STEPS if s >= n) - n)
    return jcs(b).decode()


def hello(kinds: list, *, watch: bool = False, **more) -> str:
    b = {"v": 1, "t": "hello", "kinds": kinds, "watch": watch, **more, "pad": ""}
    n = len(jcs(b))
    b["pad"] = " " * (next(s for s in STEPS if s >= n) - n)
    return jcs(b).decode()


__all__ = ["b64u", "body", "hello", "item", "item_sha256", "jcs", "normalise", "sha"]
