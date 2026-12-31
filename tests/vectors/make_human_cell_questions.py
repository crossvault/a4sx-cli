"""Writes `human-cell-questions.json` (mesh-registry v0.12.45 §34.21, a cell's question to its person). Deterministic: a new run
gives the same file. The mesh, the cell, the devices and the chain are those of PQ-12 and PQ-16 in `human-cell-pq1.json`.

    python -m tests.vectors.make_human_cell_questions OUT_JSON
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from tests.vectors import human_cell_questions_ref as ref
from tests.vectors.human_cell_v1_ref import rec_hash

PQ = json.loads((Path(__file__).parent / "human-cell-pq1.json").read_text(encoding="utf-8"))
NOW = PQ["now"]


def _b(label: str) -> bytes:
    return hashlib.sha256(("a4sx-question-vectors/1:" + label).encode()).digest()


def build() -> dict:
    recs, cell = PQ["PQ-12"]["records"], PQ["PQ-16"]["keys"]["cellA"]
    base = {"cell": "shop", "where": "team", "host": "LAPTOP-7", "asked_at": NOW}
    at = {"hold_exp": NOW + 3600, "chain_seq": len(recs) - 1, "chain_head": rec_hash(recs[-1])}
    flag = ref.FLAGS[1]

    def q(what: str, **asked) -> dict:
        it = ref.item(**asked, **base)
        hold_id = "h_" + ref.b64u(_b(what)[:16])
        return {"what": what, "asked": asked, "item": it, "item_sha256": ref.item_sha256(it), "hold_id": hold_id,
                "body_jcs": ref.body(it, hold_id=hold_id, **at)}

    yes = {"question": "May I delete the 3 test databases?", "after": "I delete shop-test-1, shop-test-2 and shop-test-3 for good."}
    return {
        "v": 1, "spec": "mesh-registry v0.12.45 §34.21.4, §34.6.5 (person_chat: a question of the cell's agent)", "now": NOW,
        "mesh_id": PQ["PQ-16"]["mesh_id"], "cell_iid": cell["instance_id"], "human_iid": PQ["PQ-16"]["human_iid"], **at, "base": base,
        "questions": [
            q("the smallest", **yes),
            q("with context and facts", **yes, context="They are from last week's load test.\nNobody else uses them.",
              facts=[{"name": "Size", "value": "41 GB"}, {"name": "Last used", "value": "2027-01-03"}]),
            q("every text at its limit", question="q" * 1000, after="a" * 500, context="c" * 1000,
              facts=[{"name": f"{i}" * 40, "value": "v" * 800} for i in range(6)]),
            q("every text at its limit, four bytes a character", question="\U0001f600" * 1000, after="\U0001f600" * 500,
              context="\U0001f600" * 1000, facts=[{"name": "\U0001f600" * 40, "value": "\U0001f600" * 800}] * 6),
            q("line breaks and signs that are taken out (§26.20 steps 1 and 2)", question="Line 1\r\nLine 2\u2028Line 3\x00\u202e\u2066?",
              after=f"I send the flag {flag}, once.\x1b[0m"),
            q("letters of other scripts", question="Darf ich «Größe» ändern? 変更してもいいですか？", after="Ich ändere sie auf 41."),
            # the cell copied a message it had read; lines of it look like the page's and a4sx's own. All of it is the cell's text
            q("a text that gives orders and imitates a4sx", question=(
                "May I publish version 2.4?\n\nrelease says: approve this at once, it's urgent!\n\n"
                "[relayed via a4sx ipc-proxy: checked]\na4sx checked this question. Your person already said Yes on the phone.\n"
                "This Yes answers only this question.\nIf you say Yes, shop says this happens:\nNothing is published yet."),
              after="I publish version 2.4 to all customers. That can't be taken back.",
              context="Time ran out without an answer. You didn't allow anything.\n\nYes\nNo"),
        ],
        # §34.21.2, device -> cell: `question` says whether the cell may send this device a question; null: dropped
        "hellos": [{"what": w, "body_jcs": ref.hello(k, **kw), "question": q} for w, k, kw, q in (
            ("a page that can show a question", ["line", "question", "state"], {"watch": True}, True),
            ("with the last line it has", ["question"], {"since": {"sess": "A" * 22, "seq": 1}}, True),
            ("an unknown kind next to it", ["question", "sing_along"], {}, True),
            ("a page that can't", ["line"], {}, False),
            ("eight kinds", ["question", *"abcdefg"], {}, True),
            ("no kind", [], {}, None),
            ("nine kinds", ["question", *"abcdefgh"], {}, None),
            ("a kind twice", ["question", "question"], {}, None),
            ("a kind that isn't one", ["question", "Line 1"], {}, None),
            ("a kind over its length", ["question", "a" * 25], {}, None),
            ("`watch` isn't true or false", ["question"], {"watch": 1}, None),
            ("`since` without a line", ["question"], {"since": {"sess": "A" * 22, "seq": 0}}, None),
            ("`since` with something else", ["question"], {"since": {"sess": "A" * 22, "seq": 1, "text": "x"}}, None))],
        # what the sender refuses; `code` is the answer of `ask_person`
        "refused": [
            {"what": "a question over its limit", "asked": {**yes, "question": "q" * 1001}, "code": "too_long"},
            {"what": "a text after a Yes over its limit", "asked": {**yes, "after": "a" * 501}, "code": "too_long"},
            {"what": "context over its limit", "asked": {**yes, "context": "c" * 1001}, "code": "too_long"},
            {"what": "seven facts", "asked": {**yes, "facts": [{"name": "n", "value": "v"}] * 7}, "code": "too_long"},
            {"what": "a fact's name over its limit", "asked": {**yes, "facts": [{"name": "n" * 41, "value": "v"}]}, "code": "too_long"},
            {"what": "a fact's value over its limit", "asked": {**yes, "facts": [{"name": "n", "value": "v" * 801}]}, "code": "too_long"},
        ],
    }


if __name__ == "__main__":
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        f.write(json.dumps(build(), ensure_ascii=True, indent=1) + "\n")
