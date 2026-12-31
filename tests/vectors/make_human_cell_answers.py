"""Writes `human-cell-answers.json` (mesh-registry v0.12.45 §34.21.6): answers to the smallest question of
`human-cell-questions.json`, what the cell says to each, how a question ends, and questions a page refuses. Deterministic.

    python -m tests.vectors.make_human_cell_answers OUT_JSON

The devices are those of PQ-16: f1 (level 2), f2 (level 1), f3 (a computer's passkey, level 3). `now` is the cell's time.
`frame` is the header of the ANSWER's own frame; its `exp` is the one an answer may not outlive, never the question's."""
from __future__ import annotations

import hashlib
import json
import sys

from tests.vectors import human_cell_answers_ref as ref
from tests.vectors import human_cell_pq1_ref as pq
from tests.vectors import human_cell_questions_ref as qref
from tests.vectors import make_human_cell_questions as mq
from tests.vectors.human_cell_v1_ref import rec_hash
from tests.vectors.make_human_cell_pq1 import seed

PQ, NOW = mq.PQ, mq.NOW
DEV = {n: PQ["PQ-16"]["keys"][n]["dev"] for n in ("f1", "f2", "f3")}
RECS = PQ["PQ-12"]["records"]
CHAIN = {"live": {r["dev"]: r for r in RECS}, "levels": PQ["PQ-12"]["levels"], "heads": [rec_hash(r) for r in RECS]}
OTHER = "ins_" + "9" * 32


def build() -> dict:
    qs = mq.build()
    q = {k: qs["questions"][0][k] for k in ("hold_id", "item", "item_sha256", "body_jcs")}
    q["hold_exp"] = qs["hold_exp"]
    out = []

    def case(what, frm, picks, *, rule="any", covers=True, now=NOW, valid=None, frame_exp=None, presence=None, flags=pq.UP | pq.UV,
             label=b"a4sx-human-answer/1", pad=512, gone=False, signer=None, **over):
        yes = picks != [] if presence is None else presence
        exp = NOW + (valid if valid is not None else 120 if frm == "f3" and yes else 600)
        fr = {"v": 2, "t": "sealed", "suite": "a4sx-hc-pqk1", "aead": "aes256gcm", "mesh_id": qs["mesh_id"], "from_iid": qs["human_iid"],
              "from_dev": DEV[frm], "to_iid": qs["cell_iid"], "rcpt_dev": "cell",
              "msg_id": ref.b64u(hashlib.sha256(b"a4sx-answer-vectors/1:" + what.encode()).digest()[:16]),
              "exp": frame_exp if frame_exp is not None else exp}
        b = {"v": 1, "t": "answer", "mesh_id": qs["mesh_id"], "cell_iid": qs["cell_iid"], "hold_id": q["hold_id"],
             "item_sha256": q["item_sha256"], "picks": picks, "exp": exp, "chain_seq": qs["chain_seq"], "chain_head": qs["chain_head"], **over}
        ref.spaces(b, "pad", pad)
        h = ref.answer_hash(fr, b)
        a = None
        if yes:
            who = signer or frm
            a = ref.assertion(pq.p256_sk(seed(f"pq1:{who}.p256")), CHAIN["live"][DEV[who]]["presence"], ref.answer_hash(fr, b, label),
                              flags=flags, count=1000 if who == "f1" else 0)      # f1's passkey counts, above its registration; the others don't
        raw = ref.finish(b, a)
        why = ref.check(raw, fr, question=None if gone else q, chain=CHAIN, now=now, rule=rule, covers=covers)
        out.append({"what": what, "from": frm, "now": now, "rule": rule, "covers_questions": covers, "question_open": not gone, "frame": fr,
                    "body_jcs": raw, "answer_hash": ref.b64u(h), "reason": why, "result_jcs": ref.result(fr["msg_id"], why)})

    yes, no = [[1]], []
    case("a yes with a security key (level 2)", "f1", yes)
    case("a yes with another device's passkey (level 1)", "f2", yes)
    case("a yes with this computer's passkey (level 3), rule `any`", "f3", yes)
    case("a no", "f1", no)
    case("a no from a level-3 device, rule `strong`, and the connection doesn't cover questions", "f3", no, rule="strong", covers=False)
    case("a yes the connection doesn't cover", "f1", yes, covers=False)
    case("a yes with this computer's passkey, rule `strong`", "f3", yes, rule="strong")
    case("a yes with this computer's passkey, rule `unknown`", "f3", yes, rule="unknown")
    case("a yes without a passkey", "f1", yes, presence=False)
    case("a no with a passkey", "f1", no, presence=True)
    case("a second option", "f1", [[2]])
    case("an answer to two questions", "f1", [[1], [1]])
    case("the same option twice", "f1", [[1, 1]])
    case("an option 0", "f1", [[0]])
    case("an empty list for the question", "f1", [[]])
    case("`true` for an option", "f1", [[True]])
    case("a question that isn't open", "f1", yes, gone=True)
    case("another question's id", "f1", yes, hold_id=qs["questions"][1]["hold_id"])
    case("another text than the cell asked", "f1", yes, item_sha256=qs["questions"][1]["item_sha256"])
    case("for another cell", "f1", yes, cell_iid=OTHER)
    case("for another mesh", "f1", yes, mesh_id="msh_" + "9" * 32)
    case("valid for longer than its own frame", "f1", yes, frame_exp=NOW + 599)
    case("valid for longer than the question", "f1", yes, exp=q["hold_exp"] + 1, frame_exp=q["hold_exp"] + 1, now=q["hold_exp"] - 100)
    case("valid for more than 600 s", "f1", yes, valid=661)
    case("level 3: valid for 180 s, the most the cell takes", "f3", yes, valid=180)
    case("level 3: valid for 181 s", "f3", yes, valid=181)
    case("level 3: at its last second", "f3", yes, now=NOW + 120)
    case("level 3: one second late (no clock allowance)", "f3", yes, now=NOW + 121)
    case("level 2: late within the clock allowance", "f1", yes, now=NOW + 659)
    case("level 2: too late, in a frame that isn't", "f1", yes, now=NOW + 661, frame_exp=NOW + 700)
    case("a chain the cell doesn't have yet", "f1", yes, chain_seq=len(RECS))
    case("another chain", "f1", yes, chain_head="A" * 43)
    case("the passkey signed a decision, not an answer", "f1", yes, label=b"a4sx-human-decision/2")
    case("the passkey of another device", "f1", yes, signer="f2")
    case("the passkey without user verification", "f1", yes, flags=pq.UP)
    case("the hashed part isn't 512 bytes", "f1", yes, pad=513)

    it, yes_note = q["item"], q["item"]["questions"][0]["options"][0]

    def one(**kw):
        return {**it, "questions": [{**it["questions"][0], **kw}]}
    bad = [
        ("two questions", {**it, "questions": it["questions"] * 2}), ("no question", {**it, "questions": []}),
        ("two options", one(options=[yes_note, {"label": "Always", "note": "I never ask again."}])), ("no option", one(options=[])),
        ("an option with another name than Yes", one(options=[{**yes_note, "label": "Allow all"}])),
        ("an option without what happens after it", one(options=[{**yes_note, "note": ""}])),
        ("several may be chosen", one(many=True)), ("a question of a harness", {**it, "via": "harness"}),
        ("a question about a tool", {**it, "sort": "tool"}), ("an empty question", one(text="")), ("a question over its limit", one(text="q" * 1001)),
        ("context over its limit", {**it, "context": "c" * 1001}), ("seven facts", {**it, "facts": [{"name": "n", "value": "v"}] * 7}),
        ("a fact with a third field", {**it, "facts": [{"name": "n", "value": "v", "link": "https://example.com"}]}),
        ("a text direction sign that the cell should have taken out", one(text="May I \u202edelete it?")),
        ("a carriage return", {**it, "context": "a\r\nb"}), ("a field nobody knows", {**it, "html": "<b>Yes</b>"}),
        ("a field that is missing", {k: v for k, v in it.items() if k != "host"}), ("a time that isn't a whole number", {**it, "asked_at": str(NOW)}),
    ]
    at = {k: qs[k] for k in ("hold_exp", "chain_seq", "chain_head")}
    refused = [{"what": w, "body_jcs": qref.body(i, hold_id=q["hold_id"], **at)} for w, i in bad]
    other = json.loads(qref.body(it, hold_id=q["hold_id"], **at))
    refused += [
        {"what": "a hash of another item", "body_jcs": qref.jcs({**other, "item_sha256": qs["questions"][1]["item_sha256"]}).decode()},
        {"what": "open for less than 5 minutes", "body_jcs": qref.body(it, hold_id=q["hold_id"], **{**at, "hold_exp": NOW + 299})},
        {"what": "open for more than 24 hours", "body_jcs": qref.body(it, hold_id=q["hold_id"], **{**at, "hold_exp": NOW + 86401})},
        {"what": "a known `hold_id` with another item (after the first one)",
         "body_jcs": qref.body(qs["questions"][1]["item"], hold_id=q["hold_id"], **at), "after": q["body_jcs"]}]
    first, late = out[2], [a for a in out if a["what"] in ("a yes with another device's passkey (level 1)", "a no")]
    gone = ref.withdrawn(q["hold_id"], "answered", item_sha256=q["item_sha256"], picks=yes, by=DEV["f3"], by_level=3)
    second = [{"what": f"{a['what']}, after the first answer counted", "first": first["body_jcs"], "first_frame": first["frame"],
               "second": a["body_jcs"], "second_frame": a["frame"], "result_jcs": ref.result(a["frame"]["msg_id"], "hold_id"),
               "withdrawn_jcs": gone} for a in late]
    ends = [("the person said yes", "answered", {"item_sha256": q["item_sha256"], "picks": yes, "by": DEV["f3"], "by_level": 3}),
            ("the person said no", "no", {"item_sha256": q["item_sha256"], "picks": no, "by": DEV["f2"], "by_level": 1}),
            ("its time ran out", "expired", {}), ("the cell may no longer ask, or took it back", "cancelled", {})]
    return {"v": 1, "spec": "mesh-registry v0.12.45 §34.21.6, §34.21.7 (person_chat: the answer to a question of the cell's agent)",
            "now": NOW, "devices": {n: {"dev": d, "level": CHAIN["levels"][d]} for n, d in DEV.items()}, "question": q, "answers": out,
            "ends": [{"what": w, "body_jcs": ref.withdrawn(q["hold_id"], o, **kw)} for w, o, kw in ends], "second_answers": second, "refused_questions": refused}


if __name__ == "__main__":
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        f.write(json.dumps(build(), ensure_ascii=True, indent=1) + "\n")
