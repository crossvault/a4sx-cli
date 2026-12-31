"""Writes `human-cell-writing.json` (mesh-registry v0.12.47 §34.21.12): bodies that open or end writing, what the cell says to
each, and lines with their signature. Deterministic.

    python -m tests.vectors.make_human_cell_writing OUT_JSON

The devices are those of PQ-16, as in `human-cell-answers.json`. `now` is the cell's time, `prompts` whether its harness asks
before it acts, `ended` the time up to which this device's writing has ended there, `resumed_at` that of the chain's answer."""
from __future__ import annotations

import hashlib
import json
import sys

from cryptography.hazmat.primitives.asymmetric import ed25519

from tests.vectors import human_cell_pq1_ref as pq
from tests.vectors import human_cell_writing_ref as ref
from tests.vectors.human_cell_answers_ref import assertion, finish, spaces
from tests.vectors.human_cell_questions_ref import b64u
from tests.vectors.make_human_cell_answers import CHAIN, DEV, NOW, mq
from tests.vectors.make_human_cell_pq1 import seed

HOUR = 3600
SK = {n: ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"a4sx-writing-vectors/1:" + n.encode()).digest()) for n in DEV}
PK = {n: b64u(k.public_key().public_bytes_raw()) for n, k in SK.items()}


def build() -> dict:
    qs = mq.build()

    def frame(what, frm, exp):
        return {"v": 2, "t": "sealed", "suite": "a4sx-hc-pqk1", "aead": "aes256gcm", "mesh_id": qs["mesh_id"], "from_iid": qs["human_iid"],
                "from_dev": DEV[frm], "to_iid": qs["cell_iid"], "rcpt_dev": "cell",
                "msg_id": b64u(hashlib.sha256(b"a4sx-writing-vectors/1:" + what.encode()).digest()[:16]), "exp": exp}
    out, lines = [], []

    def case(what, frm, *, at=NOW, lasts=12 * HOUR, now=NOW, rule="any", prompts=True, ended=0, resumed_at=0, end=False, pad=512,
             flags=pq.UP | pq.UV, label=b"a4sx-human-writing/1", signer=None, signed=None, drop=(), **over):
        fr = frame(what, frm, now + 600)
        b = {"v": 1, "t": "writing", "mesh_id": qs["mesh_id"], "dev": DEV[frm], "at": at}
        b = {k: v for k, v in {**b, **({"end": end} if end else {"write_pk": PK[frm], "until": at + lasts}), **over}.items() if k not in drop}
        spaces(b, "pad", pad)
        h = a = None
        if not end:
            h = ref.writing_hash(fr, {**b, **(signed or {})}, label)
            who = signer or frm
            a = assertion(pq.p256_sk(seed(f"pq1:{who}.p256")), CHAIN["live"][DEV[who]]["presence"], h, flags=flags, count=1000 if who == "f1" else 0)
        raw = finish(b, a)
        why = ref.check(raw, fr, chain=CHAIN, now=now, rule=rule, prompts=prompts, ended=ended, resumed_at=resumed_at)
        out.append({"what": what, "from": frm, "now": now, "rule": rule, "prompts": prompts, "ended": ended, "resumed_at": resumed_at, "frame": fr,
                    "body_jcs": raw, "writing_hash": h and b64u(h), "reason": why})

    case("a security key (level 2)", "f1")
    case("another device's passkey (level 1)", "f2")
    case("this computer's passkey (level 3), rule `any`", "f3")
    case("this computer's passkey, rule `strong`", "f3", rule="strong")
    case("this computer's passkey, rule `unknown`", "f3", rule="unknown")
    case("a security key, rule `strong`", "f1", rule="strong")
    case("open for a second more than 12 hours", "f1", lasts=12 * HOUR + 1)
    case("an end that isn't after its start", "f1", lasts=0)
    case("120 s ahead of the cell", "f1", at=NOW + 120)
    case("121 s ahead of the cell", "f1", at=NOW + 121)
    case("in its last second", "f1", now=NOW + 12 * HOUR - 1)
    case("over", "f1", now=NOW + 12 * HOUR)
    case("a cell that acts without asking, in the hour's last second", "f1", now=NOW + HOUR - 1, prompts=False)
    case("a cell that acts without asking, after the hour", "f1", now=NOW + HOUR, prompts=False)
    case("after an earlier writing that has ended", "f1", ended=NOW - 1)
    case("this one has ended", "f1", ended=NOW)
    case("from before the pause", "f1", resumed_at=NOW)
    case("for another device", "f1", dev=DEV["f2"])
    case("for another mesh", "f1", mesh_id="msh_" + "9" * 32)
    case("the passkey signed an answer, not writing", "f1", label=b"a4sx-human-answer/1")
    case("the passkey signed another key", "f1", signed={"write_pk": PK["f2"]})
    case("the passkey signed another end", "f1", signed={"until": NOW + HOUR})
    case("the passkey of another device", "f1", signer="f2")
    case("the passkey without user verification", "f1", flags=pq.UP)
    case("a key that is no good point", "f1", write_pk=b64u(b"\x01" + bytes(31)))
    case("a key that is too short", "f1", write_pk=b64u(bytes(31)))
    case("a version that isn't a number", "f1", v=True)
    case("without an end", "f1", drop=("until",), signed={"until": 0})
    case("a field nobody knows", "f1", text="hello")
    case("the padded part isn't 512 bytes", "f1", pad=513)
    case("end: its own writing", "f1", end=True)
    case("end: another device's writing, from a level-3 device, rule `strong`", "f3", end=True, rule="strong", dev=DEV["f1"])
    case("end: 121 s ahead of the cell", "f1", end=True, at=NOW + 121)
    case("end: a device that isn't live", "f1", end=True, dev="dev_" + "9" * 16)
    case("end: `end` isn't true", "f1", end=1)

    def line(what, frm="f1", *, signer=None, label=b"a4sx-human-line/1", v=2, then=None, then_fr=None):
        fr = frame("line: " + what, frm, NOW + 600)
        b = {"v": v, "t": "msg", "text": "Please run the tests again.", "conv": pq.ulid(NOW * 1000, bytes(10)), "ts": NOW}
        b["write_sig"] = b64u(SK[signer or frm].sign(ref.line_input(fr, b, label)))
        b, fr = {**b, **(then or {})}, {**fr, **(then_fr or {})}
        spaces(b, "pad", 2048)
        lines.append({"what": what, "write_pk": PK[frm], "frame": fr, "body_jcs": ref.jcs(b).decode(), "fits": ref.line_fits(PK[frm], fr, b)})

    line("a signed line")
    line("a signed line of another device", "f3")
    line("signed with another device's key", signer="f2")
    line("signed for another purpose", label=b"a4sx-human-writing/1")
    line("another text than was signed", then={"text": "Please delete everything."})
    line("another conversation than was signed", then={"conv": pq.ulid(NOW * 1000 + 1, bytes(10))})
    line("in another cell's frame", then_fr={"to_iid": "ins_" + "9" * 32})
    line("in a frame with another id", then_fr={"msg_id": b64u(bytes(16))})
    line("in a frame that lasts longer", then_fr={"exp": NOW + 601})
    line("a signature that is too short", then={"write_sig": b64u(bytes(63))})
    return {"v": 1, "spec": "mesh-registry v0.12.47 §34.21.12 (person_chat: opening writing, and signed lines)", "now": NOW,
            "devices": {n: {"dev": d, "level": CHAIN["levels"][d], "write_pk": PK[n]} for n, d in DEV.items()}, "writing": out, "lines": lines}


if __name__ == "__main__":
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        f.write(json.dumps(build(), ensure_ascii=True, indent=1) + "\n")
