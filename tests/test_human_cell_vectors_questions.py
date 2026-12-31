"""`tests/vectors/human-cell-questions.json` (mesh-registry v0.12.45 §34.21.4: a question of the cell's agent): the file is what the
generator writes, and the proxy makes the same item, hash and bytes. The page and the Go proxy use the same file later."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests._builders import load_python_module
from tests.vectors import human_cell_questions_ref as ref
from tests.vectors import make_human_cell_questions as make

ipc = load_python_module(Path(__file__).resolve().parents[1] / "cli" / "ipc_proxy.py", "ipc_proxy_question_vectors", cache=False)
V = json.loads((Path(__file__).parent / "vectors" / "human-cell-questions.json").read_text(encoding="utf-8"))


def test_the_file_is_what_the_generator_writes():
    assert make.build() == V


@pytest.mark.parametrize("c", V["questions"], ids=lambda c: c["what"])
def test_the_proxy_makes_the_same_item_hash_and_body(c):
    it = ipc.hc_question_item(**c["asked"], **V["base"])
    assert it == c["item"] and ipc.hc_item_sha256(it) == c["item_sha256"] == ref.item_sha256(it)
    raw = ipc.hc_question_body(it, c["hold_id"], V["hold_exp"], V["chain_seq"], V["chain_head"], ipc.HC_PQK1)
    assert raw.decode() == c["body_jcs"] and len(raw) in ref.STEPS


@pytest.mark.parametrize("c", V["refused"], ids=lambda c: c["what"])
def test_the_proxy_refuses_and_never_cuts(c):
    with pytest.raises(ipc.HcRefused) as e:
        ipc.hc_question_item(**c["asked"], **V["base"])
    assert e.value.step == c["code"]


def test_the_only_option_is_yes():
    for c in V["questions"]:
        (q,), many = c["item"]["questions"], c["item"]["questions"][0]["many"]
        assert [o["label"] for o in q["options"]] == ["Yes"] and q["options"][0]["note"] and many is False and c["item"]["via"] == "a4sx"
