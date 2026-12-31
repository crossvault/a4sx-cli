"""`tests/vectors/human-cell-answers.json` (mesh-registry v0.12.45 §34.21.6): the file is what the generator writes, and it says one
thing at a time. The page makes and shows from it; the proxy's own check runs against every case with the kind `answer`."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.vectors import make_human_cell_answers as make

V = json.loads((Path(__file__).parent / "vectors" / "human-cell-answers.json").read_text(encoding="utf-8"))
WHY = {"shape": 7, "presence_level": 2, "scope": 1, "presence_required": 1, "presence_unexpected": 1, "hold_id": 2, "item_sha256": 1,
       "cell_iid": 2, "exp_cap": 4, "expired": 2, "chain_ahead": 1, "chain_fork": 1, "presence_challenge": 1,
       "presence_unregistered": 1, "presence_uv": 1, None: 8}


def test_the_file_is_what_the_generator_writes():
    assert make.build() == V


def test_every_case_has_the_reason_it_is_there_for():
    got = [a["reason"] for a in V["answers"]]
    assert {r: got.count(r) for r in set(got)} == WHY


@pytest.mark.parametrize("a", V["answers"], ids=lambda a: a["what"])
def test_sizes_and_the_cells_result(a):
    body, res = json.loads(a["body_jcs"]), json.loads(a["result_jcs"])
    assert len(a["body_jcs"].encode()) == len(a["result_jcs"].encode()) == 2048          # a size tells nothing
    assert res["of"] == a["frame"]["msg_id"] and res.get("reason") == a["reason"]
    assert ("presence" in body) != ("pad2" in body)
    if a["reason"] is None:
        assert body["picks"] in ([], [[1]]) and ("presence" in body) == bool(body["picks"]) and body["exp"] <= a["frame"]["exp"]
