"""`tests/vectors/human-cell-connect.json` (mesh-registry v0.12.43 §34.22: a link's key, the cell's answer, the check value of
a copied command): the file is what the generator writes, and the reference refuses every changed field. The page is tested
with the same file; the proxy joins when it learns to connect."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.vectors import human_cell_connect_ref as ref
from tests.vectors import make_human_cell_connect as make

V = json.loads((Path(__file__).parent / "vectors" / "human-cell-connect.json").read_text(encoding="utf-8"))
K = ref.unb64u(V["key"])


def test_the_file_is_what_the_generator_writes():
    assert make.build() == V


def test_every_field_is_covered():
    assert set(V["person"]["fields"]) == set(ref.PERSON_FIELDS) == {c["field"] for c in V["person"]["changed"]}
    assert set(V["cell"]["fields"]) == set(ref.CELL_FIELDS) == {c["field"] for c in V["cell"]["changed"]}


@pytest.mark.parametrize("side,mac", [("person", ref.person_mac), ("cell", ref.cell_mac)])
def test_one_changed_field_changes_the_mac(side, mac):
    d = V[side]
    assert mac(K, d["fields"]) == d["mac"]
    assert mac(bytes(32), d["fields"]) != d["mac"] != d["other_label_mac"]
    for c in d["changed"]:
        assert mac(K, c["fields"]) != d["mac"], c["field"]


@pytest.mark.parametrize("c", V["commands"], ids=lambda c: c["what"])
def test_the_check_value(c):
    assert ref.check_command(c["value"], c["root"], V["now"]) == (c["confirmed"], c["rule"])
    # an identity that isn't confirmed never brings a rule, and the rule is never taken for one nobody named
    assert c["confirmed"] or c["rule"] == "unknown"
