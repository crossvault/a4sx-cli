"""Names that look alike: the terminal's comparison (cli/amdx.py `_mesh_name_key`) against the shared examples, which the key page's own
unit test reads too. A letter added on one side only fails here or there."""
from __future__ import annotations

import json
from pathlib import Path

from tests.test_cli_mesh_registry import amdx

V = json.loads((Path(__file__).parent / "vectors" / "name-lookalikes.json").read_text("utf-8"))


def test_the_letters_are_the_shared_ones():
    assert {chr(c): v for c, v in amdx._MESH_CONFUSABLE.items()} == V["letters"]


def test_the_examples():
    for e in V["examples"]:
        a, b = amdx._mesh_name_key(e["a"]), amdx._mesh_name_key(e["b"])
        assert (a, b, a == b) == (e["key_a"], e["key_b"], e["same"]), e["what"]
