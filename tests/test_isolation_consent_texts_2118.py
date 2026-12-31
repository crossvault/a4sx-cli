"""Verify docs/mesh-cli.md documents flagless cell commands and the consent store."""
from __future__ import annotations

import pathlib

REPO = pathlib.Path(__file__).resolve().parents[1]


def test_docs_mesh_cli_shows_the_flagless_cell_commands_and_the_consent_store():
    d = (REPO / "docs" / "mesh-cli.md").read_text("utf-8")
    assert "a4sx launch --cell -                              # on the host" in d
    assert "a4sx launch --cell <name> [--mesh <mesh id>]      # later starts on that host: no code" in d
    assert "`<state>/a4sx/cell-consent.json`" in d and "`--mesh-isolated`" in d
