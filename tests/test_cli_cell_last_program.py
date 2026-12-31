"""The last start of a cell names its program in `cell-last-session.json`: the desktop app shows and runs the command that
starts Claude Code only when that ran there last. Runs on every system, with a state folder of its own."""
from __future__ import annotations

import json
import os
import pathlib

import pytest

from cli import amdx

SID = "0b6f9c1e-4d2a-4c8e-9f00-123456789abc"
NEW = "5e5e5e5e-7777-4888-9999-aaaabbbbcccc"
NAME = "reviewer"


@pytest.fixture
def here(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    folder = tmp_path / "work"
    folder.mkdir()
    return os.path.realpath(folder)


def _cells():
    return json.loads(pathlib.Path(amdx._cell_last_file(NAME)).read_text())["cells"]


@pytest.mark.parametrize("sid", [None, SID])
def test_a_start_names_its_program_and_an_id_alone_keeps_it(here, tmp_path, sid):
    amdx._cell_last_start(NAME, "ci_a", sid, here, "claude-code")
    assert _cells()["ci_a"]["program"] == "claude-code"
    amdx._cell_last_put(NAME, "ci_a", NEW, here)
    assert _cells()["ci_a"]["program"] == "claude-code" and _cells()["ci_a"]["sid"] == NEW
    amdx._cell_last_start(NAME, "ci_a", sid, here, "opencode")   # the same folder
    assert _cells()["ci_a"]["program"] == "opencode"
    amdx._cell_last_start(NAME, "ci_a", sid, os.path.realpath(tmp_path), "grok")   # another one
    assert _cells()["ci_a"]["program"] == "grok"
    amdx._cell_last_put(NAME, "ci_a", NEW, here, program="claude-code")   # the agent host: its session is Claude Code's
    assert _cells()["ci_a"]["program"] == "claude-code"


def test_the_program_alone_is_news_too(here):
    amdx._cell_last_put(NAME, "ci_a", SID, here)
    amdx._cell_last_put(NAME, "ci_a", SID, here, program="claude-code")
    assert _cells()["ci_a"]["program"] == "claude-code"


def test_other_cells_keep_theirs_and_an_entry_without_one_stays_so(here):
    amdx._cell_last_start(NAME, "ci_a", None, here, "grok")
    amdx._cell_last_put(NAME, "ci_b", SID, here)   # as an older a4sx leaves it
    amdx._cell_last_start(NAME, "ci_c", None, here, "claude-code")
    assert [_cells()[i].get("program") for i in ("ci_a", "ci_b", "ci_c")] == ["grok", None, "claude-code"]
    p = pathlib.Path(amdx._cell_last_file(NAME))
    before = p.read_bytes()
    amdx._cell_last_put(NAME, "ci_b", SID, here)
    assert p.read_bytes() == before   # nothing new: not written


def test_what_isnt_a_name_goes(here):
    amdx._cell_last_put(NAME, "ci_a", SID, here)
    p = pathlib.Path(amdx._cell_last_file(NAME))
    d = json.loads(p.read_text())
    d["cells"]["ci_a"]["program"] = ["x"]
    amdx._ipc_write_private(str(p), json.dumps(d))
    amdx._cell_last_put(NAME, "ci_a", NEW, here)
    assert _cells()["ci_a"]["sid"] == NEW and "program" not in _cells()["ci_a"]
