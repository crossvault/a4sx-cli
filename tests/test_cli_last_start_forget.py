"""`mesh cell forget` takes along how the cell was started last (cli/amdx.py _last_start_forget)."""
import inspect
import json
import os

import pytest

from tests.test_cli_mcp_inbox_forget import _load_amdx


@pytest.fixture(scope="module")
def amdx():
    return _load_amdx()


@pytest.fixture
def last(amdx, tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_state_root", lambda: str(tmp_path / "a4sx"))

    def path(name):
        p = tmp_path / "a4sx" / "agents" / name / "state" / "cell-last-start.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
    return amdx._last_start_forget, path


def test_only_this_cells_entry_goes(last):
    forget, path = last
    a, b = path("a"), path("b")
    a.write_text(json.dumps({"v": 1, "cells": {"ins_1": {"cwd": "/one"}, "ins_2": {"cwd": "/two"}}}))
    b.write_text(json.dumps({"v": 1, "cells": {"ins_1": {"cwd": "/b"}}}))
    forget("a", "ins_9")
    assert len(json.loads(a.read_text())["cells"]) == 2
    forget("a", "ins_1")
    assert json.loads(a.read_text()) == {"v": 1, "cells": {"ins_2": {"cwd": "/two"}}}
    if os.name == "posix":
        assert a.stat().st_mode & 0o777 == 0o600
    forget("a", "ins_2")
    forget("a", "ins_2")
    assert not a.exists()
    for name in ("", ".", "..", "../agents/b", None):
        forget(name, "ins_1")
    assert b.exists()


@pytest.mark.parametrize("text", ["", "{", "[]", '{"v":2,"cells":{"ins_1":{}}}', '{"v":1,"cells":[1]}', '{"v":1}', "\xff"])
def test_a_file_that_cant_be_read_goes_whole(last, text):
    forget, path = last
    path("a").write_bytes(text.encode("latin-1"))
    forget("a", "ins_1")
    assert not path("a").exists()


@pytest.mark.skipif(os.name != "posix", reason="links need rights on Windows")
def test_nothing_behind_a_link(last, tmp_path):
    forget, path = last
    real = tmp_path / "elsewhere" / "state" / "cell-last-start.json"
    real.parent.mkdir(parents=True)
    real.write_text("x")
    agents = path("a").parents[2]
    (agents / "linked").symlink_to(real.parents[1])
    forget("linked", "ins_1")
    assert real.read_text() == "x"


def test_forgetting_a_cell_calls_it(amdx):
    assert '_last_start_forget(c.get("name"), c.get("instance_id"))' in inspect.getsource(amdx.cmd_mesh_cell_forget)
