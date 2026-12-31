"""#2289 item 6 (herdr walkthrough): `mesh cells` said "waits for an admin" for a cell that was approved, online and
running. The note is this host's (from the claim); the plain list now says so and points at --refresh, which asks the
server with the cell's own key and removes the note once the server says the cell is active."""
import types

import pytest

from tests.test_cli_mesh_registry import amdx  # noqa: F401

IID = "ins_" + "5" * 32
ROW = {"name": "reviewer", "instance_id": IID, "mesh_id": "m-1", "mesh_name": "review-ring", "path": "/k/reviewer.key",
       "needs_approval": True, "duplicate": False}


@pytest.fixture
def server(monkeypatch):
    seen = {"cleared": [], "asked": []}
    answer = {"me": (200, {"cells": [{"instance_id": IID, "status": "active"}]}), "mesh": (403, {})}

    def http(method, base, path, token=None, timeout=None, **kw):
        seen["asked"].append(path)
        assert token == "KEY"
        return answer["me"] if path == "/me/mesh/cells" else answer["mesh"]
    monkeypatch.setattr(amdx, "_http", http)
    monkeypatch.setattr(amdx, "_mesh_cell_base_check", lambda path: "https://reg.example")
    monkeypatch.setattr(amdx, "_mesh_read_small", lambda path, offer=True: "KEY")
    monkeypatch.setattr(amdx, "_cell_approval_clear", lambda cell: seen["cleared"].append(dict(cell)) or True)
    return types.SimpleNamespace(seen=seen, answer=answer)


def test_an_approved_cell_loses_its_waiting_note_on_refresh(server):
    assert amdx._mesh_cell_refresh(dict(ROW)) == amdx.MESH_TEXT_CELLS_APPROVED
    assert server.seen["cleared"] == [{"key": "/k/reviewer.key", "instance_id": IID}]


def test_a_cell_still_pending_keeps_its_note_and_says_the_server_said_so(server):
    server.answer["me"] = (200, {"cells": [{"instance_id": IID, "status": "pending"}]})
    assert amdx._mesh_cell_refresh(dict(ROW)) == amdx.MESH_TEXT_CELLS_STILL_PENDING
    assert server.seen["cleared"] == []


@pytest.mark.parametrize("me", [(0, None), (500, {}), (200, {"cells": []}), (401, {})])
def test_no_clear_answer_changes_nothing(server, me):
    server.answer["me"] = me
    server.answer["mesh"] = (200, {})
    # 12-08: never "ok" while the note stands and the server couldn't say (a 401 next to the mesh's 200: no verdict)
    got = amdx._mesh_cell_refresh(dict(ROW))
    assert got.startswith("not known (") and got != "ok"
    assert server.seen["cleared"] == []


def test_a_cell_without_the_note_is_ok_when_the_server_has_it_active(server):
    server.answer["mesh"] = (200, {})
    assert amdx._mesh_cell_refresh({**ROW, "needs_approval": False}) == "ok"
    assert server.seen["cleared"] == []   # 12-08: asked (a reserved one is "not started yet"), nothing cleared


def test_the_plain_list_says_the_note_is_this_hosts(monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": [dict(ROW)], "default": None})
    assert amdx.cmd_mesh_cells(types.SimpleNamespace(json=False, refresh=False)) == 0
    out = capsys.readouterr().out
    assert "waits for an admin once it has started (as noted here at its claim; --refresh asks the server)" in out


def test_the_agent_host_check_asks_the_same_question(server, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": [dict(ROW)]})
    said = []
    host = types.SimpleNamespace(reg={}, say=said.append)
    amdx._agent_host_registry_check(host)
    assert host.reg == {IID: "active"} and len(said) == 1
    server.answer["me"] = (0, None)
    amdx._agent_host_registry_check(host)
    assert host.reg == {IID: "unknown"} and "no answer" in said[-1]
