"""#2230 follow-up (herdr parity, the review's live run 11-21): a cell made through an approval mesh is noted on this host
as waiting for an admin (`needs_approval` in its sidecar and the cell list), and nothing cleared that note, so
`a4sx mesh cells`, herdr's cell picker and the agent host kept saying it waits after it was approved. A launch of a
noted cell now watches its proxy's log: the first `published` event (a member token, so the registry has the cell as
active; a pending cell gets none) clears the note in both files, that key only."""
from __future__ import annotations

import json
import time

from tests.test_cli_mesh_registry import MESH, amdx, host, ns, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _store_cell  # noqa: F401
from tests.test_cli_cells_profiles_json import _doc, _signed_out


def _noted(name="reviewer"):
    p = _store_cell(name, iid=IID)
    meta = json.loads(p.with_suffix(".json").read_text())
    amdx._ipc_write_private(str(p.with_suffix(".json")), json.dumps({**meta, "needs_approval": True}))
    return {"name": name, "instance_id": IID, "key": str(p), "mesh_id": MESH}, p


def _event(log, ev, **kw):
    with open(log, "a") as f:
        f.write(json.dumps({"t": time.time(), "proxy": "p", "ev": ev, **kw}) + "\n")


def test_a_published_record_clears_the_waiting_note(reg, capsys, monkeypatch, tmp_path):
    _signed_out(monkeypatch)
    cell, p = _noted()
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    assert _doc(capsys)["cells"][0]["needs_approval"] is True
    log = tmp_path / "proxy.log"
    _event(log, "published", seq=1)                       # before this launch: not taken as news
    tick = amdx._cell_approved_watch(str(log), cell)
    tick()
    assert tick.approved_state["done"] is False
    _event(log, "mesh_bootstrap_retry", code="instance_pending")
    tick()
    assert tick.approved_state["done"] is False and amdx._cell_approval_noted(cell)   # still pending: kept
    _event(log, "published", seq=2, candidates=1, unverified=0)
    tick()
    assert tick.approved_state["done"] is True and not amdx._cell_approval_noted(cell)
    meta = json.loads(p.with_suffix(".json").read_text())
    assert "needs_approval" not in meta and meta["instance_id"] == IID and meta["mesh_name"] == "review-ring"
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    assert _doc(capsys)["cells"][0]["needs_approval"] is False


def test_a_cell_without_the_note_gets_no_watch(reg, monkeypatch, tmp_path):
    _signed_out(monkeypatch)
    p = _store_cell("plain", iid=IID)
    nxt = object()
    assert amdx._cell_approved_watch(str(tmp_path / "proxy.log"),
                                     {"name": "plain", "instance_id": IID, "key": str(p)}, nxt) is nxt


def test_a_broken_log_never_stops_the_launch(reg, monkeypatch, tmp_path):
    _signed_out(monkeypatch)
    cell, _p = _noted()
    calls = []
    tick = amdx._cell_approved_watch(str(tmp_path / "missing" / "proxy.log"), cell, lambda: calls.append(1))
    tick()
    tick()
    assert calls == [1, 1] and amdx._cell_approval_noted(cell)


def test_another_cell_of_the_same_name_keeps_its_note(reg, monkeypatch, tmp_path):
    _signed_out(monkeypatch)
    cell, p = _noted()
    stale = dict(cell, instance_id="ins_" + "6" * 32)    # a launch of a cell that was made again under this name
    amdx._cell_approval_clear(stale)
    assert json.loads(p.with_suffix(".json").read_text())["needs_approval"] is True
