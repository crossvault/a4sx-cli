"""#2898: a deployed cell whose turns keep failing never puts the error text on the wire. The proxy's
peer record (PUT /meshes/{id}/peers/self) is built from the proxy's own state only; the cell's status.json, where the
failure text sits, is not something the proxy reads."""
from __future__ import annotations

import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import MESH, clean_store, ipc, nodes, reg, rec_of, wait_for  # noqa: E402,F401

CANARY = "CANARY-2898-model-error-7f3a"
SRC = pathlib.Path(__file__).resolve().parent.parent / "cli" / "ipc_proxy.py"


def test_the_peer_record_of_a_failing_cell_has_no_error_text(nodes, reg, tmp_path, monkeypatch):
    cell = tmp_path / "deploy" / "reviewer"   # a failing deployed cell's own files, as deploy writes them
    cell.mkdir(parents=True)
    (cell / "status.json").write_text(json.dumps({
        "v": 1, "state": "running", "detail": "failing", "text": f"… «{CANARY}» …",
        "turn_error": {"t": "2026-12-10T09:15:00Z", "text": CANARY},
        "failing_turns": {"count": 3, "first": "2026-12-10T09:00:00Z", "last": "2026-12-10T09:15:00Z",
                          "text": CANARY}}))
    (cell / "cell.log").write_text(f"2026-12-10T09:15:00Z a turn failed: {CANARY}\n")
    monkeypatch.chdir(cell)
    reg.held = True
    m = nodes("alice", start=False, timing={"publish_gap_s": 0.0})
    m.host.held_summary = lambda: (2, time.time() - 60)   # messages waiting while it fails: a count only
    m.start()
    assert m.started.wait(45)
    rec_of(reg, m)
    m.next_publish = 0.0
    m.publish_if_due()
    assert reg.puts
    blob = json.dumps([reg.puts, [list(c) for c in reg.calls], list(reg.records.values())], default=repr)
    assert CANARY not in blob


def test_the_proxy_reads_none_of_the_failure_fields():
    src = SRC.read_text("utf-8")
    for name in ("failing_turns", "turn_error", "turnError", "turnErrorsRow", "mesh_dropped", "meshDropped",
                 "status.json"):
        assert name not in src, name
