"""#2309 (z): with the Closed traffic preset two cells silently couldn't talk (Claude saw "no agent named …
is reachable" and guessed). The proxy says it once, naming the other cells and the fix; again when the names change;
never under another preset, a stale list, or access-rules mode."""
from __future__ import annotations

import time

from tests.test_ipc_proxy_mesh import ipc, nodes, reg  # noqa: F401
from tests._builders import load_python_module


def _closed(m, **over):
    m.lists[m.mesh_id] = {"exp": time.time() + 600, "mesh_status": "active", "traffic": "closed", **over}


def _peer(m, iid, name):
    m.peers[iid] = {"instance_id": iid, "mesh_id": m.mesh_id, "name": name, "aid": "I" + iid[4:], "candidates": []}


def test_the_closed_preset_is_said_once_with_the_names_and_the_fix(nodes):
    a = nodes("alice", start=False)
    _closed(a)
    _peer(a, "ins_" + "b" * 32, "bob")
    a.closed_preset_notice()
    a.closed_preset_notice()                                           # once for the same names
    (key, text), = a.host.local
    assert key.startswith("closed-preset:") and "Closed traffic preset" in text and "«bob»" in text
    assert f"a4sx mesh allow alice <cell>@{a.mesh_id} --both" in text and "Policy tab" in text
    assert "mesh permit" not in text                                   # not the access-rules editor on a preset mesh
    assert "moves the whole mesh to access rules" in text                # the Policy tab's pair changes the mode
    _peer(a, "ins_" + "c" * 32, "carol")
    a.closed_preset_notice()                                           # a new name: said again
    assert len(a.host.local) == 2 and "«bob», «carol»" in a.host.local[-1][1]


def test_never_for_another_preset_a_stale_list_or_access_rules(nodes):
    a = nodes("alice", start=False)
    _peer(a, "ins_" + "b" * 32, "bob")
    for over in ({"traffic": "open"}, {"exp": time.time() - 1}, {"policy_mode": "grants"}):
        _closed(a, **over)
        a.closed_preset_notice()
    a.lists.pop(a.mesh_id)
    a.closed_preset_notice()
    assert a.host.local == []


# ---- #2309 F3: `a4sx login` says which running cells leave the mesh ---------------------------------------------
def test_login_names_the_cells_that_leave_the_mesh(monkeypatch, capsys):
    import pathlib
    amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_f3", cache=False)
    rows = [{"name": "reviewer", "proxy_pid": 11}, {"name": "kept", "proxy_pid": 12}, {"name": "boxed", "proxy_pid": 13}]
    argv = {11: ["p", "--mesh-tier", "reduced"], 12: ["p", "--mesh-tier", "reduced", "--mesh-keep-signins"],
            13: ["p", "--mesh-tier", "sandbox"]}
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda *a, **k: rows)
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": argv[pid]})
    amdx._login_mesh_stop_warning()
    err = capsys.readouterr().err
    assert ("1 cell runs here (reviewer). Its mesh mode stops until you restart it and accept this sign-in." in err
            and "kept" not in err)
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda *a, **k: [])
    amdx._login_mesh_stop_warning()
    assert capsys.readouterr().err == ""


def test_a_stopped_mesh_says_so_in_its_peer_view_at_once(nodes):
    import json
    import os
    a = nodes("alice", start=False)
    a.stop_mode(code="credential_store")
    view = json.load(open(os.path.join(a.ident.dir, "peers.json")))
    assert view["publish"]["mesh_stopped"] == "credential_store"


def test_the_off_the_mesh_mark_lasts_past_a_day_while_the_proxy_runs(monkeypatch, tmp_path):
    import pathlib
    amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_f3b", cache=False)
    mid = "msh_" + "a" * 32
    old = time.time() - 3 * 86400
    seen = {}

    def docs(mesh_id, max_age=None):
        seen["max_age"] = max_age
        doc = {"v": 1, "mesh_id": mesh_id, "peers": [], "publish": {"mesh_stopped": "credential_store"}}
        if max_age is None and time.time() - old > amdx.MESH_PEER_VIEW_MAX_AGE_S:
            return iter(())
        return iter([("reviewer", doc, old)])
    monkeypatch.setattr(amdx, "_mesh_peer_view_docs", docs)
    assert amdx._cell_mesh_stopped({"name": "reviewer", "mesh_id": mid}) == "credential_store"
    assert seen["max_age"] == float("inf")
