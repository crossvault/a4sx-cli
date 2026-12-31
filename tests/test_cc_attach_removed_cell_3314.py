"""#3314: `cell attach` of a cell the server says was removed from its mesh answers
CCA_TEXT_REMOVED (where every attach failure goes: `failed`, its `say`); the
same rule as launch (_cell_removed_by_registry: the cell's own G1 row is revoked, or its key is refused and the
sign-in's complete list no longer has it). Asked only on a refusal signal (review B1/S2): the proxy didn't start,
or it stopped on a refused key or cell; a healthy attach and any other stop ask nothing."""
from __future__ import annotations

import json

import pytest

from tests.test_cli_mesh_registry import MESH, SESSION, amdx, host, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import CELL_KEY, IID, _store_cell  # noqa: F401
from tests.test_cc_attach_cli import _attach, _attach_dir, cca  # noqa: F401

G1 = "/me/mesh/cells"
LINE = amdx.CCA_TEXT_REMOVED.format(cell="reviewer", mesh="review-ring",
                                    cmd=f"{amdx.CLI_NAME} cell attach --mesh {MESH} --json")
REFUSED = (401, {"error": {"code": "auth_invalid", "message": "Sign in again, or check the agent's key."}})


def _row(status):
    return {"instance_id": IID, "name": "reviewer", "mesh_id": MESH, "status": status}


SIBLING = {"instance_id": "ins_" + "8" * 32, "name": "sibling", "mesh_id": MESH, "status": "active"}


def _g1(reg, cell_answer, session_answer):
    def fn(req):
        if req.auth == f"Bearer {CELL_KEY}":
            return cell_answer
        if req.auth == f"Bearer {SESSION}":
            return session_answer
        return 401, {"error": {"code": "auth_missing", "message": "no"}}
    reg.on("GET", G1, fn)


def test_the_line_is_cell01s_verbatim():
    assert amdx.CCA_TEXT_REMOVED == ("Cell «{cell}» was removed from «{mesh}» and can't be used any more. To add a "
                                     "new cell instead, run: {cmd}")
    src = open(amdx.__file__, encoding="utf-8").read()
    i = src.index("CCA_TEXT_REMOVED = (")
    assert src[:i].rstrip().endswith("# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg b49dd85e")


def _start_fails(monkeypatch, cca):
    """The proxy doesn't come up (a removed cell's proxy can't register): _cell_attach_start_proxy gives None."""
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda e: cca.started.append(dict(e)) and None)


def _stops_on(monkeypatch, cca, code):
    """The proxy runs, but its mesh mode stopped on the registry's `code`."""
    cca.live[IID] = {"pid": 4242}
    monkeypatch.setattr(amdx, "_cca_status", lambda st, host, t: {"mesh": "stopped", "mesh_why": code})


def _g1_calls(cca):
    return [c for c in cca.reg.calls if c.path == G1]


def test_a_healthy_first_attach_asks_no_registry(cca, capsys):
    """review S2: a normal first `--as` start (no proxy yet) never asks the registry."""
    _store_cell("reviewer", iid=IID)
    _g1(cca.reg, (200, {"cells": [_row("revoked")]}), (200, {"cells": [SIBLING]}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["state"] == "attached" and len(cca.started) == 1 and _g1_calls(cca) == []


def test_attach_as_a_revoked_cell_whose_proxy_fails_to_start_says_the_line(cca, capsys, monkeypatch):
    _store_cell("reviewer", iid=IID)
    _start_fails(monkeypatch, cca)
    _g1(cca.reg, (200, {"cells": [_row("revoked")]}), (200, {"cells": []}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc == {"v": 1, "state": "failed", "say": [LINE]}
    assert cca.spawned == []


def test_attach_as_a_cell_whose_proxy_stopped_on_instance_revoked_says_the_line(cca, capsys, monkeypatch):
    _store_cell("reviewer", iid=IID)
    _stops_on(monkeypatch, cca, "instance_revoked")
    _g1(cca.reg, REFUSED, (200, {"cells": [SIBLING]}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc == {"v": 1, "state": "failed", "say": [LINE]} and cca.started == []


def test_attach_as_human_form_says_the_line_with_attachs_program_name(cca, capsys, monkeypatch):
    """review N3: `cell attach` names PROG, as its other texts."""
    _store_cell("reviewer", iid=IID)
    _start_fails(monkeypatch, cca)
    _g1(cca.reg, REFUSED, (200, {"cells": [SIBLING]}))
    monkeypatch.setattr(amdx, "PROG", "amdx")
    rc, doc, out, err = _attach(capsys, agent_as="reviewer", json=False)
    line = amdx.CCA_TEXT_REMOVED.format(cell="reviewer", mesh="review-ring", cmd=f"amdx cell attach --mesh {MESH} --json")
    assert rc == 1 and out == "" and err == f"amdx: {line}\n"


def test_a_stored_bound_cell_found_revoked_says_the_line(cca, capsys, monkeypatch):
    _store_cell("reviewer", iid=IID)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["state"] == "attached" and _g1_calls(cca) == []
    # removed meanwhile: its key refused, the sign-in's list no longer has it, and its proxy doesn't come up
    _g1(cca.reg, REFUSED, (200, {"cells": [SIBLING]}))
    _start_fails(monkeypatch, cca)
    rc, doc, *_ = _attach(capsys)
    assert rc == 1 and doc == {"v": 1, "state": "failed", "say": [LINE]}


def test_a_network_stop_asks_no_registry_and_says_mesh_stopped(cca, capsys, monkeypatch):
    """review B1: a stop that isn't a refusal of the key or the cell (LibreSSL, network) makes no call."""
    _store_cell("reviewer", iid=IID)
    why = "openssl can't make Ed25519 signatures (LibreSSL 3.3.6); install openssl@3"
    _stops_on(monkeypatch, cca, why)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert doc["say"] == [amdx.CCA_TEXT_MESH_STOPPED.format(cell="reviewer", why=why)] and _g1_calls(cca) == []


@pytest.mark.parametrize("answer", [(503, {"error": {"code": "unavailable", "message": "later"}}), REFUSED])
def test_any_other_registry_answer_keeps_the_old_failure(cca, capsys, monkeypatch, answer):
    """A failed start whose registry answer is no removal verdict (5xx; a refused key the sign-in still lists)."""
    _store_cell("reviewer", iid=IID)
    _start_fails(monkeypatch, cca)
    _g1(cca.reg, answer, (200, {"cells": [_row("active")]}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert LINE not in json.dumps(doc) and doc["state"] == "attached" and doc["proxy"] == "starting"
    assert any("ipc-proxy didn't start" in x for x in doc["say"])


# ---- the bind a refused attach made is undone ---------------------------------------------
def _binds(cca):
    p = _attach_dir(cca.reg) / "bindings.json"
    return json.loads(p.read_text())["sessions"] if p.exists() else None


def test_attach_as_a_removed_cell_leaves_no_binding_behind(cca, capsys, monkeypatch):
    _store_cell("reviewer", iid=IID)
    _start_fails(monkeypatch, cca)
    _g1(cca.reg, (200, {"cells": [_row("revoked")]}), (200, {"cells": []}))
    assert _binds(cca) is None
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc == {"v": 1, "state": "failed", "say": [LINE]}
    assert _binds(cca) is None


def test_attach_as_a_removed_cell_restores_the_sessions_bindings_as_they_were(cca, capsys, monkeypatch):
    """This session was bound to another cell, and another session held the removed cell: both stay as they were."""
    iid2 = "ins_" + "6" * 32
    _store_cell("reviewer", iid=IID)
    _store_cell("other", iid=iid2)
    rc, doc, *_ = _attach(capsys, agent_as="other")
    assert rc == 0 and doc["state"] == "attached"
    amdx._cca_bind("other-session", {"name": "reviewer", "instance_id": IID, "mesh_id": MESH}, "/")
    before = _binds(cca)
    assert before[doc["session_id"]]["instance_id"] == iid2 and before["other-session"]["instance_id"] == IID
    _start_fails(monkeypatch, cca)
    _g1(cca.reg, REFUSED, (200, {"cells": [SIBLING]}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc == {"v": 1, "state": "failed", "say": [LINE]}
    assert _binds(cca) == before


def test_a_failed_start_of_a_live_cell_keeps_its_new_binding(cca, capsys, monkeypatch):
    """No removal verdict: the bind stands, as before."""
    _store_cell("reviewer", iid=IID)
    _start_fails(monkeypatch, cca)
    _g1(cca.reg, (200, {"cells": [_row("active")]}), (200, {"cells": [_row("active")]}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert doc["state"] == "attached" and _binds(cca)[doc["session_id"]]["instance_id"] == IID


# ---- review B1 (2nd): the REAL bootstrap shape of a proxy started for a cell already removed -----------------------
SENTENCE = "Sign in again, or check the agent's key."


def _bootstrap_refused(tmp_path, code="auth_invalid", sentence=SENTENCE):
    """Run the real MeshMode._bootstrap for «reviewer» in MESH with its registration refused with `code`: it writes
    the peer view (publish.error, no mesh_stopped) and keeps the server's sentence as its why."""
    from tests.test_ipc_proxy_mesh import FAST, StubHost, ipc
    host = StubHost("reviewer")
    mc = {"mesh_id": MESH, "tier": "reduced", "registry": "http://127.0.0.1:9", "key": "a4sx_lib_" + "k" * 32,
          "key_root": amdx._mesh_key_root(), "agent": "reviewer", "listen": None, "allow_loopback": True,
          "timing": dict(FAST), "client_version": "0.18.0", "os": "linux"}
    m = ipc.MeshMode(host, mc)
    host.mesh = m

    def refused():
        e = ipc.MeshError(code, sentence)
        e.status = 401
        raise e
    m.register = refused
    m._bootstrap()
    assert m.stopped and not getattr(m, "stopped_code", None)
    return m


def test_the_real_bootstrap_shape_is_a_refusal_signal(cca, capsys, monkeypatch, tmp_path):
    _store_cell("reviewer", iid=IID)
    m = _bootstrap_refused(tmp_path)
    view = list(amdx._mesh_peer_view_docs(MESH, max_age=float("inf")))
    pub = [d for ag, d, _ in view if ag == "reviewer"][0]["publish"]
    assert pub.get("error") == "auth_invalid" and "mesh_stopped" not in pub   # the shape the review names
    assert m.stopped_why == SENTENCE
    status = {"mesh": "stopped", "mesh_why": m.stopped_why}   # what /v1/status says (AttachHost.mesh_state)
    cca.live[IID] = {"pid": 4242}
    monkeypatch.setattr(amdx, "_cca_status", lambda st, host, t: dict(status))
    _g1(cca.reg, REFUSED, (200, {"cells": [SIBLING]}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc == {"v": 1, "state": "failed", "say": [LINE]}


def test_the_real_bootstrap_shape_with_a_live_cell_keeps_mesh_stopped(cca, capsys, monkeypatch, tmp_path):
    _store_cell("reviewer", iid=IID)
    m = _bootstrap_refused(tmp_path)
    cca.live[IID] = {"pid": 4242}
    monkeypatch.setattr(amdx, "_cca_status", lambda st, host, t: {"mesh": "stopped", "mesh_why": m.stopped_why})
    _g1(cca.reg, REFUSED, (200, {"cells": [_row("active")]}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert doc["say"] == [amdx.CCA_TEXT_MESH_STOPPED.format(cell="reviewer", why=SENTENCE)]
    assert [c for c in cca.reg.calls if c.path == G1]   # asked, and no verdict


# ---- review S1 (2nd): the undo restores exactly what this bind displaced -------------------------------------------
def test_a_bind_between_the_snapshot_and_the_undo_is_never_lost(cca, capsys, monkeypatch):
    """Session X binds the removed cell right before our bind (ordering simulated): our bind displaces X; the undo
    brings X back exactly, and never an older binding X had displaced (W)."""
    _store_cell("reviewer", iid=IID)
    entry = {"name": "reviewer", "instance_id": IID, "mesh_id": MESH}
    amdx._cca_bind("w-session", entry, "/")
    real = amdx._cca_bind

    def bind(sid, e, cwd, host=None, displaced=None):
        real("x-session", entry, "/")            # X wins W's binding a moment before ours
        return real(sid, e, cwd, host, displaced=displaced)
    monkeypatch.setattr(amdx, "_cca_bind", bind)
    _start_fails(monkeypatch, cca)
    _g1(cca.reg, (200, {"cells": [_row("revoked")]}), (200, {"cells": []}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc["say"] == [LINE]
    b = _binds(cca)
    assert set(b) == {"x-session"} and b["x-session"]["instance_id"] == IID


def test_the_undo_does_nothing_when_the_session_was_bound_again(cca):
    entry = {"name": "reviewer", "instance_id": IID, "mesh_id": MESH}
    amdx._cca_register(amdx._cca_host(), "s-1", "startup", "/")
    snap: dict = {}
    written = amdx._cca_bind("s-1", entry, "/", displaced=snap)
    newer = amdx._cca_bind("s-1", dict(entry, name="reviewer"), "/x")
    amdx._cca_bind_undo(snap, written)
    assert _binds(cca)["s-1"] == newer


def test_the_undo_never_gives_back_a_cell_another_session_took_meanwhile(cca):
    """This session was bound to P; another session binds P during the check: after the undo P stays only with that
    session, and this one is left unbound."""
    p_entry = {"name": "other", "instance_id": "ins_" + "6" * 32, "mesh_id": MESH}
    r_entry = {"name": "reviewer", "instance_id": IID, "mesh_id": MESH}
    amdx._cca_bind("s-1", p_entry, "/")
    snap: dict = {}
    written = amdx._cca_bind("s-1", r_entry, "/", displaced=snap)
    amdx._cca_bind("s-2", p_entry, "/")   # during the registry check
    amdx._cca_bind_undo(snap, written)
    b = _binds(cca)
    assert "s-1" not in b and b["s-2"]["instance_id"] == p_entry["instance_id"]
    assert [k for k, v in b.items() if v["instance_id"] == p_entry["instance_id"]] == ["s-2"]
