"""12-08 (laptop-agy): a cell claimed in a mesh with "Approve new cells" on was noted here as "waits for an admin",
but it never started, so the server held it `reserved` and no admin had anything to approve. The note was a guess
and nothing corrected it. Now:

- the claim says "once it starts, it waits for an admin"; a launch that claimed a cell and ends before its proxy
  started says the cell is stored but not started (router 402/503 and every other exit);
- `mesh cells --refresh` maps `reserved` to "not started yet" with the start command, never "ok"; the plain list and
  the agent host never say "waits for an admin" of a cell the server holds reserved;
the note follows every transition this host learns of: approved -> it goes; removed (G1 names it
  revoked, or the proxy stops on instance_revoked / member_inactive) -> it goes, with why; a 401 on the cell's key
  (any key failure: review #2833 B1) -> it STAYS, marked "refused", with every possible why; reserved -> "not
  started"; pending -> "waits";
- `a4sx mesh cell approve MESH CELL` (§17.11): a pending cell only, a reserved match sends nothing, the confirm link
  is never opened from an agent's context, and every refusal has its own text;
- the ipc-proxy says once when the signed rules let the cell message no one (grants mode only);
- every `*_TEXT_*.format()` call in the CLI and the proxy supplies the fields its text uses (AST).
"""
from __future__ import annotations

import ast
import json
import re
import pathlib
import string
import sys
import time
import types

import pytest

from tests.test_cli_mesh_registry import CFI, MESH, amdx, host, ns, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import _cell_path, _launch, _launch_ns, launcher  # noqa: F401
from tests.test_cli_mesh_cell_claim import _approved, _claim_server  # noqa: F401
from tests.test_cli_cell_launch_profile import MINT, run  # noqa: F401
from tests.test_cli_local_login_cells import local  # noqa: F401
from tests.test_cli_cell_local_default import NO_ROUTER, NOT_OPEN, newuser  # noqa: F401
from tests.test_cli_codex_cell_router_402 import PAID_TEXT, codex  # noqa: F401
from tests.test_cli_codex_cell_router_503 import FEW

ROOT = pathlib.Path(__file__).resolve().parents[1]
REAL_OPEN = amdx._mesh_open_url          # the `reg` fixture replaces it; the harness test needs the real one
IID = "ins_" + "5" * 32
KEY = "ge_read_" + "c" * 52
WAITS = ("waits for an admin", "waiting for an admin")


def _never_waits(text: str) -> None:
    low = text.lower()
    for w in WAITS:
        # "waits for an admin once it has started" is the claim's guess, never said of a cell known to be reserved
        assert w not in low, text


# ---- a stored cell with the claim's note, and a fake registry for its own key ----------------------------------
def _store(host, needs=True, name="reviewer", iid=IID):
    p = _cell_path(name, MESH)
    meta = {"v": 1, "scopes": ["mesh:join"], "meshes": [MESH], "cells": [iid], "name": name, "instance_id": iid,
            "mesh_name": "review-ring", "via": "claim", **({"needs_approval": True} if needs else {})}
    amdx._mesh_store_key(str(p), KEY, meta, amdx._state_home())
    lst = amdx._mesh_cells_list()
    return next(c for c in lst["cells"] if c["instance_id"] == iid)


def _meta(name="reviewer"):
    return json.loads(_cell_path(name, MESH).with_suffix(".json").read_text())


@pytest.fixture
def srv(host, monkeypatch):
    """`/meshes/{MESH}` and G1 `/me/mesh/cells`, answered for the cell's own key."""
    answer = {"mesh": (200, {"mesh_id": MESH, "name": "review-ring"}), "me": (200, {"cells": []})}
    asked = []

    def http(method, base, path, token=None, timeout=None, **kw):
        asked.append((method, path, token))
        if path == "/me/mesh/cells":
            return answer["me"]
        if path == f"/meshes/{MESH}":
            return answer["mesh"]
        if path == "/me/mesh/usage":
            return 404, {}
        return 404, {"error": {"code": "not_found", "message": "x"}}
    monkeypatch.setattr(amdx, "_http", http)
    return types.SimpleNamespace(answer=answer, asked=asked, host=host)


def _g1(status, iid=IID):
    return 200, {"cells": [{"instance_id": iid, "name": "reviewer", "status": status}]}


# ---- 1. refresh: reserved is "not started yet", never "ok", never "waits" -----------------------------------------
def test_refresh_says_a_reserved_noted_cell_is_not_started_with_its_start_command(srv):
    c = _store(srv.host)
    srv.answer["me"] = _g1("reserved")
    got = amdx._mesh_cell_refresh(c, [c])
    assert got == amdx.MESH_TEXT_CELLS_NOT_STARTED.format(cmd="a4sx launch --cell reviewer")
    assert got != "ok" and "`a4sx launch --cell reviewer`" in got
    _never_waits(got)
    meta = _meta()
    assert meta["needs_approval"] is True and meta["approval_seen"] == "reserved"   # the note follows: not started


def test_refresh_never_says_ok_for_a_reserved_cell_without_a_note_either(srv):
    c = _store(srv.host, needs=False)
    srv.answer["me"] = _g1("reserved")
    got = amdx._mesh_cell_refresh(c, [c])
    assert got == amdx.MESH_TEXT_CELLS_NOT_STARTED_OPEN.format(cmd="a4sx launch --cell reviewer") and got != "ok"
    assert "approval_seen" not in _meta()


def test_refresh_names_the_mesh_when_another_stored_cell_has_the_name(srv):
    c = _store(srv.host)
    other = dict(c, instance_id="ins_" + "7" * 32, mesh_id="msh_" + "9" * 32)
    srv.answer["me"] = _g1("reserved")
    assert f"`a4sx launch --cell reviewer --mesh {MESH}`" in amdx._mesh_cell_refresh(c, [c, other])


def test_mesh_cells_refresh_and_the_plain_list_never_say_waits_for_a_reserved_cell(srv, capsys):
    _store(srv.host)
    srv.answer["me"] = _g1("reserved")
    assert amdx.cmd_mesh_cells(types.SimpleNamespace(json=False, refresh=True)) == 0
    out = capsys.readouterr().out
    assert "not started yet" in out and "  ok " not in out
    _never_waits(out)
    assert amdx.cmd_mesh_cells(types.SimpleNamespace(json=False, refresh=False)) == 0   # no network: the note
    out = capsys.readouterr().out
    assert amdx.MESH_TEXT_CELLS_NOT_STARTED_NOTED in out
    _never_waits(out)


def test_the_plain_list_says_the_claims_note_is_a_guess_about_the_first_start(srv, capsys):
    _store(srv.host)
    assert amdx.cmd_mesh_cells(types.SimpleNamespace(json=False, refresh=False)) == 0
    out = capsys.readouterr().out
    assert amdx.MESH_TEXT_CELLS_WAITS_NOTED in out and "once it has started" in out
    assert not srv.asked                                                         # no network without --refresh


# ---- 2. the agent host's start check -----------------------------------------------------------------------------
def _ah(monkeypatch):
    monkeypatch.setattr(amdx, "_ahp_consent_ctx", lambda strict=False: {"reduced": False})
    said = []
    h = amdx._AhpHost(None, {}, "/", said.append, cells=amdx._agent_host_cells)
    return h, said


def _titles(h):
    return [i["title"] for i in h.m_listSessions(None, {})["items"]]


def test_the_agent_host_says_a_reserved_cell_is_not_started_and_never_waits(srv, monkeypatch):
    _store(srv.host)
    srv.answer["me"] = _g1("reserved")
    h, said = _ah(monkeypatch)
    amdx._agent_host_registry_check(h)
    assert h.reg == {IID: "reserved"}
    assert said == [amdx.AGENT_HOST_TEXT_WAITS["reserved"].format(name="reviewer", mesh="review-ring", why="no answer")]
    title = _titles(h)[0]
    assert amdx.AGENT_HOST_NOT_STARTED_SUFFIX in title
    _never_waits(said[0] + title)
    assert _meta()["approval_seen"] == "reserved"
    h2, _said = _ah(monkeypatch)                     # a later host: the note alone already says not started
    _never_waits(_titles(h2)[0])
    assert amdx.AGENT_HOST_NOT_STARTED_SUFFIX in _titles(h2)[0]


@pytest.mark.parametrize("answer", [(0, None), (503, {}), (200, {"cells": 5})])
def test_an_unknown_answer_no_longer_claims_the_cell_waits(srv, monkeypatch, answer):
    _store(srv.host)
    srv.answer["me"] = answer
    h, said = _ah(monkeypatch)
    amdx._agent_host_registry_check(h)
    assert h.reg == {IID: "unknown"} and len(said) == 1
    assert "says it waits for an admin" not in said[0] and "whether it waits isn't known" in said[0]
    assert amdx.AGENT_HOST_GUESS_SUFFIX in _titles(h)[0]
    assert _meta()["needs_approval"] is True and "approval_seen" not in _meta()   # nothing learned: unchanged


def test_the_why_fragments_carry_no_brackets():
    for why in ("its answer couldn't be used: RuntimeError", "the server no longer accepts the cell's key",
                "the server says the cell was removed",
                "the server didn't accept the cell's key", "the server's answer didn't name this cell", "no answer",
                "the server had a temporary problem; the next start asks again", "its answers disagree"):
        assert not set("()[]") & set(why)
    src = (ROOT / "cli" / "amdx.py").read_text()
    assert 'f"its answer couldn\'t be used: {e.__class__.__name__}"' in src
    assert "its answer couldn't be used ({e" not in src


# ---- 3. every transition this host learns of updates the note ---------------------------------------------------
def test_approved_clears_the_note_on_refresh(srv):
    c = _store(srv.host)
    srv.answer["me"] = _g1("active")
    assert amdx._mesh_cell_refresh(c, [c]) == amdx.MESH_TEXT_CELLS_APPROVED
    assert "needs_approval" not in _meta() and not amdx._mesh_cells_list()["cells"][0]["needs_approval"]


def test_approved_clears_the_note_at_the_agent_host_start_too(srv, monkeypatch):
    _store(srv.host)
    srv.answer["me"] = _g1("active")
    h, said = _ah(monkeypatch)
    amdx._agent_host_registry_check(h)
    assert said == [amdx.AGENT_HOST_TEXT_WAITS["active"].format(name="reviewer", mesh="review-ring", why="")]
    assert "needs_approval" not in _meta() and "(the note in the cell list was removed)" in said[0]


A401 = (401, {"error": {"code": "auth_invalid", "message": "x"}})


def test_a_401_on_refresh_keeps_the_note_marks_it_refused_and_lists_every_reason(srv, capsys):
    """review #2833 B1: removal, denial, the key's lifetime, a self-revoke, a suspended account and a registry still
    starting all answer 401 auth_invalid on these routes, so a 401 never deletes the note."""
    c = _store(srv.host)
    srv.answer["mesh"] = A401
    got = amdx._mesh_cell_refresh(c, [c])
    assert got == amdx.MESH_TEXT_CELLS_REFUSED.format(prog="a4sx", name="reviewer")
    for why in ("removed or denied", "expired or was revoked", "suspended in the mesh or your account is",
                "still starting",
                "The note here stays", "a4sx mesh cells --refresh", "a4sx mesh cell forget reviewer",
                "a4sx launch --new-cell"):
        assert why in got, why
    meta = _meta()
    assert meta["needs_approval"] is True and meta["approval_seen"] == "refused"
    amdx.cmd_mesh_cells(types.SimpleNamespace(json=False, refresh=False))
    out = capsys.readouterr().out
    assert amdx.MESH_TEXT_CELLS_REFUSED_NOTED.format(prog="a4sx", name="reviewer") in out
    srv.answer["mesh"] = (200, {"mesh_id": MESH, "name": "review-ring"})   # a registry that was starting: it waits
    srv.answer["me"] = _g1("pending")
    assert amdx._mesh_cell_refresh(amdx._mesh_cells_list()["cells"][0], [c]) == amdx.MESH_TEXT_CELLS_STILL_PENDING
    assert _meta()["approval_seen"] == "pending"


@pytest.mark.parametrize("code", ["instance_revoked", "member_inactive", "auth_invalid", "scope_denied"])
def test_a_403_on_these_routes_is_no_verdict_either(srv, code):
    c = _store(srv.host)
    srv.answer["mesh"] = (403, {"error": {"code": code, "message": "x"}})
    srv.answer["me"] = (403, {"error": {"code": code, "message": "x"}})
    got = amdx._mesh_cell_refresh(c, [c])
    assert got.startswith("not known (") and _meta()["needs_approval"] is True and "approval_seen" not in _meta()


def test_a_401_at_the_agent_host_start_keeps_the_note_too(srv, monkeypatch):
    _store(srv.host)
    srv.answer["me"] = A401
    h, said = _ah(monkeypatch)
    amdx._agent_host_registry_check(h)
    assert h.reg == {IID: "refused"}
    assert said == [amdx.AGENT_HOST_TEXT_WAITS["refused"].format(name="reviewer", mesh="review-ring", why="x")]
    assert _meta()["needs_approval"] is True and _meta()["approval_seen"] == "refused"
    assert amdx.AGENT_HOST_REFUSED_SUFFIX in _titles(h)[0]
    _never_waits(said[0])


def test_a_g1_row_named_revoked_is_removed_and_clears_the_note(srv, monkeypatch):
    c = _store(srv.host)
    srv.answer["me"] = _g1("revoked")
    got = amdx._mesh_cell_refresh(c, [c])
    assert got == amdx.MESH_TEXT_CELLS_REMOVED.format(prog="a4sx", name="reviewer")
    assert "needs_approval" not in _meta()


def test_the_not_known_text_never_says_the_server_couldnt_be_asked_when_it_answered(srv):
    c = _store(srv.host)
    srv.answer["me"] = (200, {"cells": []})
    got = amdx._mesh_cell_refresh(c, [c])
    assert got == "not known (the server's answer didn't name this cell); the note here stays until the server says"
    assert "couldn't be asked" not in amdx.MESH_TEXT_CELLS_NOTED_UNKNOWN


def test_a_5xx_from_g1_with_the_note_is_never_ok(srv):
    c = _store(srv.host)
    srv.answer["me"] = (503, {})
    got = amdx._mesh_cell_refresh(c, [c])
    assert got != "ok" and got.startswith("not known (the server had a temporary problem")


def test_reserved_then_its_first_start_moves_the_note_to_pending_and_a_denial_clears_it(srv, tmp_path, capsys):
    c = _store(srv.host)
    srv.answer["me"] = _g1("reserved")
    amdx._mesh_cell_refresh(c, [c])
    assert _meta()["approval_seen"] == "reserved"
    log = tmp_path / "proxy.log"
    log.write_text("")
    cell = {"key": str(_cell_path("reviewer", MESH)), "instance_id": IID, "name": "reviewer"}
    tick = amdx._cell_approved_watch(str(log), cell)
    assert tick is not None
    ev = lambda kind, code: json.dumps({"t": time.time(), "proxy": "p", "ev": kind, "code": code}) + "\n"  # noqa: E731
    with open(log, "a") as f:
        f.write(ev("mesh_bootstrap_retry", "instance_pending"))
    tick()
    assert _meta()["approval_seen"] == "pending"           # it started: its proxy registered it, it waits now
    amdx.cmd_mesh_cells(types.SimpleNamespace(json=False, refresh=False))
    assert amdx.MESH_TEXT_CELLS_PENDING_NOTED in capsys.readouterr().out
    with open(log, "a") as f:
        f.write(ev("mesh_stopped", "instance_revoked"))   # denied: the proxy stops on the mint's refusal
    tick()
    assert "needs_approval" not in _meta() and "approval_seen" not in _meta()


@pytest.mark.parametrize("code", ["instance_revoked"])
def test_the_proxys_explicit_removal_codes_clear_the_note(srv, tmp_path, code):
    _store(srv.host)
    log = tmp_path / "proxy.log"
    log.write_text("")
    tick = amdx._cell_approved_watch(str(log), {"key": str(_cell_path("reviewer", MESH)), "instance_id": IID})
    log.write_text(json.dumps({"ev": "mesh_stopped", "code": code}) + "\n")
    tick()
    assert "needs_approval" not in _meta()


@pytest.mark.parametrize("code, seen", [("key_in_use", None), ("auth_invalid", "refused"), ("auth_missing", None),
                                        ("member_inactive", "refused")])
def test_any_other_stop_keeps_the_note(srv, tmp_path, code, seen):
    _store(srv.host)
    log = tmp_path / "proxy.log"
    log.write_text("")
    tick = amdx._cell_approved_watch(str(log), {"key": str(_cell_path("reviewer", MESH)), "instance_id": IID})
    log.write_text(json.dumps({"ev": "mesh_stopped", "code": code}) + "\n")
    tick()
    assert _meta()["needs_approval"] is True and _meta().get("approval_seen") == seen


def test_a_suspended_member_keeps_the_note_and_it_moves_on_once_the_suspension_is_lifted(srv, tmp_path, capsys):
    """delta review D1: `403 member_inactive` comes for a suspended member too; a suspension is lifted with the pending
    cell still pending, so the note stays (refused) and follows the server again afterwards."""
    c = _store(srv.host)
    log = tmp_path / "proxy.log"
    log.write_text("")
    cell = {"key": str(_cell_path("reviewer", MESH)), "instance_id": IID}
    tick = amdx._cell_approved_watch(str(log), cell)
    log.write_text(json.dumps({"ev": "mesh_stopped", "code": "member_inactive"}) + "\n")   # suspended
    tick()
    assert _meta()["needs_approval"] is True and _meta()["approval_seen"] == "refused"
    amdx.cmd_mesh_cells(types.SimpleNamespace(json=False, refresh=False))
    assert "its key or its member is no longer accepted" in capsys.readouterr().out
    srv.answer["me"] = _g1("pending")                     # lifted: the cell is still pending on the server
    assert amdx._mesh_cell_refresh(c, [c]) == amdx.MESH_TEXT_CELLS_STILL_PENDING
    assert _meta()["needs_approval"] is True and _meta()["approval_seen"] == "pending"
    log2 = tmp_path / "proxy2.log"                        # or the next start: its proxy's mint says pending
    log2.write_text("")
    amdx._cell_approval_seen(cell, "refused")
    tick2 = amdx._cell_approved_watch(str(log2), cell)
    log2.write_text(json.dumps({"ev": "mesh_bootstrap_retry", "code": "instance_pending"}) + "\n")
    tick2()
    assert _meta()["approval_seen"] == "pending"


def _in_thread(fn):
    """Run fn in another thread; (started, finished) events."""
    import threading
    started, finished = threading.Event(), threading.Event()

    def run():
        started.set()
        try:
            fn()
        finally:
            finished.set()
    threading.Thread(target=run, daemon=True).start()
    assert started.wait(5)
    return finished


def test_the_cell_list_lock_is_per_thread(host):
    """delta review N7: a second thread waits for the holder of the file lock (it never skips it because this
    thread's depth is above 0); the holder re-enters freely."""
    def other():
        with amdx._MeshCellsLock():
            assert amdx._MESH_CELLS_LOCK_DEPTH[0] == 1    # its own first level: it took the file lock itself
    with amdx._MeshCellsLock():
        with amdx._MeshCellsLock():                       # this thread: reentrant
            assert amdx._MESH_CELLS_LOCK_DEPTH[0] == 2
            done = _in_thread(other)
            assert not done.wait(0.3)                     # waits while this thread holds it
    assert done.wait(5)
    assert amdx._MESH_CELLS_LOCK_DEPTH[0] == 0


@pytest.mark.parametrize("writer", ["moved_note", "store_key"])
def test_the_sidecar_writers_take_the_same_lock(srv, writer):
    """delta review N8: _cell_moved_note and _mesh_store_key never interleave with a note helper."""
    _store(srv.host)
    path = str(_cell_path("reviewer", MESH))
    if writer == "moved_note":
        fn = lambda: amdx._cell_moved_note(path, IID, {"moved_at": "2026-12-08T10:00:00Z", "os": "linux"})  # noqa: E731
    else:
        meta = dict(_meta(), approval_seen="pending")
        fn = lambda: amdx._mesh_store_key(path, KEY, meta, amdx._state_home())  # noqa: E731
    with amdx._MeshCellsLock():
        done = _in_thread(fn)
        assert not done.wait(0.3)
    assert done.wait(5)
    assert ("moved_away" in _meta()) if writer == "moved_note" else _meta()["approval_seen"] == "pending"


def test_the_removed_texts_name_every_way_out():
    """delta review N9: a revoked row also comes from the member leaving, a dead key at approval, or a merge."""
    for t in (amdx.MESH_TEXT_CELLS_REMOVED, amdx.AGENT_HOST_TEXT_WAITS["removed"]):
        for w in ("removed or denied", "left the mesh", "key had died when it was approved", "a merge retired it"):
            assert w in t, (w, t)
        assert "an admin removed or denied it" not in t


def test_a_cleared_note_never_comes_back_from_a_late_seen_write(srv):
    """review N2: _cell_approval_seen re-reads the sidecar under the cell list's lock and writes only while the
    note is there, so a clear that ran first wins."""
    _store(srv.host)
    ref = {"key": str(_cell_path("reviewer", MESH)), "instance_id": IID}
    assert amdx._cell_approval_clear(ref)
    assert amdx._cell_approval_seen(ref, "reserved") is False
    assert "needs_approval" not in _meta() and "approval_seen" not in _meta()


def test_a_note_only_in_the_cell_list_is_mirrored_with_what_was_seen(srv):
    _store(srv.host, needs=False)
    amdx._mesh_cells_list_set(lambda lst: [c.update(needs_approval=True) for c in lst["cells"]])
    ref = {"key": str(_cell_path("reviewer", MESH)), "instance_id": IID}
    assert amdx._cell_approval_seen(ref, "reserved") is True
    assert _meta()["needs_approval"] is True and _meta()["approval_seen"] == "reserved"
    assert amdx._mesh_cells_list()["cells"][0]["approval_seen"] == "reserved"


def test_a_move_is_still_asked_first(srv):
    c = _store(srv.host)
    srv.answer["mesh"] = (403, {"error": {"code": "cell_moved", "message": "x",
                                          "details": {"moved_at": "2026-12-08T10:00:00Z", "os": "linux"}}})
    got = amdx._mesh_cell_refresh(c, [c])
    assert "another computer" in got and _meta()["needs_approval"] is True


def test_a_published_event_still_clears_it(srv, tmp_path):
    _store(srv.host)
    log = tmp_path / "proxy.log"
    log.write_text("")
    tick = amdx._cell_approved_watch(str(log), {"key": str(_cell_path("reviewer", MESH)), "instance_id": IID})
    log.write_text(json.dumps({"ev": "published"}).replace('":"', '": "') + "\n")
    tick()
    assert "needs_approval" not in _meta()


# ---- 4. the claim, and a launch that ends after it but before the proxy ----------------------------------------
def test_the_claim_says_it_waits_once_it_starts(capsys):
    amdx._mesh_claim_landing({"name": "laptop-agy", "instance_id": IID, "mesh_id": MESH, "shown_mesh_name": "testmesh",
                              "needs_approval": True})
    err = capsys.readouterr().err
    assert amdx.MESH_TEXT_CLAIM_WAITS_ONCE_STARTED in err
    assert "once it starts, it waits for an admin" in err and "it waits for an admin of the mesh to approve" not in err


@pytest.mark.parametrize("answer, text", [(NO_ROUTER, PAID_TEXT), (NOT_OPEN, FEW)])
def test_a_claim_then_a_router_refusal_says_stored_but_not_started(codex, tmp_path, capsys, answer, text):
    reg = codex
    _claim_server(reg, (200, _approved(name="reviewer", needs_approval=True)))
    reg.on("POST", MINT, answer)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(_launch_ns(tmp_path, cell=None, new_cell=True, harness="codex", mesh_reduced_isolation=True,
                                   config=reg.bare, yes=True))
    assert str(e.value) == text                                            # the refusal itself is unchanged
    err = capsys.readouterr().err
    want = "a4sx: " + amdx.MESH_TEXT_CLAIMED_NOT_STARTED.format(
        name="reviewer", mesh="review-ring", cmd="a4sx launch --cell reviewer --harness codex --mesh-reduced-isolation")
    assert want in err and err.count("is stored on this computer but was not started") == 1
    assert "holds a place in «review-ring» but hasn't joined" in err and "don't see" not in err
    assert not reg.seen.get("ipc") and "proxy" not in reg.seen               # nothing was started


def test_a_claim_then_any_other_exit_says_it_too_and_without_approval_the_short_form(launcher, tmp_path, capsys):
    reg = launcher
    _claim_server(reg, (200, _approved(name="work-station", needs_approval=False)))
    assert str(_launch(_launch_ns(tmp_path, cell=amdx.MESH_CELL_AUTO, yes=True))) == "stop-at-ipc-preflight"
    err = capsys.readouterr().err
    assert "a4sx: " + amdx.MESH_TEXT_CLAIMED_NOT_STARTED_OPEN.format(
        name="work-station", mesh="review-ring", cmd="a4sx launch --cell work-station --mesh-reduced-isolation") in err
    assert "admins" not in err.split("is stored on this computer")[1]


def test_a_provisioned_cell_in_an_approving_mesh_then_a_router_refusal_says_it_too(codex, tmp_path, capsys):
    """review #2833 S2: the provision path (a code redeemed in the same step) is marked as a claim is."""
    from tests.test_cli_mesh_provision_token import PROVISION, _provisioned, _ready, _token_file
    reg = codex
    _ready(reg)
    reg.on("POST", PROVISION, _provisioned(pending=True))
    reg.on("POST", MINT, NO_ROUTER)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(_launch_ns(tmp_path, cell="-", mesh=MESH, agent_as="test-1", harness="codex",
                                   provision_token_file=str(_token_file(tmp_path)), mesh_reduced_isolation=True,
                                   config=reg.bare))
    assert "not started" in str(e.value) and "Nothing was started." in str(e.value)
    err = capsys.readouterr().err
    assert amdx.MESH_TEXT_PROVISION_PENDING.format(prog="a4sx", mesh="review-ring") in err
    assert "so once this one starts, it waits for an admin" in err
    assert "a4sx: " + amdx.MESH_TEXT_CLAIMED_NOT_STARTED.format(
        name="test-1", mesh="review-ring", cmd="a4sx launch --cell test-1 --harness codex --mesh-reduced-isolation") in err


def test_a_code_redeemed_then_any_exit_says_it_in_the_short_form(launcher, tmp_path, capsys, monkeypatch):
    import io
    from tests.test_cli_mesh_cell_first import CODE, REDEEM, _redeem_ok
    from tests.test_cli_mesh_registry import CARD
    reg = launcher
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    assert str(_launch(_launch_ns(tmp_path, cell="-"))) == "stop-at-ipc-preflight"
    err = capsys.readouterr().err
    assert "a4sx: " + amdx.MESH_TEXT_CLAIMED_NOT_STARTED_OPEN.format(
        name="reviewer", mesh="review-ring", cmd="a4sx launch --cell reviewer --mesh-reduced-isolation") in err


def test_the_start_command_names_the_mesh_when_another_stored_cell_has_the_name(launcher, tmp_path, capsys):
    """review #2833 S3: _cell_start_cmd, as the refresh uses it."""
    from tests.test_cli_mesh_cell_first import _store_cell
    from tests.test_cli_mesh_registry import OTHER
    reg = launcher
    _store_cell("work-station", mesh=OTHER, iid="ins_" + "9" * 32, key="ge_read_" + "z" * 52)
    _claim_server(reg, (200, _approved(name="work-station", needs_approval=True)))
    _launch(_launch_ns(tmp_path, cell=None, new_cell=True, yes=True))
    err = capsys.readouterr().err
    assert f"Start it with `a4sx launch --cell work-station --mesh {MESH} --mesh-reduced-isolation`." in err


def test_a_failing_line_never_replaces_the_launchs_own_exit(monkeypatch):
    def body(a):
        amdx._CLAIMED_NOT_STARTED[0] = {"name": "x", "mesh": "m", "waits": False, "cmd": "c"}
        raise SystemExit("the launch's own reason")

    def broken(*a, **k):
        raise BrokenPipeError
    monkeypatch.setattr(amdx, "_cmd_launch", body)
    monkeypatch.setattr(amdx, "_claimed_not_started_line", broken)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(types.SimpleNamespace())
    assert str(e.value) == "the launch's own reason"


def test_no_text_says_admins_dont_see_a_reserved_cell():
    """review #2833 S1: admins DO see reserved cells (instances list, Cells tab); they can't let them in yet. One
    model everywhere: a reserved cell holds a place in its mesh but hasn't joined."""
    texts = [amdx.MESH_TEXT_CLAIM_WAITS_ONCE_STARTED, amdx.MESH_TEXT_CLAIMED_NOT_STARTED,
             amdx.MESH_TEXT_CLAIMED_NOT_STARTED_OPEN, amdx.MESH_TEXT_CELLS_NOT_STARTED_NOTED,
             amdx.MESH_TEXT_CELLS_NOT_STARTED, amdx.MESH_TEXT_CELLS_NOT_STARTED_OPEN,
             amdx.AGENT_HOST_TEXT_WAITS["reserved"], amdx.CELLADM_TEXT_APPROVE_NOT_STARTED]
    for t in texts:
        assert "don't see" not in t and "see it only" not in t and "isn't in «" not in t, t
        assert "holds a place in" in t and "hasn't joined" in t, t


def test_a_stored_cell_that_stops_says_nothing_of_the_sort(codex, tmp_path, capsys):
    from tests.test_cli_mesh_cell_first import _store_cell
    from tests.test_cli_cell_launch_profile import _cell_ns, _mint_route
    reg = codex
    _store_cell()
    _mint_route(reg, NO_ROUTER)
    with pytest.raises(SystemExit):
        amdx.cmd_launch(_cell_ns(tmp_path, reg, harness="codex", mesh_reduced_isolation=True))
    assert "was not started" not in capsys.readouterr().err


def test_the_mark_goes_when_the_proxy_is_spawned():
    src = (ROOT / "cli" / "amdx.py").read_text()
    for fn in ("_ipc_supervise", "_ipc_supervise_win"):
        body = src[src.index(f"def {fn}("):]
        body = body[:body.index("\ndef ", 10)]
        spawn = body.index('proxy = subprocess.Popen(proxy_argv + ["--harness-pid"')
        assert "_CLAIMED_NOT_STARTED[0] = None" in body[spawn:spawn + 900], fn


# ---- 5. `mesh cell approve` ---------------------------------------------------------------------------------------
BOB, EVE = "mbr_" + "b" * 32, "mbr_" + "e" * 32
INS = {k: "ins_" + d * 32 for k, d in (("active", "1"), ("pending", "2"), ("reserved", "3"), ("twin1", "4"),
                                         ("twin2", "8"))}
CELLS = {"instances": [
    {"instance_id": INS["active"], "name": "bob-cell", "member_id": BOB, "status": "active"},
    {"instance_id": INS["pending"], "name": "new-cell", "member_id": EVE, "status": "pending"},
    {"instance_id": INS["reserved"], "name": "laptop-agy", "member_id": EVE, "status": "reserved"},
    {"instance_id": INS["twin1"], "name": "twin", "member_id": BOB, "status": "pending"},
    {"instance_id": INS["twin2"], "name": "twin", "member_id": EVE, "status": "pending"}]}
MEMBERS = {"members": [{"member_id": BOB, "display_name": "Bob", "role": "member", "status": "active"},
                       {"member_id": EVE, "display_name": "Eve", "role": "member", "status": "active"}]}
APPROVE = f"/meshes/{MESH}/instances/{INS['pending']}/approve"


@pytest.fixture
def adm(reg, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "testmesh"}))
    reg.on("GET", f"/meshes/{MESH}/members" + r"(\?.*)?", (200, MEMBERS))
    reg.on("GET", f"/meshes/{MESH}/instances", (200, CELLS))
    return reg


def _posts(reg):
    return [c for c in reg.calls if c.method in ("POST", "PUT", "PATCH", "DELETE")]


def _intent(reg):
    return 202, {"intent_id": CFI, "confirm_url": f"http://{reg.base}/meshes/confirm/{CFI}",
                 "expires_at": "2026-12-08T13:00:00Z"}


def _approve(**kw):
    return amdx.cmd_mesh_cell_approve(ns(mesh=MESH, **kw))


@pytest.mark.parametrize("ref", ["new-cell", INS["pending"]])
def test_approve_posts_once_and_shows_the_confirm_link(adm, capsys, ref):
    adm.on("POST", APPROVE, _intent(adm))
    assert _approve(cell=ref) == amdx.MESH_EXIT_NEEDS_BROWSER
    w = _posts(adm)
    assert [(c.method, c.path) for c in w] == [("POST", APPROVE)] and not w[0].body
    out = out_of(capsys)
    assert f"\n  http://{adm.base}/meshes/confirm/{CFI}\n" in out                       # the link, a plain line
    assert amdx.CELLADM_TEXT_APPROVE_CONFIRM.format(cell="new-cell", mesh="testmesh") in out
    assert adm.opened == [f"http://{adm.base}/meshes/confirm/{CFI}"]


def test_approve_with_a_key_takes_the_needs_signin_link_the_same_way(adm, capsys):
    adm.on("POST", APPROVE, adm.needs_signin())
    assert _approve(cell="new-cell") == amdx.MESH_EXIT_NEEDS_BROWSER
    assert f"http://{adm.base}/meshes/confirm/{CFI}" in out_of(capsys)


def test_approve_never_opens_a_browser_from_an_agent_context(adm, capsys, monkeypatch):
    import webbrowser
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: "CLAUDECODE")
    monkeypatch.setattr(amdx, "_mesh_open_url", REAL_OPEN)
    for k in ("A4SX_NO_BROWSER", "NO_BROWSER", "SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(webbrowser, "get", lambda *a: types.SimpleNamespace(name="firefox"))
    opened = []
    monkeypatch.setattr(webbrowser, "open", lambda url, *a, **k: opened.append(url) or True)
    monkeypatch.setattr(amdx, "_xdg_open_path", lambda: None)   # webbrowser's path, not xdg-open
    monkeypatch.setattr(amdx, "_browser_wsl", lambda: False)   # review #3379: never the real WSL opener
    adm.on("POST", APPROVE, _intent(adm))
    assert _approve(cell="new-cell") == amdx.MESH_EXIT_NEEDS_BROWSER
    assert opened == []
    out = out_of(capsys)
    assert f"\n  http://{adm.base}/meshes/confirm/{CFI}\n" in out
    assert "Not opened here: this runs inside an agent harness, CLAUDECODE is set." in out


def test_approve_of_a_reserved_cell_sends_nothing_and_says_it_hasnt_started(adm):
    with pytest.raises(SystemExit) as e:
        _approve(cell="laptop-agy")
    assert str(e.value) == "a4sx: " + amdx.CELLADM_TEXT_APPROVE_NOT_STARTED.format(
        cell="laptop-agy", mesh="testmesh", prog="a4sx")
    assert "hasn't started yet, so there's nothing to approve" in str(e.value)
    _never_waits(str(e.value))
    assert not _posts(adm)
    with pytest.raises(SystemExit):
        _approve(cell=INS["reserved"])                                       # by its id: the same
    assert not _posts(adm)


def test_approve_of_an_active_cell_sends_nothing(adm):
    with pytest.raises(SystemExit) as e:
        _approve(cell="bob-cell")
    assert "isn't waiting for an admin in «testmesh», so there's nothing to approve. Nothing was sent." in str(e.value)
    assert not _posts(adm)


def test_approve_of_an_ambiguous_name_lists_the_ids_and_sends_nothing(adm):
    with pytest.raises(SystemExit) as e:
        _approve(cell="twin")
    assert "matches 2 cells" in str(e.value)
    assert f"a4sx mesh cell approve {MESH} {INS['twin1']}" in str(e.value)
    assert f"a4sx mesh cell approve {MESH} {INS['twin2']}" in str(e.value)
    assert not _posts(adm)


@pytest.mark.parametrize("answer, text", [
    ((403, "mesh_role_required"), amdx.CELLADM_TEXT_APPROVE_NOT_ADMIN),
    ((409, "instance_not_pending"), amdx.CELLADM_TEXT_APPROVE_GONE),
    ((404, "instance_not_found"), amdx.CELLADM_TEXT_APPROVE_GONE),
    ((409, "mesh_archived"), amdx.CELLADM_TEXT_APPROVE_ARCHIVED),
    ((409, "merge_pending"), amdx.CELLADM_TEXT_APPROVE_FROZEN)])
def test_approve_refusals_each_have_their_text(adm, capsys, answer, text):
    adm.on("POST", APPROVE, (answer[0], {"error": {"code": answer[1], "message": "x"}}))
    assert _approve(cell="new-cell") == 1
    err = capsys.readouterr().err
    assert "a4sx: " + text.format(cell="new-cell", iid=INS["pending"], mesh="testmesh") in err
    assert len(_posts(adm)) == 1


def test_approve_with_wait_reports_the_approval(adm, capsys):
    adm.on("POST", APPROVE, _intent(adm))
    adm.on("GET", f"/meshes/confirm/{CFI}/status", (200, {"status": "confirmed", "result_ref": INS["pending"]}))
    assert _approve(cell="new-cell", wait=True) == 0
    assert amdx.CELLADM_TEXT_APPROVE_DONE.format(cell="new-cell", iid=INS["pending"], mesh="testmesh") in out_of(capsys)


def test_approve_that_fails_at_the_confirm_says_why_it_can_fail(adm, capsys):
    adm.on("POST", APPROVE, _intent(adm))
    adm.on("GET", f"/meshes/confirm/{CFI}/status", (200, {"status": "failed"}))
    assert _approve(cell="new-cell", wait=True) == 1
    err = capsys.readouterr().err
    assert "it was failed in the browser; nothing changed." in err
    assert amdx.CELLADM_TEXT_APPROVE_FAILED.format(cell="new-cell", mesh="testmesh") in err


def test_approve_declined_at_the_confirm_is_not_called_a_failed_check(adm, capsys):
    adm.on("POST", APPROVE, _intent(adm))
    adm.on("GET", f"/meshes/confirm/{CFI}/status", (200, {"status": "declined"}))
    assert _approve(cell="new-cell", wait=True) == 1
    assert "one of these no longer held" not in capsys.readouterr().err


def test_approve_is_in_the_help(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["a4sx", "mesh", "cell", "--help"])
    with pytest.raises(SystemExit):
        amdx.main()
    out = capsys.readouterr().out
    assert "approve" in out and "let a pending cell into a mesh you run" in " ".join(out.split())
    monkeypatch.setattr(sys, "argv", ["a4sx", "mesh", "cell", "approve", "--help"])
    with pytest.raises(SystemExit):
        amdx.main()
    out = capsys.readouterr().out
    assert "--no-browser" in out and "--wait" in out


# ---- 6. the proxy: no rule lets the cell message anyone ---------------------------------------------------------
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import short_tmp  # noqa: E402,F401 — a socket path short enough under xdist


@pytest.fixture
def gp(short_tmp):
    from test_ipc_proxy_grants_p2 import IN, IN_N, OUT, PEER_HEX, RTO, grants_proxy, ipc, rules  # noqa: F401
    from test_ipc_proxy_grants_p2 import MESH as PMESH
    q, m, _ = grants_proxy(short_tmp, {PEER_HEX: IN | IN_N})
    m.lists[PMESH] = dict(m.lists[PMESH], mesh_name="testmesh")
    told, said = [], []
    q.mesh_local_notice = lambda key, text, *a, **k: told.append((key, text))
    m.say = said.append
    m.dial_wanted = lambda: None
    m.write_peer_view = lambda: None

    def put(peers, mode="grants", rev=[1], **over):
        rev[0] += 1
        lst = dict(m.lists[PMESH], policy_mode=mode, seq=rev[0], **over)
        if mode == "grants":
            lst["rules"] = rules(peers, rev=rev[0])
        else:
            lst.pop("rules", None)
            lst.pop("policy_mode", None) if mode == "preset" else None
        m.lists[PMESH] = lst
        m.apply_rules()
    return types.SimpleNamespace(m=m, told=told, said=said, put=put, ipc=ipc, HEX=PEER_HEX, OUT=OUT, IN=IN,
                                 RTO=RTO, MESH=PMESH)


def _no_out(g):
    return [t for k, t in g.told if k == "no-out-rules"]


def test_zero_out_rules_are_said_once_with_names(gp):
    gp.put({gp.HEX: gp.IN})
    want = gp.ipc.MESH_TEXT_NO_OUT_RULES.format(cell="erin", mesh="testmesh")
    assert _no_out(gp) == [want] and gp.said.count(want) == 1
    assert want == ("«erin» is in «testmesh», but no rule lets it message any cell yet. An admin of «testmesh» can "
                    "allow it under Who can message whom.")
    assert "ins_" not in want and "msh_" not in want
    gp.put({gp.HEX: gp.IN})                                   # a new version, still nothing out: not again
    gp.put({})
    assert len(_no_out(gp)) == 1


def test_an_out_bit_resets_it_and_losing_it_says_it_again(gp):
    gp.put({gp.HEX: gp.IN})
    gp.put({gp.HEX: gp.OUT})
    assert len(_no_out(gp)) == 1 and gp.m.no_out_noticed is False
    gp.put({gp.HEX: gp.IN})
    assert len(_no_out(gp)) == 2


def test_a_reply_to_bit_counts_as_a_way_out(gp):
    gp.put({gp.HEX: gp.RTO})
    assert _no_out(gp) == []


@pytest.mark.parametrize("traffic", ["own", "closed", "open"])
def test_never_in_a_preset(gp, traffic):
    gp.put({}, mode="preset", traffic=traffic)
    assert _no_out(gp) == [] and not any("no rule lets it" in s for s in gp.said)


def test_not_while_the_rules_are_unavailable(gp):
    gp.m.lists[gp.MESH] = dict(gp.m.lists[gp.MESH], seq=99, rules=None)
    gp.m.apply_rules()
    assert _no_out(gp) == []


def test_without_a_mesh_name_no_id_is_shown(gp):
    gp.m.lists[gp.MESH] = dict(gp.m.lists[gp.MESH], mesh_name=None)
    gp.put({})
    (t,) = _no_out(gp)
    assert "msh_" not in t and "this mesh" in t and "«this mesh»" not in t and t.startswith("«erin» is in this mesh")


def test_the_proxy_pin_is_stamped():
    import hashlib
    body = (ROOT / "cli" / "ipc_proxy.py").read_bytes()
    assert hashlib.sha256(body).hexdigest() == amdx.IPC_PROXY_SHA


# ---- 7. every *_TEXT_*.format() call supplies its fields (AST) -----------------------------------------------------
#: (constant, key) pairs a call site with a variable key can't reach there: the branch before it takes that key
FORMAT_UNREACHED = {("CELL_TEXT_DIAG_KEX", "via"), ("AGENT_HOST_TEXT_HOLD_RESULT", "retry")}


def _fold(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):   # "…" + PROG + "…": the literal parts
        a, b = _fold(node.left), _fold(node.right)
        return None if a is None and b is None else (a or "") + (b or "")
    if isinstance(node, ast.JoinedStr):
        return None
    if isinstance(node, ast.Dict) and all(isinstance(k, ast.Constant) for k in node.keys):
        d = {k.value: _fold(v) for k, v in zip(node.keys, node.values)}
        return d if all(isinstance(v, str) for v in d.values()) else None
    return None


def _format_misses(path: pathlib.Path) -> tuple[list, set]:
    tree = ast.parse(path.read_text())
    texts = {}
    for n in tree.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                and "TEXT_" in n.targets[0].id:
            v = _fold(n.value)
            if v is not None:
                texts[n.targets[0].id] = v
    misses, used = [], set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"):
            continue
        tgt, key = node.func.value, None
        if isinstance(tgt, ast.Subscript):
            key, tgt = tgt.slice, tgt.value
        if not (isinstance(tgt, ast.Name) and tgt.id in texts) or node.args or any(k.arg is None for k in node.keywords):
            continue
        v = texts[tgt.id]
        if isinstance(v, str):
            cands = [(None, v)]
        elif isinstance(key, ast.Constant):
            cands = [(key.value, v[key.value])]
        else:
            cands = list(v.items())
        given = {k.arg for k in node.keywords}
        for k, t in cands:
            need = {f.split(".")[0].split("[")[0] for _, f, _, _ in string.Formatter().parse(t) if f}
            if need - given:
                if (tgt.id, k) in FORMAT_UNREACHED:
                    used.add((tgt.id, k))
                    continue
                misses.append((path.name, node.lineno, tgt.id, k, sorted(need - given)))
    return misses, used


def test_every_text_format_call_supplies_its_fields():
    misses, used = [], set()
    for p in (ROOT / "cli" / "amdx.py", ROOT / "cli" / "ipc_proxy.py"):
        m, u = _format_misses(p)
        misses += m
        used |= u
    assert misses == []
    assert used == FORMAT_UNREACHED            # every exemption is still needed (none goes stale)


def test_the_ast_check_catches_a_missing_field(tmp_path):
    p = tmp_path / "x.py"
    p.write_text('A_TEXT_X = "«{cell}» in «{mesh}»"\nB_TEXT_Y = {"a": "{n}", "b": "{m}"}\n'
                 'A_TEXT_X.format(cell=1)\nB_TEXT_Y["a"].format(n=1)\nB_TEXT_Y[k].format(n=1)\n')
    misses, _ = _format_misses(p)
    assert [(m[2], m[3], m[4]) for m in misses] == [("A_TEXT_X", None, ["mesh"]), ("B_TEXT_Y", "b", ["m"])]


def test_the_version():
    assert amdx.__version__ == "1.1.2"


# ---- 8. the review's review: every text byte-exact, with its marker ------------------------------
MARKER = "# tester-approved (cell01, 2026-12-08), verbatim — a4sx msg b3a2422c"
TEXT_PINS = {
    'MESH_TEXT_CLAIM_WAITS_ONCE_STARTED': (
        'once it starts, it waits for an admin of the mesh to let it in before it can reach other cells. '
        "Until that first start it holds a place in the mesh but hasn't joined, so admins can't let it "
        'in yet.'
    ),
    'MESH_TEXT_PROVISION_PENDING': (
        '{prog}: «{mesh}» approves new cells, so once this one starts, it waits for an admin of the mesh '
        'before it can reach other cells.'
    ),
    'MESH_TEXT_CLAIMED_NOT_STARTED': (
        'The cell «{name}» is stored on this computer but was not started, so it holds a place in '
        "«{mesh}» but hasn't joined: the mesh's admins can let it in only after its first start. Start "
        'it with `{cmd}`.'
    ),
    'MESH_TEXT_CLAIMED_NOT_STARTED_OPEN': (
        'The cell «{name}» is stored on this computer but was not started, so it holds a place in '
        "«{mesh}» but hasn't joined. Start it with `{cmd}`."
    ),
    'MESH_TEXT_CELLS_WAITS_NOTED': (
        'waits for an admin once it has started (as noted here at its claim; --refresh asks the server)'
    ),
    'MESH_TEXT_CELLS_NOT_STARTED_NOTED': (
        "not started yet: it holds a place in its mesh but hasn't joined, so admins can let it in only "
        'after its first start (as noted here; --refresh asks the server)'
    ),
    'MESH_TEXT_CELLS_PENDING_NOTED': (
        'waits for an admin (the server said so at the last check; --refresh asks again)'
    ),
    'MESH_TEXT_CELLS_REFUSED_NOTED': (
        'its key or its member is no longer accepted (as noted here; --refresh asks the server, `{prog} '
        'mesh cell forget {name}` removes it here)'
    ),
    'MESH_TEXT_CELLS_NOT_STARTED': (
        "not started yet: it holds a place in the mesh but hasn't joined, so the mesh's admins can let "
        'it in only after its first start. Start it: `{cmd}`'
    ),
    'MESH_TEXT_CELLS_NOT_STARTED_OPEN': (
        "not started yet: it holds a place in the mesh but hasn't joined. Start it: `{cmd}`"
    ),
    'MESH_TEXT_CELLS_REFUSED': (
        'its key or its member is no longer accepted (an admin removed or denied the cell, its key '
        'expired or was revoked, you are suspended in the mesh or your account is, or the server is '
        'still starting). The note here stays. Ask again in a minute with `{prog} mesh cells --refresh`; '
        'if it stays, check your account in the browser, or start over: `{prog} mesh cell forget '
        '{name}`, then `{prog} launch --new-cell`'
    ),
    'MESH_TEXT_CELLS_REMOVED': (
        'removed: the server says the cell is no longer in its mesh (it was removed or denied, its '
        'person left the mesh, its key had died when it was approved, or a merge retired it). The '
        'waiting note here was removed. `{prog} mesh cell forget {name}` removes it from this computer'
    ),
    'MESH_TEXT_CELLS_NOTED_UNKNOWN': (
        'not known ({why}); the note here stays until the server says'
    ),
    'AGENT_HOST_NOT_STARTED_SUFFIX': (
        ' · not started yet'
    ),
    'AGENT_HOST_GUESS_SUFFIX': (
        ' · waits for an admin once started'
    ),
    'AGENT_HOST_REFUSED_SUFFIX': (
        ' · key not accepted'
    ),
    'CELLADM_TEXT_APPROVE_NOT_STARTED': (
        "«{cell}» hasn't started yet, so there's nothing to approve: it holds a place in «{mesh}» but "
        "hasn't joined. Once its person starts it (`{prog} launch --cell {cell}` on their computer), you "
        'can let it in. Nothing was sent.'
    ),
    'CELLADM_TEXT_APPROVE_NOT_PENDING': (
        "«{cell}» ({iid}) isn't waiting for an admin in «{mesh}», so there's nothing to approve. Nothing "
        'was sent.'
    ),
    'CELLADM_TEXT_APPROVE_NOT_ADMIN': (
        "only an admin of «{mesh}» can let a cell in, and you aren't one. Ask an admin of «{mesh}» to "
        'approve «{cell}». Nothing changed.'
    ),
    'CELLADM_TEXT_APPROVE_GONE': (
        '«{cell}» ({iid}) no longer waits for an admin in «{mesh}»: it was let in, turned away or '
        "removed meanwhile, so there's nothing to approve. Nothing changed."
    ),
    'CELLADM_TEXT_APPROVE_ARCHIVED': (
        '«{mesh}» is archived, so no cell can be let in. Nothing changed.'
    ),
    'CELLADM_TEXT_APPROVE_FROZEN': (
        '«{mesh}» is being merged with another mesh, so letting cells in waits until the merge ends or '
        'is cancelled. Nothing changed.'
    ),
    'CELLADM_TEXT_APPROVE_CONFIRM': (
        'When you confirm it there, «{cell}» is let into «{mesh}». Nothing else is needed here.'
    ),
    'CELLADM_TEXT_APPROVE_DONE': (
        'let «{cell}» ({iid}) into «{mesh}».'
    ),
    'CELLADM_TEXT_APPROVE_FAILED': (
        "«{cell}» wasn't let in: at the confirm the server checks again that it still waits, that its "
        'person is still a member with a live key, and that you are still an admin of «{mesh}», and one '
        'of these no longer held. The confirm page said which. Nothing changed.'
    ),
    'CELLADM_TEXT_HARNESS_NO_BROWSER': (
        'this runs inside an agent harness, {marker} is set'
    ),
    'AGENT_HOST_TEXT_WAITS["active"]': (
        "«{name}» ({mesh}): this host's cell list still said it waits for an admin, but the server says "
        'an admin approved it, so it is served as approved (the note in the cell list was removed)'
    ),
    'AGENT_HOST_TEXT_WAITS["pending"]': (
        '«{name}» ({mesh}) still waits for an admin of its mesh to approve it: it is served and runs, '
        'but reaches no other session until an admin approves it under Manage this mesh → Machines'
    ),
    'AGENT_HOST_TEXT_WAITS["reserved"]': (
        "«{name}» ({mesh}) hasn't started yet: it holds a place in its mesh but hasn't joined, so its "
        'admins can let it in only after its first start. It is served; a session started here starts it'
    ),
    'AGENT_HOST_TEXT_WAITS["refused"]': (
        "«{name}» ({mesh}): the server no longer accepts this cell's key or its member (an admin removed "
        'or denied the cell, its key expired or was revoked, you are suspended in the mesh or your '
        'account is, or the server is still starting). The note in the cell list stays. Check again '
        'later with `a4sx mesh cells --refresh`; to start over: `a4sx mesh cell forget {name}`, then '
        '`a4sx launch --new-cell`'
    ),
    'AGENT_HOST_TEXT_WAITS["removed"]': (
        '«{name}» ({mesh}): the server says the cell is no longer in its mesh (it was removed or denied, '
        'its person left the mesh, its key had died when it was approved, or a merge retired it). The '
        'waiting note in the cell list was removed. `a4sx mesh cell forget {name}` removes it from this '
        'computer'
    ),
    'AGENT_HOST_TEXT_WAITS["unknown"]': (
        '«{name}» ({mesh}): this host noted at its claim that it would wait for an admin, and the '
        "server's answer didn't settle it ({why}), so whether it waits isn't known; it is served, and "
        'reaches other sessions only once it is in its mesh'
    ),
    'ipc.MESH_TEXT_NO_OUT_RULES': (
        '«{cell}» is in «{mesh}», but no rule lets it message any cell yet. An admin of «{mesh}» can '
        'allow it under Who can message whom.'
    ),
    'ipc.MESH_TEXT_CLIENT_UPDATE': (
        "This mesh uses access rules, and this version of a4sx can't follow them, so this cell stays "
        'offline in the mesh. Update a4sx (`a4sx update`) and start the cell again. Local peers keep '
        'working.'
    ),
}


def _text_of(key):
    from test_ipc_proxy_grants_p2 import ipc
    if key.startswith("ipc."):
        return getattr(ipc, key[4:])
    if key.startswith("AGENT_HOST_TEXT_WAITS["):
        return amdx.AGENT_HOST_TEXT_WAITS[key.split('"')[1]]
    return getattr(amdx, key)


@pytest.mark.parametrize("key", sorted(TEXT_PINS))
def test_every_text_is_cell01s_verbatim_with_its_marker(key):
    assert _text_of(key) == TEXT_PINS[key]
    src = (ROOT / "cli" / ("ipc_proxy.py" if key.startswith("ipc.") else "amdx.py")).read_text().splitlines()
    if key.startswith("AGENT_HOST_TEXT_WAITS["):
        at = src.index("AGENT_HOST_TEXT_WAITS = {")
        assert src[at - 1] == MARKER
        line = next(i for i in range(at, at + 40) if src[i].lstrip().startswith(f'"{key.split(chr(34))[1]}": ('))
    else:
        name = key.split(".")[-1]
        line = next(i for i, ln in enumerate(src) if ln.startswith(f"{name} = "))
    assert src[line - 1].strip() == MARKER, (key, src[line - 1])


def test_the_help_line_and_every_marker_of_this_pr_are_cell01s():
    src = (ROOT / "cli" / "amdx.py").read_text()
    i = src.index('c = cs.add_parser("approve"')
    assert src[:i].rstrip().endswith(MARKER)
    proxy = (ROOT / "cli" / "ipc_proxy.py").read_text()
    # No pending marker ships: every text in this release is the review's.
    assert "PENDING cell01" not in src and "PENDING cell01" not in proxy
    assert "PENDING cell01" not in (ROOT / "docs" / "KNOWN-ISSUES.md").read_text()


def test_the_person_is_user_switch_and_its_text_are_gone_for_this_release():
    """UNATTENDED_HUMAN_IS_USER and HC_CHAT_TEXT_PERSON come back with spec v0.12.13."""
    src = (ROOT / "cli" / "ipc_proxy.py").read_text()
    assert "UNATTENDED_HUMAN_IS_USER" not in src and "HC_CHAT_TEXT_PERSON" not in src
    assert "it speaks for your person" not in src


def test_the_drivers_own_version_check_is_gone():
    """The cell's own copy is checked by hash (_deploy_own_copy_ok); the driver's `claude --version`
    check, its version_drift state and its text (with a remedy that no longer fits) are gone."""
    src = (ROOT / "cli" / "amdx.py").read_text()
    for gone in ("cstream_version_check", "cstream_claude_version", "CSTREAM_TEXT_VERSION_DRIFT", "version_check=",
                 "DEPLOY_DRIVER_VERSION_DRIFT", "self.version_check", "CSTREAM_VERSION_TIMEOUT_S"):
        assert gone not in src, gone
    deploy = src[src.index("# --- `cell deploy`: a one-command"):]
    run = deploy[deploy.index("def _deploy_run_driver("):]
    run = run[:run.index("\ndef ", 10)]
    assert run.count("drv(") == 1


def test_no_new_text_names_cells_as_a_tab():
    """The site's tab is "Machines" (Manage this mesh → Machines), never "Cells"."""
    for k, t in TEXT_PINS.items():
        assert "Cells" not in t, k
    assert "under Manage this mesh → Machines" in amdx.AGENT_HOST_TEXT_WAITS["pending"]
    guide = (ROOT / "docs" / "mesh-cli.md").read_text()
    assert "Cells tab" not in guide and "(Cells" not in guide


# ---- 9. the exec handoff (#2833 gate): an exec never returns to cmd_launch's `finally` ---------------------------
def test_the_exec_handoff_says_the_not_started_line_before_it_replaces_the_process(monkeypatch, capsys):
    """Belt and braces: _launch_harness_exec says the line (and takes the mark) before os.execvpe."""
    order = []
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "_update_notice_settle", lambda: order.append("settle"))
    monkeypatch.setattr(amdx.os, "execvpe", lambda *a: order.append(("exec", capsys.readouterr().err)))
    amdx._CLAIMED_NOT_STARTED[0] = {"name": "x", "mesh": "m", "waits": False, "cmd": "a4sx launch --cell x"}
    amdx._launch_harness_exec(types.SimpleNamespace(hold_window=False), ["claude"], {})
    assert order[0] == "settle" and order[1][0] == "exec"
    assert "The cell «x» is stored on this computer but was not started" in order[1][1]   # said before the exec
    assert amdx._CLAIMED_NOT_STARTED[0] is None


@pytest.mark.parametrize("answer", [NO_ROUTER, NOT_OPEN])
def test_a_claimed_cell_never_reaches_the_exec_handoff(newuser, tmp_path, monkeypatch, answer):
    """A cell launch always runs through _ipc_launch (`--mesh` sets a.ipc_proxy = "on", so ipc_pre is set and
    every branch of _cmd_launch and _launch_local_login hands over there), so the exec path can't follow a claim."""
    reg = newuser
    monkeypatch.setattr(amdx, "_launch_harness_exec", lambda *a, **k: pytest.fail("a cell launch reached the exec"))
    _claim_server(reg, (200, _approved(name="reviewer", needs_approval=True)))
    reg.on("POST", MINT, answer)
    assert amdx.cmd_launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh_reduced_isolation=True,
                                      config=reg.bare, yes=True)) == 0
    assert reg.seen.get("ipc") is True                      # the supervised launch (_ipc_launch), not an exec


F0051DD9 = "# tester-approved (cell01, 2026-12-09), verbatim — a4sx msg f0051dd9"


@pytest.mark.parametrize("name, text", [
    ("DEPLOY_LOG_MINT_TRY", "the cell's ipc-proxy didn't get its member credential this try ({code}); it tries again"),
    ("DEPLOY_LOG_FOUND", "the cell's ipc-proxy found another a4sx sign-in or key on this computer: {names}"),
    ("DEPLOY_LOG_REFUSED", "the mesh refused the cell's credential ({code}): this run ends"),
    ("DEPLOY_TEXT_STARTING", "The cell «{name}» is starting: it is waiting for the mesh's answer."),
    ("DEPLOY_TEXT_RETRY_WHY_CREDENTIAL_STORE",
     "an a4sx sign-in or another key is saved on this computer; the cell's log says which"),
])
def test_the_f0051dd9_texts_and_log_lines_are_cell01s_verbatim(name, text):
    assert getattr(amdx, name) == text
    src = (ROOT / "cli" / "amdx.py").read_text().splitlines()
    line = next(i for i, ln in enumerate(src) if ln.startswith(f"{name} = "))
    assert src[line - 1].startswith(F0051DD9), (name, src[line - 1])


DA5B07C0 = "# tester-approved (cell01, 2026-12-10), verbatim — a4sx msg da5b07c0"


@pytest.mark.parametrize("name, text", [
    ("DEPLOY_TEXT_CLAUDE_INSTALL_FAILED_RETRY",
     "Claude Code couldn't be installed for «{account}»: {why}. {nothing} Try again later; if it keeps failing, check "
     "that this computer can reach downloads.claude.ai."),
    ("DEPLOY_TEXT_GETTING_CLAUDE", "Getting Claude Code {version} for this cell from downloads.claude.ai, about {size} MB …"),
    ("DEPLOY_CLAUDE_WHY_LED", "the download's address led to {scheme}://{host}, not to https://{owner}"),
    ("DEPLOY_CLAUDE_WHY_SIZE", "{host} sent {n} bytes, not the {size} bytes of Claude Code {version}"),
    ("DEPLOY_GIT_WHY_OVER", "{host} sent more than the {size} bytes of the Git for Windows package"),
])
def test_the_da5b07c0_texts_are_cell01s_verbatim(name, text):
    """The direct pinned download)."""
    assert getattr(amdx, name) == text
    src = (ROOT / "cli" / "amdx.py").read_text().splitlines()
    line = next(i for i, ln in enumerate(src) if ln.startswith(f"{name} = "))
    assert src[line - 1].startswith(DA5B07C0), (name, src[line - 1])


def test_the_sign_in_revoke_sentence_is_gone_for_this_release():
    """No unapproved text ships; DEPLOY_TEXT_SIGNIN_B_REVOKE comes back in a later CLI."""
    assert not hasattr(amdx, "DEPLOY_TEXT_SIGNIN_B_REVOKE")
    src = (ROOT / "cli" / "amdx.py").read_text()
    assert "DEPLOY_TEXT_SIGNIN_B_REVOKE" not in src and "revoke it in your Claude account" not in src
    assert "{revoke}" not in amdx.DEPLOY_TEXT_SIGNIN_B and "  " not in amdx.DEPLOY_TEXT_SIGNIN_B
