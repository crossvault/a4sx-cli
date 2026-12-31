"""#3314: `launch` of a cell that was removed from its mesh (registry state `revoked`) says the cell was removed, with
its own commands, and never points at `login` (a sign-in can't help: the mint uses the cell's own key).

- the registry already says so before the mint (the cell's own G1 row is `revoked`, or its key is refused and the
  sign-in's complete list no longer has it): the removed-cell text, and no mint call at all;
- only the mint's answer says so (403 instance_revoked, or a 401 while the sign-in's list no longer has the cell):
  the removed-cell text;
- a 401 for a cell the registry still lists (a key or sign-in that genuinely ended): the old text and sign-in hint,
  unchanged.
"""
from __future__ import annotations

import pathlib
import threading
import time

import pytest

from tests.test_cli_mesh_registry import MESH, SESSION, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import CELL_KEY, IID, _launch, _store_cell  # noqa: F401
from tests.test_cli_cell_launch_profile import LOCAL_HINT, _cell_ns, _mint_route, _mints, _reply, run  # noqa: F401

G1 = "/me/mesh/cells"
REMOVED = "a4sx: " + amdx.MESH_TEXT_CELL_LAUNCH_REMOVED.format(
    name="reviewer", forget="a4sx mesh cell forget reviewer", new=f"a4sx mesh cell create {MESH} reviewer")
AUTH_INVALID = (401, {"error": {"code": "auth_invalid", "message": "Sign in again, or check the agent's key."}})


def _g1(reg, cell_answer, session_answer):
    """G1 by caller: the cell's own key gets `cell_answer`, the sign-in `session_answer`."""
    def fn(req):
        if req.auth == f"Bearer {CELL_KEY}":
            return cell_answer
        if req.auth == f"Bearer {SESSION}":
            return session_answer
        return 401, {"error": {"code": "auth_missing", "message": "no"}}
    reg.on("GET", G1, fn)


def _row(status):
    return {"instance_id": IID, "name": "reviewer", "mesh_id": MESH, "status": status}


#: another cell of the account in the same mesh: the sign-in's list is the account that holds the cell (review S3)
SIBLING = {"instance_id": "ins_" + "8" * 32, "name": "sibling", "mesh_id": MESH, "status": "active"}


def test_the_text_is_cell01s_and_names_no_login():
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8")
    i = src.index("MESH_TEXT_CELL_LAUNCH_REMOVED = (")
    assert src[:i].rstrip().endswith("# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg 118e5a3b")
    assert "login" not in amdx.MESH_TEXT_CELL_LAUNCH_REMOVED


def test_a_cell_the_registry_names_as_revoked_is_refused_before_any_mint(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _g1(reg, (200, {"cells": [_row("revoked")]}), (200, {"cells": []}))
    _mint_route(reg, (201, _reply()))
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == REMOVED
    assert _mints(reg) == []
    assert "login" not in str(e) + out_of(capsys)
    assert "proxy" not in reg.seen and "argv" not in reg.seen


def test_a_refused_key_of_a_cell_the_sign_ins_list_no_longer_has_is_refused_before_any_mint(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _g1(reg, AUTH_INVALID, (200, {"cells": [SIBLING]}))
    _mint_route(reg, AUTH_INVALID)
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == REMOVED
    assert _mints(reg) == []
    assert "login" not in str(e) + out_of(capsys)


def test_the_mints_instance_revoked_answer_gets_the_removed_text(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _g1(reg, (200, {"cells": [_row("active")]}), (200, {"cells": [_row("active")]}))   # the local view: still active
    _mint_route(reg, (403, {"error": {"code": "instance_revoked", "message": "This cell was removed."}}))
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == REMOVED
    assert len(_mints(reg)) == 1
    assert "login" not in str(e) + out_of(capsys)


def test_the_mints_auth_invalid_for_a_cell_the_registry_no_longer_has_gets_the_removed_text(run, tmp_path, capsys):
    """The issue's own case: the mint answers 401 auth_invalid "Sign in again ..." for a revoked cell."""
    reg = run
    _store_cell()
    _g1(reg, (503, {"error": {"code": "unavailable", "message": "later"}}), (200, {"cells": [SIBLING]}))
    _mint_route(reg, AUTH_INVALID)
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == REMOVED
    assert len(_mints(reg)) == 1
    out = out_of(capsys)
    assert "login" not in str(e) + out and "session has expired" not in out


def test_a_genuinely_ended_key_or_sign_in_keeps_the_old_text_and_its_sign_in_hint(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _g1(reg, (200, {"cells": [_row("active")]}), (200, {"cells": [_row("active")]}))
    _mint_route(reg, AUTH_INVALID)
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == ("a4sx: the cell «reviewer» didn't start; try again, or check the cell with `a4sx mesh cells`"
                      + LOCAL_HINT)
    assert len(_mints(reg)) == 1
    assert ("a4sx: getting the cell's model access failed: auth_invalid: Sign in again, or check the agent's key. — "
            "your a4sx session has expired or is no longer valid: run `a4sx login` (or refresh A4SX_SESSION)"
            ) in out_of(capsys)


def test_no_sign_in_and_no_verdict_keeps_the_old_text(run, tmp_path, capsys, monkeypatch):
    reg = run
    _store_cell()
    monkeypatch.setattr(amdx, "_have_token", lambda: False)
    _g1(reg, AUTH_INVALID, (200, {"cells": []}))
    _mint_route(reg, AUTH_INVALID)
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e).startswith("a4sx: the cell «reviewer» didn't start; try again")
    assert len(_mints(reg)) == 1


OLD = "a4sx: the cell «reviewer» didn't start; try again, or check the cell with `a4sx mesh cells`" + LOCAL_HINT


# ---- review S3, S4, N4: no false "removed" -----------------------------------------------------------------------
def test_a_sign_in_of_another_account_is_no_verdict(run, tmp_path, capsys):
    """Its complete list has no row of the cell's mesh (another account, or a key pinned elsewhere): unknown."""
    reg = run
    _store_cell()
    other = {"instance_id": "ins_" + "9" * 32, "name": "x", "mesh_id": "msh_" + "9" * 32, "status": "active"}
    _g1(reg, AUTH_INVALID, (200, {"cells": [other]}))
    _mint_route(reg, AUTH_INVALID)
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == OLD and len(_mints(reg)) == 1


def test_a_sign_in_at_another_server_is_no_verdict(run, tmp_path, monkeypatch):
    reg = run
    _store_cell()
    _g1(reg, AUTH_INVALID, (200, {"cells": [SIBLING]}))
    _mint_route(reg, AUTH_INVALID)
    monkeypatch.setattr(amdx, "_mesh_key_base", lambda p, _b=reg.base: _b)   # the cell's own server
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda *a, **k: "elsewhere.example")
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == OLD and len(_mints(reg)) == 1
    assert not [c for c in reg.calls if c.path == G1 and c.auth == f"Bearer {SESSION}"]


def test_an_incomplete_g1_answer_is_no_verdict(run, tmp_path):
    reg = run
    _store_cell()
    _g1(reg, AUTH_INVALID, (200, {"machines": []}))
    _mint_route(reg, AUTH_INVALID)
    assert str(_launch(_cell_ns(tmp_path, reg))) == OLD and len(_mints(reg)) == 1


def test_a_standalone_cell_never_gets_the_mesh_text():
    assert amdx._cell_removed_by_registry("/nowhere.key", IID, None) is False
    assert amdx._cell_signin_says_removed({"key": "/nowhere.key", "instance_id": IID, "mesh_id": None}) is False


def test_a_standalone_cells_mint_refusal_keeps_the_old_path(monkeypatch, capsys):
    """review N4: instance_revoked for a cell with no mesh: the old text, never "no longer in its mesh"."""
    monkeypatch.setattr(amdx, "_mesh_read_small", lambda *a, **k: "ge_read_x")
    monkeypatch.setattr(amdx, "_mesh_key_base", lambda p: "127.0.0.1:9")
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (403, {"error": {"code": "instance_revoked", "message": "gone"}}))
    with pytest.raises(SystemExit) as e:
        amdx._cell_model_access({"name": "loner", "key": "/k/loner.key", "mesh_id": None, "instance_id": IID})
    assert "no longer in its mesh" not in str(e.value) and "didn't start; try again" in str(e.value)


@pytest.mark.parametrize("code, known", [("launch_profile_changed", True), ("launch_profile_held", True), ("something_newer", False)])
def test_a_launch_profile_that_changed_before_the_first_start_stops_the_launch(monkeypatch, capsys, code, known):
    """mesh-registry v0.12 §20.20: one sentence, and nothing starts. A removed cell comes with the two commands, and is no longer
    said to hold a place. `known` False: as a CLI that doesn't know the code, which prints the server's sentence."""
    said = amdx.MESH_TEXT_CELL_PROFILE_HELD
    want = amdx.MESH_TEXT_CELL_PROFILE_CHANGED.format(
        forget="a4sx mesh cell forget new", new="a4sx launch --new-cell --mesh-reduced-isolation") if code.endswith("changed") else said
    monkeypatch.setattr(amdx, "PROG", "a4sx")
    amdx._CLAIMED_NOT_STARTED[0] = {"name": "new", "mesh": "m", "cmd": "c"}
    monkeypatch.setattr(amdx, "_mesh_read_small", lambda *a, **k: "ge_read_x")
    monkeypatch.setattr(amdx, "_mesh_key_base", lambda p: "127.0.0.1:9")
    monkeypatch.setattr(amdx, "_cell_signin_says_removed", lambda *a, **k: False)
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (403, {"error": {"code": code, "message": said}}))
    with pytest.raises(SystemExit) as e:
        amdx._cell_model_access({"name": "new", "key": "/k/new.key", "mesh_id": MESH, "instance_id": IID},
                                "a4sx launch --cell new --local-login --mesh-reduced-isolation")
    assert (amdx._claimed_not_started_line() is None) == code.endswith("changed")
    if known:
        assert str(e.value) == f"a4sx: {want}" and capsys.readouterr().err == ""
    else:
        assert "didn't start" in str(e.value) and said in capsys.readouterr().err


def test_deploy_keeps_its_old_mint_failure(monkeypatch):
    """review N1: deploy's driver never gets launch's text (removed_text=False)."""
    monkeypatch.setattr(amdx, "_mesh_read_small", lambda *a, **k: "ge_read_x")
    monkeypatch.setattr(amdx, "_mesh_key_base", lambda p: "127.0.0.1:9")
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (403, {"error": {"code": "instance_revoked", "message": "gone"}}))
    with pytest.raises(SystemExit) as e:
        amdx._cell_model_access({"name": "dep", "key": "/k/dep.key", "mesh_id": MESH}, removed_text=False)
    assert "no longer in its mesh" not in str(e.value)
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (403, {"error": {"code": "launch_profile_changed", "message": "Changed."}}))
    with pytest.raises(SystemExit) as e:
        amdx._cell_model_access({"name": "dep", "key": "/k/dep.key"}, removed_text=False)
    assert str(e.value) == f"{amdx.PROG}: the cell «dep» didn't start: Changed."
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8")
    assert '"key": cell.get("key") or ""}, removed_text=False)' in src


def test_a_registry_5xx_before_the_mint_still_mints(run, tmp_path):
    reg = run
    _store_cell()
    _g1(reg, (502, {"error": {"code": "bad_gateway", "message": "x"}}), (502, {}))
    _mint_route(reg, (201, _reply()))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0 and len(_mints(reg)) == 1


def test_a_registry_offline_before_the_mint_is_no_verdict(monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_cell_base_check", lambda p: "127.0.0.1:9")
    monkeypatch.setattr(amdx, "_mesh_read_small", lambda *a, **k: "ge_read_x")
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (0, None))
    assert amdx._cell_removed_by_registry("/k/reviewer.key", IID, MESH) is False


def _pause(s):   # the fixture makes time.sleep 1 ms, process-wide
    threading.Event().wait(s)


def test_a_slow_registry_before_the_mint_stays_within_its_deadline_and_still_mints(run, tmp_path):
    """review S1: both calls share CELL_REMOVED_CHECK_S; a timeout is no answer and the launch mints."""
    reg = run
    _store_cell()
    at: dict = {}

    def g1(req):
        if req.auth == f"Bearer {CELL_KEY}":
            _pause(3.0)
            return AUTH_INVALID
        _pause(4.0)   # past what is left of the deadline
        return 200, {"cells": [SIBLING]}
    reg.on("GET", G1, g1)

    def mint(req):
        at.setdefault("mint", time.monotonic())
        return 201, _reply()
    reg.on("POST", amdx.MESH_CELL_ROUTER_TOKEN, mint)
    t0 = time.monotonic()
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert at["mint"] - t0 < amdx.CELL_REMOVED_CHECK_S + 1.5


@pytest.mark.parametrize("status, state", [("revoked", "revoked"), ("active", "active"), ("odd", "unknown")])
def test_mesh_cells_json_maps_a_listed_revoked_row_to_revoked(run, status, state):
    """Parity: launch and attach read a listed revoked row as removed; `mesh cells --json` says `revoked`."""
    reg = run
    _store_cell()
    lst = amdx._mesh_cells_list(write=False)
    srv = {"base": reg.base, "rows": {IID: {**_row(status)}}, "complete": True, "standalone": False,
           "policies": {}, "acl": {}}
    doc = amdx._mesh_cells_doc(lst, srv, [])
    assert [c["registry"]["state"] for c in doc["cells"]] == [state]


# ---- review S2 (2nd): the removed cell was the person's only one in its mesh ----------------------------------------
def test_the_only_cell_of_a_mesh_the_person_is_a_member_of_is_removed(run, tmp_path, capsys):
    """The issue's own case: 401 auth_invalid, the sign-in's list has no row of that mesh, and the sign-in's member
    read says it is an active member: removed."""
    reg = run
    _store_cell()
    _g1(reg, AUTH_INVALID, (200, {"cells": []}))
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring", "role": "owner",
                                           "my_member_id": "mem_1"}))
    _mint_route(reg, AUTH_INVALID)
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == REMOVED and _mints(reg) == []
    assert "login" not in str(e) + out_of(capsys)


@pytest.mark.parametrize("card", [(200, {"mesh_id": MESH, "name": "review-ring", "join": "request"}),
                                  (404, {"error": {"code": "mesh_not_found", "message": "no"}})])
def test_no_membership_of_the_mesh_is_no_verdict(run, tmp_path, card):
    reg = run
    _store_cell()
    _g1(reg, AUTH_INVALID, (200, {"cells": []}))
    reg.on("GET", f"/meshes/{MESH}", card)
    _mint_route(reg, AUTH_INVALID)
    assert str(_launch(_cell_ns(tmp_path, reg))) == OLD and len(_mints(reg)) == 1
