"""CLI 0.21.5: a mesh call that answers the unknown-route 404 because the sign-in expired says so.

The mesh beta gate (specs/mesh-registry/v0.3 §22) answers a caller it can't identify — an
expired or revoked `ge_sess_` too — with the unknown-route 404 before any credential is read. So on that 404 the
CLI asks `GET /accounts/me` with the same sign-in: a 401 there means the sign-in ended, and the message says to
sign in again instead of "doesn't offer this yet" / "Meshes aren't switched on".
"""
from __future__ import annotations

import pytest

from tests.test_cli_mesh_registry import MESH, SESSION, amdx, ns, out_of, reg  # noqa: F401

MISSING = (404, {"error": {"code": "not_found", "message": "No such route"}})
ENDED = (401, {"error": {"code": "not_logged_in", "message": "No active session"}})
MESHES_ON = (401, {"error": {"code": "auth_required", "message": "Sign in"}})


def _list():
    return amdx.cmd_mesh_list_registry(ns(query=None, protocol=None, protocol_version=None, workspace=None,
                                          mine=False, joinable=False))


def _cmds():
    yield "list", _list
    yield "show", lambda: amdx.cmd_mesh_show(ns(mesh=MESH))
    yield "members", lambda: amdx.cmd_mesh_members(ns(mesh=MESH, status=None))
    yield "peers", lambda: amdx.cmd_mesh_peers(ns(mesh=MESH, island=None, registry=None))


@pytest.mark.parametrize("name,run", list(_cmds()))
def test_an_expired_sign_in_behind_a_mesh_404_says_sign_in_again(reg, capsys, name, run):
    reg.on("GET", "/accounts/me", ENDED)
    assert run() == 1
    out = out_of(capsys)
    assert (f"your a4sx sign-in at {reg.base} has expired or is no longer valid (mesh routes answer HTTP 404 to a "
            "caller the server can't identify). Run `a4sx login` (or set a fresh A4SX_SESSION), then try again; "
            "nothing was changed.") in out
    assert "doesn't offer this yet" not in out and "aren't switched on" not in out
    probe = [c for c in reg.calls if c.path == "/accounts/me"]
    assert probe and probe[-1].auth == f"Bearer {SESSION}"     # the same sign-in the mesh call sent


def test_a_stored_sign_in_names_only_a4sx_login(reg, monkeypatch, capsys):
    import pathlib
    monkeypatch.delenv("A4SX_SESSION")
    pathlib.Path(amdx.CFG_DIR).mkdir(parents=True, exist_ok=True)
    pathlib.Path(amdx.SESSION_FILE).write_text(SESSION)
    amdx._save_lib({"base": reg.base})
    reg.on("GET", "/accounts/me", ENDED)
    assert _list() == 1
    out = out_of(capsys)
    assert "Run `a4sx login`, then try again; nothing was changed." in out and "A4SX_SESSION" not in out


def test_a_valid_sign_in_keeps_the_route_missing_message(reg, capsys):
    reg.on("GET", "/accounts/me", (200, {"user": {"user_id": "usr_1"}}))
    reg.on("GET", "/meshes", MESHES_ON)                            # the no-credential probe: meshes are on
    assert _list() == 1
    out = out_of(capsys)
    assert f"{reg.base} doesn't offer this yet (HTTP 404); it may need a newer server." in out
    assert "sign-in" not in out


def test_a_valid_sign_in_on_a_server_with_meshes_off_keeps_saying_so(reg, capsys):
    reg.on("GET", "/accounts/me", (200, {"user": {"user_id": "usr_1"}}))
    assert _list() == 1                                           # GET /meshes with no credential: 404 too
    out = out_of(capsys)
    assert f"Meshes aren't switched on at {reg.base}." in out and "sign-in" not in out


def test_a_mesh_answer_of_its_own_is_never_probed(reg, capsys):
    reg.on("GET", r"/meshes/msh_.*", (404, {"error": {"code": "mesh_not_found", "message": "No such mesh"}}))
    reg.on("GET", "/accounts/me", ENDED)
    assert amdx.cmd_mesh_show(ns(mesh=MESH)) == 1
    assert "mesh_not_found" in out_of(capsys)
    assert "/accounts/me" not in reg.paths()
