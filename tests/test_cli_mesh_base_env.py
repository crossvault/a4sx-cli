"""CLI 0.19.1: mesh, cell and claim commands honour A4SX_BASE / AGENT_MDX_BASE (and `mesh pair --base`) the way
`login` does: --base > env > the stored sign-in's server (amdx.json) > the apex.

Before, `_mesh_reg_base()` returned amdx.json's base whenever the file existed, so
`A4SX_BASE=<staging> a4sx launch --cell` claimed on production. Now the env var wins, and no credential goes to a
server other than the one that issued it: the stored sign-in only to amdx.json's base (else a clear refusal), a mesh
pairing key or pinned key only to its sidecar's base, an old cell key only to its own base.
"""
from __future__ import annotations

import json
import pathlib
import types

import pytest

from tests.test_cli_mesh_registry import MESH, PINNED_KEY, amdx, host, la, ns, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import (_empty_xdg, _launch, _no_argv_codes, _store_cell,  # noqa: F401
                                            launcher)
from tests.test_cli_mesh_cell_claim import (AUTO, IID, KEY, SECRET, _approved, _claim_server, _host_name,  # noqa: F401
                                            _launch_ns)

STORED = "ge_sess_" + "p" * 40          # the sign-in saved by `login` on PROD
PROD = "prod.example"                   # the server that issued it (amdx.json)


@pytest.fixture
def wire(monkeypatch, reg):
    """Every request (host, path, token, headers). Requests to any host but the fake registry never leave."""
    calls = []
    real = amdx._http

    def rec(method, host, path, token=None, body=None, **kw):
        calls.append({"host": host, "path": path, "token": token, "headers": dict(kw.get("headers") or {})})
        if host != reg.base:
            return 0, None
        return real(method, host, path, token=token, body=body, **kw)
    monkeypatch.setattr(amdx, "_http", rec)
    return calls


def _signed_in_on(base: str, monkeypatch):
    """A `login` on `base`: the session file and amdx.json, and no session in the environment."""
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)
    pathlib.Path(amdx.CFG_DIR).mkdir(parents=True, exist_ok=True)
    pathlib.Path(amdx.SESSION_FILE).write_text(STORED)
    amdx._save_lib({"base": base})


def _sent(wire, token):
    return [c for c in wire if c["token"] == token or token in json.dumps(c["headers"])]


# ---- where the calls go -------------------------------------------------------------------------------------------
def test_the_order_is_flag_then_env_then_stored_then_the_apex(reg, monkeypatch):
    _signed_in_on(PROD, monkeypatch)
    assert amdx._mesh_reg_base() == reg.base                       # A4SX_BASE (the fixture) beats amdx.json
    monkeypatch.setattr(amdx, "_MESH_BASE_ARG", "flag.example")
    assert amdx._mesh_reg_base() == "flag.example"                 # a command's --base beats both
    monkeypatch.setattr(amdx, "_MESH_BASE_ARG", None)
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)
    monkeypatch.setenv("AGENT_MDX_BASE", "https://alias.example/")
    assert amdx._mesh_reg_base() == "alias.example"                # the alias, normalised
    monkeypatch.delenv("AGENT_MDX_BASE")
    assert amdx._mesh_reg_base() == PROD                           # no env: the stored sign-in's server
    pathlib.Path(amdx.LIB_FILE).unlink()
    assert amdx._mesh_reg_base() == amdx.DEFAULT_BASE              # nothing at all: the apex


def test_env_base_and_a_stored_sign_in_elsewhere_the_claim_start_goes_to_the_env_base(launcher, tmp_path, wire,
                                                                                         monkeypatch):
    reg = launcher
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)   # tier (a): a saved sign-in doesn't stop the claim (0.19.2)
    _signed_in_on(PROD, monkeypatch)
    _claim_server(reg, (200, _approved()))
    _launch(_launch_ns(tmp_path, cell=AUTO))
    claim = [c for c in wire if c["path"].startswith("/meshes/cells/claim")]
    assert claim and claim[0]["path"] == "/meshes/cells/claim" and claim[0]["token"] is None
    assert {c["host"] for c in claim} == {reg.base}               # start AND poll: the env base, never PROD
    assert not [c for c in wire if c["host"] == PROD and c["path"].startswith("/meshes")]
    assert not [c for c in _sent(wire, STORED) if c["path"].startswith("/meshes")]   # the claim needs no credential
    assert {c["host"] for c in _sent(wire, STORED)} <= {PROD}       # the sign-in goes only where it was issued
    meta = json.loads(pathlib.Path(amdx._mesh_cell_key_path(MESH, "work-station")).with_suffix(".json").read_text())
    assert meta["base"] == reg.base                                # the cell's own calls: the claim's server


def test_without_the_env_var_the_claim_goes_to_the_stored_server_as_before(launcher, tmp_path, wire, monkeypatch):
    reg = launcher
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)   # tier (a): a saved sign-in doesn't stop the claim (0.19.2)
    _signed_in_on(reg.base, monkeypatch)
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)
    _claim_server(reg, (200, _approved()))
    _launch(_launch_ns(tmp_path, cell=AUTO))
    assert {c["host"] for c in wire if c["path"].startswith("/meshes/cells/claim")} == {reg.base}


# ---- the stored sign-in goes only to the server that issued it ----------------------------------------------------
def test_a_sign_in_from_another_server_is_refused_and_never_sent(reg, wire, monkeypatch):
    _signed_in_on(PROD, monkeypatch)
    want = (f"a4sx: You're signed in to {PROD}, not {reg.base}. "
            f"Run `a4sx login --base {reg.base}` first.")
    with pytest.raises(SystemExit) as e:
        amdx._mesh_call(ns(), "GET", "/meshes", "mesh list")
    assert str(e.value) == want
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_create(ns(mesh=MESH, name="reviewer", ttl=10))
    assert str(e.value) == want
    with pytest.raises(SystemExit) as e:
        amdx._mesh_wait_intent(reg.base, "cfi_" + "c" * 32, timeout_s=1)
    assert str(e.value) == want
    with pytest.raises(SystemExit) as e:
        amdx._mesh_registry_sessions(MESH)
    assert str(e.value) == want
    assert wire == [] and reg.calls == []                          # nothing was sent anywhere


def test_mesh_pair_a4sx_base_env_points_the_name_lookup_there_and_refuses_the_other_servers_sign_in(
    reg, wire, monkeypatch
):
    _signed_in_on(reg.base, monkeypatch)                           # signed in on the fake; A4SX_BASE names another
    monkeypatch.setenv("A4SX_BASE", "https://flag.example")
    a = types.SimpleNamespace(pinned="review-ring", tier=None, rotate=False,
                              no_browser=True, code=None)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_pair(a)
    assert str(e.value) == (f"a4sx: You're signed in to {reg.base}, not flag.example. "
                            "Run `a4sx login --base flag.example` first.")
    assert wire == []


def test_the_stored_sign_in_is_used_where_it_was_issued(reg, wire, monkeypatch):
    _signed_in_on(reg.base, monkeypatch)
    reg.on("GET", r"/meshes\?.*", (200, {"meshes": []}))
    st, _r, rc = amdx._mesh_call(ns(), "GET", "/meshes?limit=1", "mesh list")
    assert rc is None and reg.calls[-1].auth == f"Bearer {STORED}"
    assert {c["host"] for c in wire} == {reg.base}


def test_a_session_in_the_environment_is_used_as_given(reg, wire, monkeypatch):
    _signed_in_on(PROD, monkeypatch)
    monkeypatch.setenv("A4SX_SESSION", "ge_sess_" + "e" * 40)
    reg.on("GET", r"/meshes\?.*", (200, {"meshes": []}))
    assert amdx._mesh_call(ns(), "GET", "/meshes?limit=1", "mesh list")[2] is None
    assert reg.calls[-1].auth == "Bearer ge_sess_" + "e" * 40 and not _sent(wire, STORED)


def test_a_sign_in_without_amdx_json_counts_as_the_apex(reg, wire, monkeypatch):
    _signed_in_on(PROD, monkeypatch)
    pathlib.Path(amdx.LIB_FILE).unlink()
    with pytest.raises(SystemExit) as e:
        amdx._mesh_call(ns(), "GET", "/meshes", "mesh list")
    assert f"You're signed in to {amdx.DEFAULT_BASE}, not {reg.base}." in str(e.value)
    assert wire == []


# ---- mesh keys go only to the server that issued them -------------------------------------------------------------
def _store_pinned_for(base: str):
    p = pathlib.Path(amdx._mesh_pairing_key_path("reduced", MESH))
    amdx._mesh_store_key(str(p), PINNED_KEY, {"v": 1, "scopes": ["mesh:join"], "meshes": [MESH],
                                              "mesh_name": "review-ring", "base": base}, amdx._state_home())
    return p


def test_a_pinned_key_from_another_server_is_not_handed_to_this_ones_registry(host, wire, monkeypatch):
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)           # signed out, as reduced isolation runs
    _store_pinned_for(PROD)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._mesh_preflight(la(mesh_reduced_isolation=True), None)
    assert str(e.value) == (f"this host's key pinned to {MESH} belongs to {PROD}, but this a4sx now talks to "
                            f"{host.base}, so the key was not sent anywhere. Switch back (A4SX_BASE), or replace the "
                            f"key with one from {host.base}: `a4sx mesh pair --pinned {MESH} --rotate`.")
    with pytest.raises(SystemExit) as e:                           # the roster through the pinned key
        amdx._mesh_registry_sessions(MESH)
    assert "so the key was not sent anywhere" in str(e.value)
    assert wire == [] and host.calls == []


def test_a_pinned_key_of_this_server_is_used(host):
    _store_pinned_for(host.base)
    sel = amdx._mesh_preflight(la(mesh_reduced_isolation=True), None)
    assert sel["tier"] == "reduced" and sel["registry"] == f"http://{host.base}"


def test_a_pairing_key_from_another_server_is_not_handed_to_this_ones_registry(host, monkeypatch):
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)           # tier (a)
    p = pathlib.Path(amdx._mesh_pairing_key_path("sandbox"))
    amdx._mesh_store_key(str(p), PINNED_KEY, {"v": 1, "scopes": ["mesh:join"], "binding": "pairing", "base": PROD},
                         amdx._state_home())
    with pytest.raises(amdx.ConfigError) as e:
        amdx._mesh_preflight(la(), None)
    assert "this host's mesh pairing key belongs to prod.example" in str(e.value)
    assert "`a4sx mesh pair --rotate`" in str(e.value)


def test_rotating_revokes_the_old_key_where_it_was_issued(reg, wire, monkeypatch):
    _store_pinned_for(PROD)
    new = "ge_read_" + "n" * 52
    monkeypatch.setattr(amdx, "_mesh_code_redeem", lambda base, mid, code, label: {
        "token": new, "token_type": "library", "scopes": ["mesh:join"], "meshes": [MESH], "token_id": "lib_1"})
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring"}))
    amdx._mesh_pair(reg.base, "reduced", MESH, True, True, code="x")
    old = _sent(wire, PINNED_KEY)
    assert [(c["host"], c["path"]) for c in old] == [(PROD, "/library/keys/self/revoke")]
    assert all(c["host"] == reg.base for c in _sent(wire, new))


# ---- a bare --cell picks among this server's cells only -----------------------------------------------------------
def test_a_bare_cell_with_only_another_servers_cell_lists_it_and_claims_nothing(launcher, tmp_path, wire, capsys):
    """0.19.2: before, this claimed a new cell here (with meshes off: a raw method_not_allowed)."""
    reg = launcher
    p = _store_cell("alpha", iid="ins_" + "8" * 32)
    meta = json.loads(p.with_suffix(".json").read_text())
    amdx._ipc_write_private(str(p.with_suffix(".json")), json.dumps({**meta, "base": PROD}))
    amdx.cmd_mesh_cell_default(ns(name="alpha", mesh=None))
    _claim_server(reg, (200, _approved()))
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    assert e.code not in (0, None)
    msg = str(e)
    assert (f"no cell for {reg.base} is stored on this host, so nothing was started or claimed. The one cell stored "
            "here is for another server:") in msg
    assert f"«alpha»  mesh «review-ring»  on {PROD}" in msg
    assert f"A4SX_BASE=https://{PROD} a4sx launch --cell alpha" in msg
    assert f"`a4sx launch --new-cell` claims a new cell on {reg.base} instead." in msg
    assert wire == []                                                              # nothing sent anywhere
    assert amdx._mesh_cells_list(write=False)["default"] == "ins_" + "8" * 32   # the default stays as set


def test_a_bare_cell_starts_the_only_cell_of_this_server(launcher, tmp_path, wire, capsys, monkeypatch):
    reg = launcher
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)    # tier (a): other cells' keys don't block (tier (c) does)
    p = _store_cell("alpha", iid="ins_" + "8" * 32)
    meta = json.loads(p.with_suffix(".json").read_text())
    amdx._ipc_write_private(str(p.with_suffix(".json")), json.dumps({**meta, "base": PROD}))
    q = _store_cell("beta", iid="ins_" + "9" * 32)
    meta = json.loads(q.with_suffix(".json").read_text())
    amdx._ipc_write_private(str(q.with_suffix(".json")), json.dumps({**meta, "base": reg.base}))
    assert str(_launch(_launch_ns(tmp_path, cell=AUTO))) == "stop-at-ipc-preflight"
    assert f"«beta» is the only cell for {reg.base} stored on this host, so it starts." in out_of(capsys)
    assert reg.seen["a"].agent_as == "beta"
    assert not [c for c in wire if c["path"].startswith("/meshes/cells/claim")]


# ---- login is unchanged -------------------------------------------------------------------------------------------
def test_login_still_signs_in_to_flag_then_env_then_the_apex(reg, monkeypatch):
    _signed_in_on(PROD, monkeypatch)                               # a stored amdx.json never decides login's server
    monkeypatch.setattr(amdx, "_MESH_BASE_ARG", "flag.example")    # nor does a mesh command's --base
    assert amdx._login_base(types.SimpleNamespace(base="cli.example")) == "cli.example"
    assert amdx._login_base(types.SimpleNamespace(base=None)) == reg.base
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)
    assert amdx._login_base(types.SimpleNamespace(base=None)) == amdx.DEFAULT_BASE


def test_library_commands_keep_the_stored_base(reg, monkeypatch):
    _signed_in_on(PROD, monkeypatch)
    assert amdx._load_lib()["base"] == PROD                        # unchanged: the library talks to its sign-in's server
