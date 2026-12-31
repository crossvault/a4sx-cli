"""Claim and store paths keep a stored cell key unless the registry definitely says it is gone
(Python port of PR #3445 / #2954 for `_cell_attach_store`, `_mesh_cell_claim`, and `_mesh_cell_store_reply`).

GET /meshes/<mesh> asked with the stored key (only at the server that issued it):
- 200 -> live (kept; "already holds the key" refusal, with a checked revoke of the new key).
- 401, 404 mesh_not_found, 403 mesh_inactive, 403 cell_moved -> definitely gone (replaced by the new key).
  An empty file, symlink, directory, or other non-regular file also counts as gone and is never sent.
- Anything else (409, 403 member_inactive, other 403/404, 429, 5xx, 0/no answer, network error/timeout,
  unreadable key file, denied lstat) -> unknown: stored key stays, new key is revoked (checked), and the
  approved UNCHECKED / UNCHECKED_CLAIM / UNCHECKED_NOT_REVOKED / UNCHECKED_MOVED text says what happened.
"""
from __future__ import annotations

import inspect
import os
import pathlib

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, ns, reg  # noqa: F401
from tests.test_cli_mesh_cell_claim import KEY, _approved, _claim_server, _host_name  # noqa: F401
from tests.test_cli_0192_cell_messages import OLD_KEY, STAGING, _card_by_key, _old_cell_key, wire  # noqa: F401

NAME = "work-station"
REVOKE = "/meshes/cells/self/revoke"


def _err(st, code):
    return st, {"error": {"code": code, "message": "x"}}


def _run_claim_path(path_kind, reg, reply=None):
    if path_kind == "attach":
        return amdx._cell_attach_store(reg.base, _approved() if reply is None else reply)
    assert path_kind == "claim"
    return amdx._mesh_cell_claim(ns(yes=True, agent_as=None, no_browser=True), reg.base, "--new-cell")


def _setup(reg, old_answer, base=None, reply=None):
    p = _old_cell_key(name=NAME, base=base or reg.base)
    _claim_server(reg, (200, _approved() if reply is None else reply))
    reg.on("GET", f"/meshes/{MESH}", _card_by_key(old_answer))
    return p


def _revoked(wire):
    return [c["token"] for c in wire if c["path"] in (REVOKE, "/library/keys/self/revoke")]


def _unchecked_text(why):
    return amdx.MESH_TEXT_CELL_KEY_UNCHECKED_CLAIM.format(name=NAME, mesh=MESH, prog=amdx.PROG, why=why)


def _kept_not_revoked(reg, where):
    url = f"{amdx._scheme_for(reg.base)}://{reg.base}{amdx.MESH_CONSOLE_CELLS}"
    return f"{amdx.PROG}: " + amdx.MESH_TEXT_CELL_KEY_KEPT_NOT_REVOKED.format(
        name=NAME, where=where, prog=amdx.PROG, url=url)


def _standalone_old():
    p = pathlib.Path(amdx._mesh_standalone_key_path(NAME))
    amdx._mesh_store_key(str(p), OLD_KEY, {"v": 1, "scopes": ["mesh:join"], "meshes": [], "cells": ["ins_" + "4" * 32],
                                           "name": NAME, "instance_id": "ins_" + "4" * 32, "standalone": True},
                         amdx._state_home())
    return p


# ---- 1. No pre-existing key -> normal claim -----------------------------------------------------------------------
@pytest.mark.parametrize("path_kind", ["attach", "claim"])
def test_no_existing_key_stores_normally(reg, wire, path_kind):
    _claim_server(reg, (200, _approved()))
    entry = _run_claim_path(path_kind, reg)
    p = pathlib.Path(amdx._mesh_cell_key_path(MESH, NAME))
    assert entry["path"] == str(p)
    assert p.read_text(encoding="utf-8").strip() == KEY
    assert _revoked(wire) == []
    assert not [c for c in wire if c["token"] == OLD_KEY]


# ---- 2. Live stored key (200) -> kept, new key revoked (confirmed & unconfirmed) ----------------------------------
@pytest.mark.parametrize("path_kind", ["attach", "claim"])
def test_a_live_stored_key_is_kept_and_the_new_one_revoked(reg, wire, path_kind):
    p = _setup(reg, (200, {"mesh_id": MESH, "name": "review-ring"}))
    with pytest.raises(SystemExit) as e:
        _run_claim_path(path_kind, reg)
    assert f"this host already holds the key of a cell «{NAME}» ({MESH})" in str(e.value)
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    assert _revoked(wire) == [KEY]


@pytest.mark.parametrize("path_kind", ["attach", "claim"])
def test_a_live_keep_with_an_unconfirmed_revoke_says_so_and_never_revoked(reg, wire, path_kind):
    p = _setup(reg, (200, {"mesh_id": MESH, "name": "review-ring"}))
    reg.on("POST", REVOKE, _err(500, "internal"))
    with pytest.raises(SystemExit) as e:
        _run_claim_path(path_kind, reg)
    assert str(e.value) == _kept_not_revoked(reg, MESH)
    assert "The new cell's key was revoked" not in str(e.value)
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    assert _revoked(wire) == [KEY]


@pytest.mark.parametrize("path_kind", ["attach", "claim"])
@pytest.mark.parametrize("revoke,confirmed", [((200, {"status": "revoked"}), True), (_err(500, "internal"), False)],
                         ids=["revoked", "not-revoked"])
def test_a_standalone_keep_checks_the_revoke(reg, wire, path_kind, revoke, confirmed):
    p = _standalone_old()
    reply = _approved(mesh=None)
    _claim_server(reg, (200, reply))
    reg.on("POST", REVOKE, revoke)
    with pytest.raises(SystemExit) as e:
        _run_claim_path(path_kind, reg, reply=reply)
    if confirmed:
        assert f"«{NAME}» (standalone). The new cell's key was revoked" in str(e.value)
    else:
        assert str(e.value) == _kept_not_revoked(reg, "standalone")
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    assert _revoked(wire) == [KEY]


# ---- 3. Definitely gone -> stored key replaced, new key not revoked -----------------------------------------------
@pytest.mark.parametrize("path_kind", ["attach", "claim"])
@pytest.mark.parametrize("answer", [_err(401, "auth_invalid"), _err(404, "mesh_not_found"),
                                    _err(403, "mesh_inactive"), _err(403, "cell_moved")],
                         ids=["401", "404-mesh_not_found", "403-mesh_inactive", "403-cell_moved"])
def test_a_stored_key_the_registry_says_is_gone_is_replaced(reg, wire, path_kind, answer):
    p = _setup(reg, answer)
    entry = _run_claim_path(path_kind, reg)
    assert entry["path"] == str(p) and p.read_text(encoding="utf-8").strip() == KEY
    assert _revoked(wire) == []


# ---- 4. Unknown / transient / ambiguous -> stored key preserved, new key revoked ----------------------------------
UNKNOWN = [_err(409, "merge_pending"), _err(403, "member_inactive"), _err(403, "forbidden"), _err(404, "not_found"),
           _err(429, "rate_limited"), _err(500, "internal"), _err(502, "bad_gateway"), _err(503, "unavailable")]
UNKNOWN_IDS = ["409", "403-member_inactive", "403-other", "404-other", "429", "500", "502", "503"]


@pytest.mark.parametrize("path_kind", ["attach", "claim"])
@pytest.mark.parametrize("answer", UNKNOWN, ids=UNKNOWN_IDS)
def test_an_unclear_answer_keeps_the_stored_key_revokes_the_new_one_and_names_unpair(reg, wire, path_kind, answer):
    p = _setup(reg, answer)
    with pytest.raises(SystemExit) as e:
        _run_claim_path(path_kind, reg)
    why = f"{amdx._deploy_host(reg.base)} answered HTTP {answer[0]}"
    assert str(e.value) == f"{amdx.PROG}: " + _unchecked_text(why)
    assert f"`{amdx.PROG} mesh unpair --cell {NAME} --mesh {MESH}`" in str(e.value)
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    assert _revoked(wire) == [KEY]


@pytest.mark.parametrize("path_kind", ["attach", "claim"])
def test_no_answer_where_the_stored_key_was_issued_keeps_it(reg, wire, path_kind):
    p = _setup(reg, (200, {}), base=STAGING)   # the wire fixture: STAGING never answers
    with pytest.raises(SystemExit) as e:
        _run_claim_path(path_kind, reg)
    assert str(e.value) == f"{amdx.PROG}: " + _unchecked_text(f"no answer from {amdx._deploy_host(STAGING)}")
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    assert _revoked(wire) == [KEY]
    assert [(c["host"], c["path"]) for c in wire if c["token"] == OLD_KEY] == [(STAGING, f"/meshes/{MESH}")]


@pytest.mark.parametrize("path_kind", ["attach", "claim"])
def test_a_network_error_or_timeout_from_the_registry_keeps_the_stored_key(reg, wire, monkeypatch, path_kind):
    p = _setup(reg, (200, {}))
    real = amdx._http

    def offline_for_old(method, host, path, token=None, **kw):
        if token == OLD_KEY:
            return 0, {"error": {"code": "network_error", "message": f"could not reach {host}: timed out"}}
        return real(method, host, path, token=token, **kw)
    monkeypatch.setattr(amdx, "_http", offline_for_old)
    with pytest.raises(SystemExit) as e:
        _run_claim_path(path_kind, reg)
    assert "no answer from" in str(e.value) and "couldn't check whether it is still in use" in str(e.value)
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    assert _revoked(wire) == [KEY]


@pytest.mark.parametrize("path_kind", ["attach", "claim"])
@pytest.mark.parametrize("answer", [_err(503, "unavailable"), _err(403, "member_inactive")], ids=["503", "403"])
def test_an_unconfirmed_revoke_of_the_new_key_is_said_and_never_called_revoked(reg, wire, path_kind, answer):
    p = _setup(reg, answer)
    reg.on("POST", REVOKE, _err(500, "internal"))
    with pytest.raises(SystemExit) as e:
        _run_claim_path(path_kind, reg)
    why = f"{amdx._deploy_host(reg.base)} answered HTTP {answer[0]}"
    url = f"{amdx._scheme_for(reg.base)}://{reg.base}{amdx.MESH_CONSOLE_CELLS}"
    assert str(e.value) == f"{amdx.PROG}: " + amdx.MESH_TEXT_CELL_KEY_UNCHECKED_NOT_REVOKED.format(
        name=NAME, mesh=MESH, why=why, url=url)
    assert "The new cell's key was revoked" not in str(e.value)
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    assert _revoked(wire) == [KEY]


@pytest.mark.parametrize("path_kind", ["attach", "claim"])
def test_nothing_new_is_stored_or_listed_when_the_stored_key_is_kept(reg, wire, path_kind):
    p = _setup(reg, _err(503, "unavailable"))
    before = sorted(str(x) for x in pathlib.Path(p).parent.rglob("*"))
    with pytest.raises(SystemExit):
        _run_claim_path(path_kind, reg)
    assert sorted(str(x) for x in pathlib.Path(p).parent.rglob("*")) == before
    assert all(c["instance_id"] != _approved()["instance_id"] for c in amdx._mesh_cells_list(write=False)["cells"])


# ---- 5. Empty / non-regular / unreadable stored key files ---------------------------------------------------------
def _replace_file(p, how):
    p.unlink()
    if how == "empty":
        p.write_text("", encoding="utf-8")
    elif how == "symlink":
        (p.parent / "elsewhere.key").write_text(OLD_KEY, encoding="utf-8")
        try:
            p.symlink_to(p.parent / "elsewhere.key")
        except OSError as exc:
            pytest.skip(f"symlink creation requires privilege on this host: {exc}")
    elif how == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("os.mkfifo is POSIX-only")
        os.mkfifo(p)
    elif how == "dir":
        p.mkdir()


@pytest.mark.parametrize("path_kind", ["attach", "claim"])
@pytest.mark.parametrize("how", ["empty", "symlink", "fifo"])
def test_an_empty_or_non_regular_stored_key_counts_as_gone_and_is_never_sent(reg, wire, path_kind, how):
    p = _setup(reg, (200, {"mesh_id": MESH, "name": "review-ring"}))
    _replace_file(p, how)
    entry = _run_claim_path(path_kind, reg)
    assert entry["path"] == str(p) and p.read_text(encoding="utf-8").strip() == KEY and not p.is_symlink()
    assert _revoked(wire) == []
    assert not [c for c in wire if c["token"] == OLD_KEY]
    if how == "symlink":
        assert (p.parent / "elsewhere.key").read_text(encoding="utf-8") == OLD_KEY   # the target is never touched


def test_a_directory_at_key_path_counts_as_gone_and_is_never_sent(reg, wire):
    p = _setup(reg, (200, {"mesh_id": MESH, "name": "review-ring"}))
    _replace_file(p, "dir")
    gone, why = amdx._mesh_stored_key_check(str(p), MESH)
    assert (gone, why) == (True, "")
    assert not [c for c in wire if c["token"] == OLD_KEY]


def _unreadable(monkeypatch, exc):
    real = amdx._mesh_read_small

    def read(path, *a, **kw):
        if path.endswith(f"{NAME}.key"):
            raise exc
        return real(path, *a, **kw)
    monkeypatch.setattr(amdx, "_mesh_read_small", read)


@pytest.mark.parametrize("path_kind", ["attach", "claim"])
@pytest.mark.parametrize("exc", [amdx.A4sxStateError("a4sx can't read its state file"),
                                 amdx.ConfigError("can't read"), PermissionError(13, "Permission denied"),
                                 OSError(5, "I/O error"), UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"),
                                 ValueError("file too large")],
                         ids=["A4sxStateError", "ConfigError", "PermissionError", "EIO", "undecodable", "too-large"])
@pytest.mark.parametrize("revoke,confirmed", [((200, {"status": "revoked"}), True), (_err(500, "internal"), False)],
                         ids=["revoked", "not-revoked"])
def test_a_stored_key_that_cant_be_read_is_kept_and_the_new_key_revoked_checked(
        reg, wire, monkeypatch, path_kind, exc, revoke, confirmed):
    p = _setup(reg, (200, {}))
    _unreadable(monkeypatch, exc)
    reg.on("POST", REVOKE, revoke)
    with pytest.raises(SystemExit) as e:
        _run_claim_path(path_kind, reg)
    why = amdx.MESH_TEXT_CELL_KEY_UNREADABLE_WHY
    if confirmed:
        assert str(e.value) == f"{amdx.PROG}: " + _unchecked_text(why)
    else:
        url = f"{amdx._scheme_for(reg.base)}://{reg.base}{amdx.MESH_CONSOLE_CELLS}"
        assert str(e.value) == f"{amdx.PROG}: " + amdx.MESH_TEXT_CELL_KEY_UNCHECKED_NOT_REVOKED.format(
            name=NAME, mesh=MESH, why=why, url=url)
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    assert _revoked(wire) == [KEY]
    assert not [c for c in wire if c["token"] == OLD_KEY]


@pytest.mark.parametrize("path_kind", ["attach", "claim"])
def test_a_stored_key_whose_lstat_is_denied_is_kept_too(reg, wire, monkeypatch, path_kind):
    p = _setup(reg, (200, {}))
    real = os.lstat

    def lstat(path, *a, **kw):
        if str(path) == str(p):
            raise PermissionError(13, "Permission denied")
        return real(path, *a, **kw)
    monkeypatch.setattr(amdx.os, "lstat", lstat)
    with pytest.raises(SystemExit) as e:
        _run_claim_path(path_kind, reg)
    assert amdx.MESH_TEXT_CELL_KEY_UNREADABLE_WHY in str(e.value)
    assert _revoked(wire) == [KEY]
    assert not [c for c in wire if c["token"] == OLD_KEY]


@pytest.mark.parametrize("path_kind", ["attach", "claim"])
def test_bad_sidecar_base_refuses_and_revokes_new_key(reg, wire, path_kind):
    p = _setup(reg, (200, {}), base="not a valid host\x00")
    with pytest.raises(SystemExit):
        _run_claim_path(path_kind, reg)
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    assert _revoked(wire) == [KEY]
    assert not [c for c in wire if c["token"] == OLD_KEY]


# ---- 6. Shared store (`_mesh_cell_store_reply` / redeem / start-here) ---------------------------------------------
def test_the_shared_store_keeps_a_stored_key_that_cant_be_read_too(reg, wire, monkeypatch):
    from tests.test_cli_mesh_cell_first import CELL_KEY, CODE, REDEEM, _redeem_ok
    p = _old_cell_key(base=reg.base)
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", _card_by_key((200, {})))
    reg.on("POST", REVOKE, (200, {"status": "revoked"}))
    real = amdx._mesh_read_small
    monkeypatch.setattr(amdx, "_mesh_read_small", lambda path, *a, **kw: (_ for _ in ()).throw(
        amdx.A4sxStateError("denied")) if path == str(p) else real(path, *a, **kw))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_cell_redeem_store(reg.base, CODE)
    assert amdx.MESH_TEXT_CELL_KEY_UNREADABLE_WHY in str(e.value) and "The new cell's key was revoked" in str(e.value)
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    assert _revoked(wire) == [CELL_KEY]


@pytest.mark.parametrize("confirmed", [True, False], ids=["revoked", "not-revoked"])
def test_the_shared_store_live_keep_checks_the_revoke(reg, wire, confirmed):
    from tests.test_cli_mesh_cell_first import CELL_KEY, CODE, REDEEM, _redeem_ok
    p = _old_cell_key(base=reg.base)
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", _card_by_key((200, {"mesh_id": MESH, "name": "review-ring"})))
    for path in (REVOKE, "/library/keys/self/revoke"):
        reg.on("POST", path, (200, {"status": "revoked"}) if confirmed else _err(500, "internal"))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_cell_redeem_store(reg.base, CODE)
    if confirmed:
        assert "this host already holds the key of a live cell «reviewer»" in str(e.value)
        assert "The new cell's key was revoked" in str(e.value)
    else:
        url = f"{amdx._scheme_for(reg.base)}://{reg.base}{amdx.MESH_CONSOLE_CELLS}"
        assert str(e.value) == f"{amdx.PROG}: " + amdx.MESH_TEXT_CELL_KEY_LIVE_NOT_REVOKED.format(
            name="reviewer", mesh=MESH, prog=amdx.PROG, url=url)
        assert "The new cell's key was revoked" not in str(e.value)
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    assert _revoked(wire)[0] == CELL_KEY


def test_the_shared_store_moved_keeps_key_without_revoking_on_unknown(reg, wire):
    from tests.test_cli_mesh_cell_first import _redeem_ok
    p = _old_cell_key(base=reg.base)
    reg.on("GET", f"/meshes/{MESH}", _card_by_key(_err(503, "unavailable")))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_cell_store_reply(reg.base, _redeem_ok()[1], moved=True)
    why = f"{amdx._deploy_host(reg.base)} answered HTTP 503"
    assert str(e.value) == f"{amdx.PROG}: " + amdx.MESH_TEXT_CELL_KEY_UNCHECKED_MOVED.format(
        name="reviewer", mesh=MESH, why=why)
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    assert _revoked(wire) == []


# ---- 7. Approved text wording, stamps, and single decision wiring -------------------------------------------------
def test_the_claim_says_run_the_same_command_again_and_the_create_paths_say_create_the_cell_again(reg, wire):
    from tests.test_cli_mesh_cell_first import CODE, REDEEM, _redeem_ok
    _setup(reg, _err(503, "unavailable"))
    with pytest.raises(SystemExit) as e:
        _run_claim_path("attach", reg)
    claim = str(e.value)
    assert claim.endswith("then run the same command again") and "create the cell again" not in claim
    p = _old_cell_key(base=reg.base)
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", _card_by_key(_err(503, "unavailable")))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_cell_redeem_store(reg.base, CODE)
    assert str(e.value) == f"{amdx.PROG}: " + amdx.MESH_TEXT_CELL_KEY_UNCHECKED.format(
        name="reviewer", mesh=MESH, prog=amdx.PROG, why=f"{amdx._deploy_host(reg.base)} answered HTTP 503")
    assert str(e.value).endswith("then create the cell again")
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY


def test_the_claim_text_differs_from_the_create_text_only_in_its_ending():
    u, c = amdx.MESH_TEXT_CELL_KEY_UNCHECKED, amdx.MESH_TEXT_CELL_KEY_UNCHECKED_CLAIM
    assert u.endswith("then create the cell again") and c.endswith("then run the same command again")
    assert u[:-len("create the cell again")] == c[:-len("run the same command again")]


def test_all_three_paths_share_one_decision_and_texts_are_stamped():
    for fn in (amdx._mesh_cell_claim, amdx._cell_attach_store):
        src = inspect.getsource(fn)
        assert "_mesh_claim_keep_stored_key(" in src
    assert "_mesh_stored_key_check(" in inspect.getsource(amdx._mesh_claim_keep_stored_key)
    assert "claim=True" in inspect.getsource(amdx._mesh_claim_keep_stored_key)
    store_src = inspect.getsource(amdx._mesh_cell_store_reply)
    assert "_mesh_stored_key_check(" in store_src and "_mesh_stored_key_gone(" not in store_src
    assert "claim=True" not in store_src
    assert "MESH_TEXT_CELL_KEY_LIVE_NOT_REVOKED" in store_src
    assert "MESH_TEXT_CELL_KEY_KEPT_NOT_REVOKED" not in store_src
    assert "MESH_TEXT_CELL_KEY_LIVE_NOT_REVOKED" not in inspect.getsource(amdx._mesh_claim_keep_stored_key)
    lines = pathlib.Path(amdx.__file__).read_text(encoding="utf-8").splitlines()
    expected_stamps = {
        "MESH_TEXT_CELL_KEY_UNCHECKED": "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg 322c86a5",
        "MESH_TEXT_CELL_KEY_UNCHECKED_NOT_REVOKED": "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg 322c86a5",
        "MESH_TEXT_CELL_KEY_UNCHECKED_MOVED": "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg fe3e193d",
        "MESH_TEXT_CELL_KEY_UNCHECKED_CLAIM": "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg d64b91ff",
        "MESH_TEXT_CELL_KEY_KEPT_NOT_REVOKED": "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg d64b91ff",
        "MESH_TEXT_CELL_KEY_UNREADABLE_WHY": "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg d64b91ff",
        "MESH_TEXT_CELL_KEY_LIVE_NOT_REVOKED": "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg d29b2a52",
    }
    for name, stamp in expected_stamps.items():
        i = next(i for i, line in enumerate(lines) if line.startswith(f"{name} = "))
        assert lines[i - 1] == stamp, name
