"""CLI 0.55.0: start a cell on another computer (specs/mesh-registry/v0.9 §30; decision #2234: sign-in alone).

- `launch --cell <name>` where the cell isn't stored, signed in: the CLI asks the server about the cell, refuses
  when it runs elsewhere (where, and how to stop it there), else has it re-keyed for this computer, stores the new
  key exactly as a redeemed cell's key and goes on with the launch; the prechecks run before the re-key.
- not signed in: the refusal names `a4sx login`, and nothing is sent.
- the old computer: its key answers 403 cell_moved; its next start takes the cell back (signed in) or says how.
- the proxy stops mesh mode on `cell_moved` with one notice.
- `launch` stays refused inside a cell, before any network call.
"""
from __future__ import annotations

import json
import sys

import pytest

from tests.test_cli_mesh_registry import MESH, OTHER, SESSION, amdx, host, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import (CARD, CELL_KEY, IID, _cell_path, _launch, _launch_ns, _mode,  # noqa: F401
                                            _store_cell, freg, ipc, launcher)

LOCATE = "/meshes/cells/locate"
KID = "mky_" + "a" * 32
HERE = f"/meshes/{MESH}/cells/{IID}/start-here"
NEW_KEY = "ge_read_" + "n" * 52
P = amdx.PROG


def _loc(**over):
    r = {"mesh_id": MESH, "mesh_name": "review-ring", "instance_id": IID, "name": "reviewer", "status": "active",
         "running": False, "os": "linux", "client_version": "0.47.3", "last_seen_at": "2026-11-20T10:00:00Z",
         "last_seen_age_s": 4000, "key_id": KID}
    r.update(over)
    return 200, r


def _here_ok(**over):
    r = {"status": "ok", "token": NEW_KEY, "token_type": "library", "token_id": "rtk_new", "scopes": ["mesh:join"],
         "meshes": [MESH], "cells": [IID], "mesh_id": MESH, "instance_id": IID, "name": "reviewer",
         "expires_at": "2027-02-01T00:00:00Z", "pending": False}
    r.update(over)
    return 200, r


def _e(st, code, details=None):
    return st, {"error": {"code": code, "message": "x", **({"details": details} if details else {})}}


def _no_signin(monkeypatch, tmp_path):
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)
    monkeypatch.setattr(amdx, "SESSION_FILE", str(tmp_path / "no-session"))


def test_cli_version_bumped():
    assert amdx.__version__ == "1.1.2"


# ---- the new computer -------------------------------------------------------------------------------------------
def test_a_cell_not_stored_here_starts_here_with_the_sign_in(launcher, tmp_path, monkeypatch, capsys):
    reg = launcher
    order: list = []
    reg.on("POST", LOCATE, lambda r: (order.append("locate"), _loc())[1])
    reg.on("POST", HERE, lambda r: (order.append("start-here"), _here_ok())[1])
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    monkeypatch.setattr(amdx, "_cell_launch_prechecks", lambda *a, **k: order.append("prechecks"))
    a = _launch_ns(tmp_path, cell="reviewer")
    assert str(_launch(a)) == "stop-at-ipc-preflight"
    assert order == ["locate", "prechecks", "start-here"]            # the prechecks run before the re-key
    loc = [c for c in reg.calls if c.path == LOCATE]
    assert loc[0].body == {"name": "reviewer"} and loc[0].auth == f"Bearer {SESSION}"
    here = [c for c in reg.calls if c.path == HERE]
    assert len(here) == 1 and here[0].auth == f"Bearer {SESSION}"
    assert here[0].body["expect_key_id"] == KID and here[0].body["client_version"] == amdx.__version__
    assert here[0].body["label"].startswith("a4sx cell key") and set(here[0].body) <= {
        "expect_key_id", "label", "client_version", "os"}
    key = _cell_path()
    assert key.read_text().strip() == NEW_KEY                         # stored as a redeemed cell's key
    meta = json.loads(key.with_suffix(".json").read_text())
    assert meta["cells"] == [IID] and meta["meshes"] == [MESH] and meta["name"] == "reviewer"
    assert (a.mesh, a.agent_as) == (MESH, "reviewer") and reg.seen["sel"]["key"] == str(key)
    err = capsys.readouterr().err
    assert (f"{P}: «reviewer» ({IID}) now runs on this computer. The key of the computer it last ran on no longer "
            "works, and the other cells in «review-ring» drop its connections within about a minute. Its access "
            "rules, tags and launch profile stay as they were.") in err
    assert NEW_KEY not in err
    assert "waits for an admin" not in err


def test_a_pending_move_says_it_waits_for_an_admin(launcher, tmp_path, capsys):
    reg = launcher
    reg.on("POST", LOCATE, _loc())
    reg.on("POST", HERE, _here_ok(pending=True))
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    _launch(_launch_ns(tmp_path, cell="reviewer"))
    assert (f"{P}: «reviewer» waits for an admin of «review-ring» to let it in on this computer (the mesh approves "
            "new computers). It starts here once they do.") in capsys.readouterr().err


def test_an_own_move_of_an_approved_cell_says_its_approval_is_kept(launcher, tmp_path, capsys):
    """#2308: the mesh approves new computers, and the server kept the approved cell's approval: one line says so,
    and nothing says it waits for an admin."""
    reg = launcher
    reg.on("POST", LOCATE, _loc())
    reg.on("POST", HERE, _here_ok(approval_kept=True, approval_gated=True))
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    _launch(_launch_ns(tmp_path, cell="reviewer"))
    err = capsys.readouterr().err
    assert (f"{P}: «reviewer» keeps its approval in «review-ring»: it is the same cell with a new key, so no admin "
            "has to let it in again.") in err
    assert "waits for an admin" not in err and "now runs on this computer" in err


@pytest.mark.parametrize("kept,gated", [(True, False), (False, True), (False, False)])
def test_a_move_says_nothing_about_approval_unless_it_was_kept_where_the_mesh_approves_new_cells(
        launcher, tmp_path, capsys, kept, gated):
    reg = launcher
    reg.on("POST", LOCATE, _loc())
    reg.on("POST", HERE, _here_ok(approval_kept=kept, approval_gated=gated))
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    _launch(_launch_ns(tmp_path, cell="reviewer"))
    err = capsys.readouterr().err
    assert "approval" not in err and "waits for an admin" not in err


RUNNING = (f"{P}: «reviewer» is running on another computer (Windows, a4sx 0.47.3, last seen 42 s ago), so it wasn't "
           f"started here. Stop it there (quit its Claude Code, or `{P} mesh cell stop reviewer` there), then run "
           "this again.")


def test_a_cell_running_elsewhere_is_refused_with_where_and_how_to_stop_it(launcher, tmp_path):
    reg = launcher
    reg.on("POST", LOCATE, _loc(running=True, os="windows", last_seen_age_s=42))
    e = _launch(_launch_ns(tmp_path, cell="reviewer"))
    assert str(e) == RUNNING
    assert not [c for c in reg.calls if c.path == HERE] and not _cell_path().exists()


def test_the_server_refusing_at_the_start_and_a_lost_race_are_explained(launcher, tmp_path):
    reg = launcher
    reg.on("POST", LOCATE, _loc())
    reg.on("POST", HERE, _e(409, "cell_running_elsewhere", {"os": "windows", "client_version": "0.47.3",
                                                            "last_seen_age_s": 42}))
    assert str(_launch(_launch_ns(tmp_path, cell="reviewer"))) == RUNNING
    reg.on("POST", HERE, _e(409, "cell_just_started", {"instance_id": IID}))
    assert str(_launch(_launch_ns(tmp_path, cell="reviewer"))) == (
        f"{P}: «reviewer» just started on another computer, so it wasn't started here. Nothing changed on this "
        "computer. To run it here, stop it there first, then run this again.")
    assert not _cell_path().exists()


def test_not_signed_in_names_login_and_sends_nothing(launcher, tmp_path, monkeypatch):
    reg = launcher
    _no_signin(monkeypatch, tmp_path)
    e = _launch(_launch_ns(tmp_path, cell="reviewer"))
    assert str(e) == (f"{P}: «reviewer» isn't stored on this computer. To start it here, sign in first with `{P} "
                      "login`, then run this again; nothing was started.")
    assert reg.calls == []


def test_an_ambiguous_name_names_the_meshes(launcher, tmp_path):
    reg = launcher
    reg.on("POST", LOCATE, _e(409, "cell_name_ambiguous", {"meshes": [{"mesh_id": MESH, "mesh_name": "review-ring"},
                                                                      {"mesh_id": OTHER, "mesh_name": None}]}))
    e = str(_launch(_launch_ns(tmp_path, cell="reviewer")))
    assert e == (f"{P}: you have cells named «reviewer» in several meshes («review-ring» {MESH}, {OTHER}), so nothing "
                 f"was started. Name the mesh: `{P} launch --cell reviewer --mesh <mesh id>`.")
    reg.on("POST", LOCATE, _loc())
    reg.on("POST", HERE, _here_ok())
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    _launch(_launch_ns(tmp_path, cell="reviewer", mesh=MESH))
    assert [c.body for c in reg.calls if c.path == LOCATE][-1] == {"name": "reviewer", "mesh_id": MESH}


def test_no_such_cell_and_an_older_server_keep_a_clear_refusal(launcher, tmp_path):
    reg = launcher
    e = str(_launch(_launch_ns(tmp_path, cell="nope")))             # no locate route (W3: says so, not "no cell")
    assert e == f"{P}: " + amdx.MESH_TEXT_CELL_HERE_NO_ROUTE.format(name="nope", server=amdx._mesh_reg_base(), prog=P,
                                                              where="")
    assert "can't start a stored cell on another computer yet" in e and "no cell named" not in e
    reg.on("POST", LOCATE, _e(404, "cell_not_found"))
    e = str(_launch(_launch_ns(tmp_path, cell="nope")))
    assert e == (f"{P}: no cell named «nope» is stored on this computer, and your account has none of that name, so "
                 f"nothing was started. `{P} mesh cells` lists the cells stored here; a new cell starts with `{P} "
                 "launch --cell -` and its code.")


# ---- the old computer -------------------------------------------------------------------------------------------
MOVED = {"instance_id": IID, "moved_at": "2026-11-20T09:30:00Z", "os": "windows"}
AWAY = (f"{P}: «reviewer» now runs on another computer (Windows, since 2026-11-20), so this computer's key for it was "
        f"replaced. To run it here again, stop it there, then run `{P} launch --cell reviewer` here, signed in. "
        "Nothing was started. If you didn't start it there: remove the cell in the mesh console, and sign out your "
        "other sign-ins (Account › Agent keys).")
TAKING = (f"{P}: «reviewer» was started on another computer (Windows, since 2026-11-20), so this computer's key for it "
          f"no longer works. You are signed in here, so {P} starts it on this computer again if it isn't running "
          "there.")


def test_the_old_computers_next_start_says_where_it_runs_and_how_to_bring_it_back(launcher, tmp_path, monkeypatch):
    reg = launcher
    _store_cell()
    reg.on("POST", "/meshes/cells/self/router-token", _e(403, "cell_moved", MOVED))
    _no_signin(monkeypatch, tmp_path)
    assert str(_launch(_launch_ns(tmp_path, cell="reviewer"))) == AWAY
    assert _cell_path().read_text().strip() == CELL_KEY


def test_the_old_computer_signed_in_takes_the_cell_back(launcher, tmp_path, capsys):
    reg = launcher
    _store_cell()
    mints: list = []

    def mint(r):
        mints.append(r.auth)
        return _e(403, "cell_moved", MOVED) if len(mints) == 1 else (404, {"error": {"code": "not_found"}})
    reg.on("POST", "/meshes/cells/self/router-token", mint)
    reg.on("POST", LOCATE, _loc())
    reg.on("POST", HERE, _here_ok())
    reg.on("GET", f"/meshes/{MESH}", lambda r: _e(403, "cell_moved", MOVED) if r.auth == f"Bearer {CELL_KEY}"
           else (200, CARD))
    a = _launch_ns(tmp_path, cell="reviewer")
    assert str(_launch(a)) == "stop-at-ipc-preflight"
    assert mints == [f"Bearer {CELL_KEY}", f"Bearer {NEW_KEY}"]       # the second mint uses the new key
    assert _cell_path().read_text().strip() == NEW_KEY
    assert a.mesh_cell["instance_id"] == IID
    err = capsys.readouterr().err
    assert TAKING in err and "now runs on this computer" in err
    assert err.index(TAKING) < err.index("now runs on this computer")   # said before the server is asked


def test_the_old_computer_signed_in_while_it_runs_elsewhere_is_refused(launcher, tmp_path):
    reg = launcher
    _store_cell()
    reg.on("POST", "/meshes/cells/self/router-token", _e(403, "cell_moved", MOVED))
    reg.on("POST", LOCATE, _loc(running=True, os="windows", last_seen_age_s=42))
    assert str(_launch(_launch_ns(tmp_path, cell="reviewer"))) == RUNNING
    assert _cell_path().read_text().strip() == CELL_KEY


def test_a_cell_on_claude_codes_own_sign_in_asks_once_whether_its_key_was_replaced(reg, tmp_path, monkeypatch):
    import types
    p = _store_cell()
    reg.on("GET", "/me/mesh/cells", _e(403, "cell_moved", MOVED))
    _no_signin(monkeypatch, tmp_path)
    a = types.SimpleNamespace(mesh=None, mesh_cell={"name": "reviewer", "mesh_id": MESH, "instance_id": IID,
                                                    "key": str(p)})
    with pytest.raises(SystemExit) as e:
        amdx._cell_moved_probe(a)
    assert str(e.value.code) == AWAY
    reg.on("GET", "/me/mesh/cells", (200, {"cells": []}))
    amdx._cell_moved_probe(a)                                       # any other answer: left to the proxy


# ---- inside a cell ----------------------------------------------------------------------------------------------
def test_launch_is_refused_inside_a_cell_before_any_network_call(reg, monkeypatch, capsys):
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    assert "launch" not in amdx.MESH_SESSION_ALLOWED
    monkeypatch.setattr(sys, "argv", [P, "launch", "--cell", "reviewer"])
    called: list = []
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: called.append(a) or (0, None))
    assert amdx.main() == 1
    assert called == [] and reg.calls == []
    assert amdx.MESH_TEXT_IN_SESSION in capsys.readouterr().err


# ---- the proxy --------------------------------------------------------------------------------------------------
PROXY_TEXT = "Mesh mode stopped: «reviewer» was started on another computer, so this session left the mesh."


def test_the_proxy_stops_mesh_mode_on_cell_moved_at_registration(freg, tmp_path, monkeypatch, capsys):
    m = _mode(freg, tmp_path)

    def moved():   # the registry's answer (an HTTP status with it)
        e = ipc.MeshError("cell_moved", "This cell was started on another computer")
        e.status = 409
        raise e
    monkeypatch.setattr(m, "register", moved)
    m._bootstrap()
    assert m.stopped and m.host.ev("mesh_stopped") == [{"code": "cell_moved", "source": "registry"}]
    assert ("mesh-cell-moved", PROXY_TEXT) in m.host.local
    assert PROXY_TEXT in capsys.readouterr().err


def test_the_proxy_stops_mesh_mode_on_cell_moved_at_a_refresh(freg, tmp_path, monkeypatch):
    m = _mode(freg, tmp_path)
    m.token_claims, m.token_at = {"exp": 0}, 0.0

    def moved():
        raise ipc.MeshError("cell_moved", "x")
    monkeypatch.setattr(m, "mint", moved)
    m.control_tick()
    assert m.stopped and ("mesh-cell-moved", PROXY_TEXT) in m.host.local
    assert m.host.ev("mesh_stopped")[-1] == {"code": "cell_moved", "source": "proxy"}   # a fake without an HTTP status


def test_the_stamped_proxy_hash_matches():
    import hashlib
    import pathlib
    src = pathlib.Path(ipc.__file__).read_bytes()
    assert amdx.IPC_PROXY_SHA == hashlib.sha256(src).hexdigest()
    assert ipc.MESH_TEXT_CELL_MOVED.format(name="reviewer") == PROXY_TEXT


def test_the_proxy_publishes_every_150_s_and_never_backs_off_longer(freg, tmp_path):
    """v0.9 §30.2: the peer record is the cell's heartbeat (running = seen within 330 s), so one missed publish is
    tolerated: 150 s between publishes, and no error backoff or Retry-After stretches a gap beyond that."""
    assert ipc.MESH_TIMING["publish_s"] == 150.0 and ipc.MESH_TIMING["link_tokens_s"] == 300.0
    m = _mode(freg, tmp_path, timing={**ipc.MESH_TIMING})
    import time as _t
    for _ in range(12):                                           # doubling backoff: 5, 10, ... capped
        m._publish_failed(ipc.MeshError("internal_error", "x"))
        assert m.next_publish - _t.monotonic() <= 150.0 + 0.5
    assert m.publish_backoff == 150.0
    e = ipc.MeshError("rate_limited", "x")
    e.status, e.details = 429, {"retry_after_s": 3600}
    m._publish_failed(e)
    assert m.next_publish - _t.monotonic() <= 150.0 + 0.5
