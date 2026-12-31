"""CLI 0.19.0: browser-claimed cells and this host's cell list (specs/mesh-registry/v0.3 §20, #1771, lane B).

- `a4sx launch --cell` (no value): the default cell, else the only stored cell (which becomes the default), else a
  claim: POST /meshes/cells/claim (no credential), the link and the user code ("Enter this code on the page"), the
  anti-phishing line, the browser opened unless --no-browser, then the poll with the poll secret in the
  X-A4sx-Claim-Secret header (never the query) until approved / denied / expired. The approved key is stored like a
  redeemed cell key (or under cells/standalone/ for a standalone cell), the cell is listed in cells.json and made the
  default when none is set; where it landed (mesh or standalone, and the approving account) is printed, and
  "Start this cell? [y/N]" is asked on a terminal (--yes or no terminal: no question).
- `--new-cell` always claims; `--as` proposes the name. `--cell -` and `--cell <name>` are unchanged.
- `a4sx mesh cells [--refresh]`, `a4sx mesh cell default <name>`, `a4sx mesh cell forget <name>`.
- the poll secret never reaches argv (masked), the output, a file or the environment.
"""
from __future__ import annotations

import json
import os
import pathlib
import stat
import sys

import pytest

from tests.test_cli_mesh_registry import MESH, OTHER, _run, amdx, host, ns, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import (_empty_xdg, _launch, _no_argv_codes, _store_cell,  # noqa: F401
                                            launcher)
from tests.test_cli_mesh_cell_first import _launch_ns as _launch_ns0

CLM = "clm_" + "a" * 32
SECRET = "a4sx_mcl_" + "S3cr-t_x" * 2 + "abcdef"
assert amdx.MESH_CLAIM_SECRET_RE.fullmatch(SECRET)
USER_CODE = "WXYZ-2345"
KEY = "ge_read_" + "k" * 52
IID = "ins_" + "5" * 32
IID2 = "ins_" + "6" * 32
POLL = f"/meshes/cells/claim/{CLM}"
AUTO = amdx.MESH_CELL_AUTO


def _launch_ns(tmp_path, **kw):
    kw.setdefault("yes", True)          # pytest's stdin is no terminal: a claim then needs --yes (tested below)
    return _launch_ns0(tmp_path, **kw)


@pytest.fixture(autouse=True)
def _host_name(monkeypatch):
    import platform
    import socket
    monkeypatch.setattr(socket, "gethostname", lambda: "Work_Station.example.com")
    monkeypatch.setattr(platform, "node", lambda: "Work_Station.example.com")
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(platform, "release", lambda: "6.8.0-45-generic")


@pytest.fixture
def seen_http(monkeypatch):
    """Every request's method, path and extra headers (the fake registry records only Authorization)."""
    calls = []
    real = amdx._http

    def rec(method, host, path, token=None, body=None, **kw):
        if path != "/me/mesh/usage":   # #2318: the account's own usage read (`mesh cells --refresh`), never a cell's key
            calls.append({"method": method, "path": path, "headers": dict(kw.get("headers") or {}), "token": token,
                          "body": body})
        return real(method, host, path, token=token, body=body, **kw)
    monkeypatch.setattr(amdx, "_http", rec)
    return calls


def _approved(mesh=MESH, mesh_name="review-ring", name="work-station", iid=IID, label="Ada (ada@example.com)",
              needs_approval=False, **over):
    r = {"status": "approved", "token": KEY, "token_type": "library", "token_id": "lib_7", "scopes": ["mesh:join"],
         "meshes": [mesh] if mesh else [], "cells": [iid], "mesh_id": mesh, "mesh_name": mesh_name if mesh else None,
         "instance_id": iid, "cell_name": name, "cell_status": "reserved", "needs_approval": needs_approval,
         "expires_at": "2027-01-01T00:00:00Z",
         "landing": {"standalone": mesh is None, "mesh_id": mesh, "mesh_name": mesh_name if mesh else None,
                     "approved_by_label": label}}
    r.update(over)
    return r


def _claim_server(reg, *answers, start=None):
    """The claim routes: the start answer, then the poll answers in order (the last one repeats)."""
    reg.on("POST", r"/meshes/cells/claim", start or (201, {
        "claim_id": CLM, "user_code": USER_CODE, "verification_url": f"http://{reg.base}/meshes/claim#{CLM}",
        "poll_secret": SECRET, "expires_in": 600, "expires_at": "2026-10-30T21:10:00Z"}))
    seq = list(answers)

    def poll(_req):
        return seq.pop(0) if len(seq) > 1 else seq[0]
    reg.on("GET", POLL, poll)
    reg.on("POST", "/library/keys/self/revoke", (200, {"status": "revoked"}))
    reg.on("POST", "/meshes/cells/self/revoke", (200, {"status": "revoked"}))
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring"}))


def _secret_nowhere(reg, capsys_text: str = ""):
    assert SECRET not in capsys_text
    for p in reg.home.rglob("*"):
        if p.is_file():
            assert SECRET not in p.read_text(errors="replace"), p
    assert not any(SECRET in v for v in os.environ.values())
    assert not any(SECRET in a for a in sys.argv)


def _list_file(reg) -> pathlib.Path:
    return reg.home / "state" / "a4sx" / "cells.json"


def _nothing_stored(reg):
    cells = reg.home / "state" / "a4sx" / "keys" / "cells"
    assert not cells.exists() or not [p for p in cells.rglob("*") if p.is_file()]
    lf = _list_file(reg)
    assert not lf.exists() or json.loads(lf.read_text())["cells"] == []


# ---- the claim: happy paths --------------------------------------------------------------------------------------
@pytest.mark.parametrize("mesh_name,needs", [("review-ring", False), ("brand-new", False), ("review-ring", True)])
def test_a_bare_cell_with_nothing_stored_claims_stores_lists_shows_the_landing_and_launches(
        launcher, tmp_path, capsys, seen_http, mesh_name, needs):
    reg = launcher
    _claim_server(reg, (202, {"status": "pending", "expires_at": "x"}),
                  (200, _approved(mesh_name=mesh_name, needs_approval=needs)))
    assert str(_launch(_launch_ns(tmp_path, cell=AUTO))) == "stop-at-ipc-preflight"
    start = [c for c in seen_http if c["path"] == "/meshes/cells/claim"]
    assert len(start) == 1 and start[0]["token"] is None
    assert "name" not in start[0]["body"]          # #2116: never the host name; the server proposes one
    assert start[0]["body"] == {"client_version": amdx.__version__, "label": "a4sx cell key (Work_Station.example.com)",
                                "os": "linux", "host": "Work_Station.example.com",
                                "platform": "Linux 6.8.0-45-generic"}
    polls = [c for c in seen_http if c["path"].startswith(POLL)]
    assert len(polls) == 2 and all(c["path"] == POLL and c["token"] is None for c in polls)   # no query, no auth
    assert all(c["headers"] == {"X-A4sx-Claim-Secret": SECRET} for c in polls)
    assert reg.opened == [f"http://{reg.base}/meshes/claim#{CLM}"]
    out = out_of(capsys)
    assert f"Enter this code on the page: {USER_CODE}" in out
    assert "Only approve a cell you started yourself: approving adds the computer that shows this code." in out
    assert f"is in the mesh «{mesh_name}», approved by «Ada (ada@example.com)»" in out
    # 12-08: the claim's note is a guess about the cell's first start, never a present state
    assert ("once it starts, it waits for an admin of the mesh to let it in" in out) is needs
    assert "it waits for an admin of the mesh to approve it" not in out
    key = pathlib.Path(amdx._mesh_cell_key_path(MESH, "work-station"))
    assert key.read_text().strip() == KEY and stat.S_IMODE(key.stat().st_mode) == 0o600
    meta = json.loads(key.with_suffix(".json").read_text())
    assert meta["meshes"] == [MESH] and meta["cells"] == [IID] and meta["via"] == "claim" and KEY not in json.dumps(meta)
    lst = json.loads(_list_file(reg).read_text())
    assert lst["default"] == {"base": reg.base, "mesh_id": MESH, "name": "work-station", "instance_id": IID}
    assert [c["name"] for c in lst["cells"]] == ["work-station"]
    assert lst["cells"][0]["key"] == f"cells/{MESH}/work-station.key" and KEY not in _list_file(reg).read_text()
    a = reg.seen["a"]
    assert (a.mesh, a.agent_as, a.mesh_cell["instance_id"]) == (MESH, "work-station", IID)
    assert KEY not in out
    _secret_nowhere(reg, out)


def test_a_standalone_claim_stores_the_key_says_where_to_add_it_and_starts_nothing(launcher, tmp_path, capsys):
    reg = launcher
    _claim_server(reg, (200, _approved(mesh=None, label=None)))
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    assert e.code == 0 and "sel" not in reg.seen
    key = pathlib.Path(amdx._mesh_standalone_key_path("work-station"))
    assert key.read_text().strip() == KEY and stat.S_IMODE(key.stat().st_mode) == 0o600
    assert json.loads(key.with_suffix(".json").read_text())["meshes"] == []
    out = out_of(capsys)
    assert "is standalone (in no mesh yet)." in out and "approved by" not in out
    assert "the cell's key is stored at" in out
    assert 'Add it to a mesh in the console (Cells, "Add to mesh")' in out
    lst = amdx._mesh_cells_list()
    assert lst["default"] == IID and lst["cells"][0]["mesh_id"] is None
    _secret_nowhere(reg, out)


def test_a_standalone_cell_starts_once_the_server_says_it_was_added_to_a_mesh(launcher, tmp_path, capsys, seen_http):
    reg = launcher
    _claim_server(reg, (200, _approved(mesh=None)))
    _launch(_launch_ns(tmp_path, cell=AUTO))
    row = {"instance_id": IID, "name": "work-station", "mesh_id": None, "mesh_name": None, "status": "reserved"}
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row]}))
    e = _launch(_launch_ns(tmp_path, cell="work-station"))
    assert "is standalone" in str(e) and "Add it to a mesh in the console" in str(e) and "sel" not in reg.seen
    # another mesh in a list is no proof: only the cell's own G1 entry moves its key
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row, {**row, "instance_id": IID2, "mesh_id": OTHER}]}))
    e = _launch(_launch_ns(tmp_path, cell="work-station"))
    assert "is standalone" in str(e)
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [{**row, "mesh_id": MESH, "mesh_name": "review-ring"}]}))
    assert str(_launch(_launch_ns(tmp_path, cell=AUTO))) == "stop-at-ipc-preflight"      # the default, now in MESH
    # the third start asks once more before its mint, with the cell's key (#3314: a removed cell says so first)
    assert [c["token"] for c in seen_http if c["path"] == "/me/mesh/cells"] == [KEY, KEY, KEY, KEY]
    assert not [c for c in seen_http if c["path"].startswith("/meshes?")]
    old = pathlib.Path(amdx._mesh_standalone_key_path("work-station"))
    new = pathlib.Path(amdx._mesh_cell_key_path(MESH, "work-station"))
    assert not old.exists() and not old.with_suffix(".json").exists() and new.read_text().strip() == KEY
    assert reg.seen["a"].mesh == MESH and reg.seen["a"].mesh_cell["instance_id"] == IID
    lst = amdx._mesh_cells_list()
    assert lst["default"] == IID and lst["cells"][0]["mesh_id"] == MESH
    assert "is now in the mesh «review-ring»" in out_of(capsys)


def test_the_landing_drops_hidden_characters_of_the_approvers_name(launcher, tmp_path, capsys):
    reg = launcher
    _claim_server(reg, (200, _approved(label="Ada\u202eevil\nline")))
    _launch(_launch_ns(tmp_path, cell=AUTO))
    out = out_of(capsys)
    assert "approved by «Adaevilline»" in out and "\u202e" not in out


# ---- the claim: refusals ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("answer,msg", [
    ((200, {"status": "denied"}), "the cell was declined in the browser; nothing was stored"),
    ((200, {"status": "expired"}), "the claim expired before it was approved; nothing was stored. Start again with "
                                   "`a4sx launch --cell`"),
    ((200, {"status": "collected"}), "already handed out and is never shown again; nothing was stored"),
    ((404, {"error": {"code": "claim_not_found", "message": "x"}}), "the server no longer knows this claim"),
])
def test_denied_expired_collected_unknown_exit_non_zero_and_store_nothing(launcher, tmp_path, capsys, answer, msg):
    reg = launcher
    _claim_server(reg, (202, {"status": "pending"}), answer)
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    assert e.code not in (0, None) and msg in str(e)
    _nothing_stored(reg)
    assert "sel" not in reg.seen
    _secret_nowhere(reg, out_of(capsys) + str(e))


def test_the_local_deadline_ends_the_wait_as_expired(launcher, tmp_path, monkeypatch):
    reg = launcher
    _claim_server(reg, (202, {"status": "pending"}))
    clock = iter(range(0, 100000, 100))
    monkeypatch.setattr(amdx.time, "time", lambda: next(clock))
    e = _launch(_launch_ns(tmp_path, new_cell=True, cell=None))
    assert "the claim expired before it was approved" in str(e) and "`a4sx launch --new-cell`" in str(e)
    _nothing_stored(reg)


def test_ctrl_c_while_waiting_stores_nothing(launcher, tmp_path, monkeypatch):
    reg = launcher
    _claim_server(reg, (202, {"status": "pending"}))

    def interrupt(_s):
        raise KeyboardInterrupt
    monkeypatch.setattr(amdx.time, "sleep", interrupt)
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    assert "cancelled; nothing was stored" in str(e) and e.code not in (0, None)
    _nothing_stored(reg)


def test_ctrl_c_while_storing_revokes_the_key_and_leaves_no_half(launcher, tmp_path, monkeypatch, seen_http):
    reg = launcher
    _claim_server(reg, (200, _approved()))
    real = amdx._ipc_write_private
    n = []

    def write(path, text):
        n.append(path)
        if len(n) == 2:     # the key, after its sidecar
            raise KeyboardInterrupt
        return real(path, text)
    monkeypatch.setattr(amdx, "_ipc_write_private", write)
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    assert "Not started, and nothing was stored on this host. The server revoked the new cell's key" in str(e)
    assert [c["token"] for c in seen_http if c["path"] == "/meshes/cells/self/revoke"] == [KEY]
    _nothing_stored(reg)


@pytest.mark.parametrize("fail", [KeyboardInterrupt, OSError])
def test_a_failure_after_the_key_was_written_removes_it_and_a_later_bare_cell_starts_nothing(
        launcher, tmp_path, monkeypatch, seen_http, fail):
    reg = launcher
    _claim_server(reg, (200, _approved()))
    reg.on("POST", "/meshes/cells/self/revoke", (503, {"error": {"code": "warming", "message": "w"}}))   # not confirmed
    d = pathlib.Path(amdx._mesh_cell_key_path(MESH, "x")).parent
    d.mkdir(parents=True, mode=0o700)
    (d / "keep.txt").write_text("not ours")                            # only the two named files are removed

    def boom(update):
        assert pathlib.Path(amdx._mesh_cell_key_path(MESH, "work-station")).exists()   # the key file is written
        raise fail("list write failed") if fail is OSError else fail()
    real_set = amdx._mesh_cells_list_set
    monkeypatch.setattr(amdx, "_mesh_cells_list_set", boom)
    e = _launch(_launch_ns(tmp_path, new_cell=True, cell=None))
    if fail is KeyboardInterrupt:
        assert str(e) == (f"a4sx: Not started, and nothing was stored on this host. The cell still exists on the "
                          f"server; remove it in the console (http://{reg.base}/meshes?tab=cells).")
    else:
        assert "could not store the cell key (list write failed)" in str(e) and "Nothing was stored" in str(e)
    key = pathlib.Path(amdx._mesh_cell_key_path(MESH, "work-station"))
    assert not key.exists() and not key.with_suffix(".json").exists()
    assert sorted(p.name for p in d.iterdir()) == ["keep.txt"]
    assert [c["token"] for c in seen_http if c["path"] == "/meshes/cells/self/revoke"] == [KEY]
    # only the failing write is undone: a full monkeypatch.undo() also dropped this test's HOME and state dir, so the
    # rest of the test read the real host's cell list
    monkeypatch.setattr(amdx, "_mesh_cells_list_set", real_set)
    monkeypatch.setattr(amdx, "_ipc_preflight", lambda *a, **k: pytest.fail("started"))
    n = len(seen_http)
    e = _launch(_launch_ns0(tmp_path, cell=AUTO))      # no terminal, no --yes
    assert "a new cell is confirmed on a terminal" in str(e) and len(seen_http) == n
    assert amdx._mesh_cells_list()["cells"] == []
    assert not [p for p in (reg.home / "state").rglob("*.key")]


def test_ipc_write_private_leaves_no_temp_file_when_the_write_fails(tmp_path, monkeypatch):
    import errno
    target = tmp_path / "k.key"
    amdx._ipc_write_private(str(target), "old\n")

    def nospace(fd):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(amdx.os, "fsync", nospace)
    with pytest.raises(OSError, match="No space left"):
        amdx._ipc_write_private(str(target), KEY + "\n")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["k.key"] and target.read_text() == "old\n"


@pytest.mark.parametrize("bad", [
    {"landing": None}, {"landing": {"standalone": True, "mesh_id": MESH, "mesh_name": "x", "approved_by_label": None}},
    {"landing": {"standalone": False, "mesh_id": OTHER, "mesh_name": "x", "approved_by_label": None}},
    {"meshes": [MESH, OTHER]}, {"cells": [IID, IID2]}, {"scopes": ["mesh:join", "library:read"]},
    {"binding": "pairing"}, {"token_type": "session"},
])
def test_an_approved_answer_that_is_not_one_cell_key_is_revoked_and_nothing_stored(launcher, tmp_path, seen_http,
                                                                                    bad):
    reg = launcher
    _claim_server(reg, (200, _approved(**bad)))
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    assert "is not a key for one cell; it was revoked and nothing was stored" in str(e)
    assert [c["token"] for c in seen_http if c["path"] == "/meshes/cells/self/revoke"] == [KEY]
    _nothing_stored(reg)


def test_waiting_survives_a_merge_and_the_key_cap_with_one_notice_each(launcher, tmp_path, capsys):
    reg = launcher
    merge = (409, {"error": {"code": "merge_pending", "message": "m"}})
    cap = (429, {"error": {"code": "too_many_tokens", "message": "c"}})
    _claim_server(reg, merge, merge, cap, cap, (429, {"error": {"code": "rate_limited", "message": "r"}}),
                  (503, {}), (200, _approved()))
    assert str(_launch(_launch_ns(tmp_path, cell=AUTO))) == "stop-at-ipc-preflight"
    out = out_of(capsys)
    assert out.count("the mesh is being merged; still waiting") == 1
    assert out.count("your account already holds the most agent keys it may") == 1


def test_a_server_without_claims_points_to_the_console_code(launcher, tmp_path):
    reg = launcher
    reg.on("GET", "/meshes", (401, {"error": {"code": "auth_required", "message": "x"}}))   # meshes are on here
    _claim_server(reg, (200, _approved()), start=(404, {"error": {"code": "not_found", "message": "No such route"}}))
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    assert "doesn't offer browser-approved cells yet" in str(e) and "`a4sx launch --cell -`" in str(e)
    _nothing_stored(reg)


def test_a_start_answer_with_an_unusable_secret_or_code_is_not_used(launcher, tmp_path, seen_http):
    reg = launcher
    _claim_server(reg, (200, _approved()), start=(201, {"claim_id": CLM, "user_code": "<script>",
                                                         "poll_secret": SECRET, "expires_in": 600}))
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    assert "is not one this a4sx can use; nothing was stored" in str(e)
    assert not [c for c in seen_http if c["path"].startswith(POLL)]


# ---- the start question: the key stays in memory until yes ------------------------------------------------------
@pytest.mark.parametrize("answer", ["n", "", EOFError, KeyboardInterrupt])
def test_no_eof_or_ctrl_c_at_the_question_revokes_the_key_and_stores_nothing(launcher, tmp_path, monkeypatch, capsys,
                                                                            seen_http, answer):
    reg = launcher
    _claim_server(reg, (200, _approved()))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    asked = []

    def ask(p):
        asked.append(p)
        if isinstance(answer, type):
            raise answer
        return answer
    monkeypatch.setattr("builtins.input", ask)
    e = _launch(_launch_ns(tmp_path, cell=AUTO, yes=False))
    assert asked == ["Start this cell? [y/N] "] and "sel" not in reg.seen and e.code not in (0, None)
    assert ("Not started, and nothing was stored on this host. The server revoked the new cell's key, which removes "
            "the cell.") in str(e)
    assert "is in the mesh «review-ring»" in out_of(capsys)          # the landing came first
    assert [c["token"] for c in seen_http if c["path"] == "/meshes/cells/self/revoke"] == [KEY]
    _nothing_stored(reg)
    # the reviewer's probe: a later bare --cell starts nothing (no terminal, no --yes: it doesn't even claim)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    n = len(seen_http)
    e = _launch(_launch_ns(tmp_path, cell=AUTO, yes=False))
    assert "a new cell is confirmed on a terminal" in str(e) and "sel" not in reg.seen and len(seen_http) == n
    _nothing_stored(reg)


def test_a_decline_the_server_does_not_confirm_points_to_the_console(launcher, tmp_path, monkeypatch, seen_http):
    reg = launcher
    _claim_server(reg, (200, _approved()))
    reg.on("POST", "/meshes/cells/self/revoke", (503, {"error": {"code": "warming", "message": "w"}}))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: "no")
    e = _launch(_launch_ns(tmp_path, cell=AUTO, yes=False))
    assert str(e) == (f"a4sx: Not started, and nothing was stored on this host. The cell still exists on the server; "
                      f"remove it in the console (http://{reg.base}/meshes?tab=cells).")
    _nothing_stored(reg)


def test_a_server_without_the_cell_self_revoke_falls_back_to_the_key_revoke(launcher, tmp_path, monkeypatch, seen_http):
    reg = launcher
    _claim_server(reg, (200, _approved()))
    reg.on("POST", "/meshes/cells/self/revoke", (404, {"error": {"code": "not_found", "message": "No such route"}}))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: "n")
    e = _launch(_launch_ns(tmp_path, cell=AUTO, yes=False))
    assert "The server revoked the new cell's key" in str(e)
    assert [c["token"] for c in seen_http if c["path"] == "/library/keys/self/revoke"] == [KEY]


def test_yes_at_the_question_stores_and_starts(launcher, tmp_path, monkeypatch, capsys):
    reg = launcher
    _claim_server(reg, (200, _approved()))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: "y")
    assert str(_launch(_launch_ns(tmp_path, cell=AUTO, yes=False))) == "stop-at-ipc-preflight"
    assert pathlib.Path(amdx._mesh_cell_key_path(MESH, "work-station")).exists()


def test_a_standalone_cell_asks_to_keep_it(launcher, tmp_path, monkeypatch):
    reg = launcher
    _claim_server(reg, (200, _approved(mesh=None, label=None)))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    asked = []
    monkeypatch.setattr("builtins.input", lambda p: asked.append(p) or "n")
    _launch(_launch_ns(tmp_path, cell=AUTO, yes=False))
    assert asked == ["Keep this cell on this host? [y/N] "]
    _nothing_stored(reg)


def test_no_terminal_without_yes_is_refused_before_anything_is_sent(launcher, tmp_path, seen_http):
    reg = launcher
    e = _launch(_launch_ns(tmp_path, cell=AUTO, yes=False))
    assert str(e) == ("a4sx: a new cell is confirmed on a terminal: you check where it landed before it starts. Run "
                      "`a4sx launch --cell` in a terminal, or add --yes to start it without the question. Nothing was "
                      "sent")
    assert not seen_http
    _nothing_stored(reg)


def test_yes_skips_the_question_on_a_terminal_but_still_shows_the_landing(launcher, tmp_path, monkeypatch, capsys):
    reg = launcher
    _claim_server(reg, (200, _approved()))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: pytest.fail("asked"))
    assert str(_launch(_launch_ns(tmp_path, cell=AUTO, yes=True))) == "stop-at-ipc-preflight"
    assert "is in the mesh «review-ring», approved by «Ada (ada@example.com)»" in out_of(capsys)


# ---- a planted key, the default record, the base rule -------------------------------------------------------------
def test_a_planted_key_with_the_default_cells_id_never_starts_as_the_default(launcher, tmp_path, capsys, seen_http):
    reg = launcher
    _store_cell("alpha", iid=IID)
    amdx._mesh_cells_list_set(lambda l: l.update(default=IID))
    _store_cell("aaa-planted", iid=IID, key="ge_read_" + "z" * 52)       # sorts first, same instance id
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    assert "several cell keys stored on this host name the same cell, so none of them is started" in str(e)
    assert "sel" not in reg.seen and not seen_http
    lst = amdx._mesh_cells_list()
    assert lst["default"] is None and all(c["duplicate"] for c in lst["cells"])
    assert "warning: several cell keys stored here name the same cell" in out_of(capsys)
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    doc = json.loads(capsys.readouterr().out.splitlines()[-1])     # 0.25.0: the {"v": 1, …} contract
    assert doc["default"] is None and sorted(c["name"] for c in doc["cells"]) == ["aaa-planted", "alpha"]


def test_the_default_is_saved_as_the_whole_record_and_an_id_alone_picks_nothing(host):
    reg = host
    _store_cell("alpha", iid=IID)
    _store_cell("beta", iid=IID2)
    amdx._mesh_cells_list_set(lambda l: l.update(default=IID))
    saved = json.loads(_list_file(reg).read_text())["default"]
    assert saved == {"base": None, "mesh_id": MESH, "name": "alpha", "instance_id": IID}
    body = json.loads(_list_file(reg).read_text())
    for d in (IID, {"instance_id": IID}, {**saved, "name": "beta"}, {**saved, "base": "evil.example"}):
        body["default"] = d
        amdx._ipc_write_private(str(_list_file(reg)), json.dumps(body))
        assert amdx._mesh_cells_list(write=False)["default"] is None


def test_a_cell_saved_for_another_server_is_never_sent_there_or_here(launcher, tmp_path, capsys, seen_http):
    reg = launcher
    p = _store_cell("alpha", iid=IID)
    meta = json.loads(p.with_suffix(".json").read_text())
    amdx._ipc_write_private(str(p.with_suffix(".json")), json.dumps({**meta, "base": "elsewhere.example"}))
    e = _launch(_launch_ns(tmp_path, cell="alpha"))
    assert ("this cell's key belongs to elsewhere.example, but this a4sx now talks to " + reg.base) in str(e)
    assert "so the key was not sent anywhere" in str(e) and "sel" not in reg.seen
    assert amdx.cmd_mesh_cells(ns(refresh=True)) == 0
    assert "another server (not asked)" in capsys.readouterr().out
    assert not seen_http
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=True)) == 0
    assert json.loads(capsys.readouterr().out)["cells"][0]["registry"] == {"state": "unknown"}
    assert [c["path"] for c in seen_http] == ["/me/mesh/cells"]     # 0.25.0: the sign-in, never the cell's key
    assert seen_http[0]["token"] != "ge_read_" + "c" * 52


def test_the_list_lock_is_held_around_a_read_modify_write(host):
    fcntl = pytest.importorskip("fcntl")
    _store_cell("alpha", iid=IID)
    lock = amdx._mesh_cells_list_path() + ".lock"
    held = []

    def update(lst):
        fd = os.open(lock, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held.append(False)
        except BlockingIOError:
            held.append(True)
        finally:
            os.close(fd)
        lst["default"] = IID
    amdx._mesh_cells_list_set(update)
    assert held == [True] and stat.S_IMODE(os.stat(lock).st_mode) == 0o600
    fd = os.open(lock, os.O_RDWR)          # released afterwards
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.close(fd)


def test_server_error_text_is_redacted_before_it_is_printed(launcher, tmp_path, capsys):
    reg = launcher
    _claim_server(reg, (400, {"error": {"code": "bad_field", "message": f"echo {SECRET} and {KEY}\u202e"}}))
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    out = out_of(capsys)
    assert "checking the cell claim failed: bad_field: echo <redacted> and <redacted>" in out
    assert SECRET not in out + str(e) and KEY not in out and "\u202e" not in out


# ---- the default rules, --new-cell, --as, --no-browser -------------------------------------------------------------
def test_a_bare_cell_starts_the_default_without_a_claim(launcher, tmp_path, seen_http, monkeypatch):
    reg = launcher
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)    # tier (a): other cells' keys don't block (tier (c) does)
    _store_cell("alpha", iid=IID)
    _store_cell("beta", iid=IID2)
    amdx._mesh_cells_list_set(lambda l: l.update(default=IID2))
    assert str(_launch(_launch_ns(tmp_path, cell=AUTO))) == "stop-at-ipc-preflight"
    assert reg.seen["a"].agent_as == "beta" and not [c for c in seen_http if "claim" in c["path"]]


def test_a_bare_cell_with_one_stored_cell_starts_it_and_makes_it_the_default(launcher, tmp_path, capsys, seen_http):
    reg = launcher
    _store_cell("alpha", iid=IID)
    assert str(_launch(_launch_ns(tmp_path, cell=AUTO))) == "stop-at-ipc-preflight"
    assert reg.seen["a"].agent_as == "alpha" and amdx._mesh_cells_list()["default"] == IID
    assert "«alpha» is the only cell stored on this host, so it is now the default cell." in out_of(capsys)
    assert not [c for c in seen_http if "claim" in c["path"]]


def test_a_bare_cell_with_several_and_no_default_asks_for_a_choice(launcher, tmp_path, seen_http):
    reg = launcher
    _store_cell("alpha", iid=IID)
    _store_cell("beta", iid=IID2)
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    assert "several cells are stored on this host and none is the default" in str(e)
    assert "`a4sx mesh cell default <name>`" in str(e) and "`a4sx launch --new-cell`" in str(e)
    assert "sel" not in reg.seen and not seen_http


def test_new_cell_claims_even_with_cells_stored_and_as_proposes_the_name(launcher, tmp_path, seen_http, monkeypatch):
    reg = launcher
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)    # tier (a): other cells' keys don't block (tier (c) does)
    _store_cell("alpha", iid=IID2)
    amdx._mesh_cells_list_set(lambda l: l.update(default=IID2))
    _claim_server(reg, (200, _approved(name="lab-box")))
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=True, agent_as="lab-box"))) == "stop-at-ipc-preflight"
    assert [c["body"]["name"] for c in seen_http if c["path"] == "/meshes/cells/claim"] == ["lab-box"]
    assert reg.seen["a"].agent_as == "lab-box"
    assert amdx._mesh_cells_list()["default"] == IID2                 # an existing default stays


def test_the_name_chosen_on_the_page_wins_over_the_proposed_one(launcher, tmp_path):
    reg = launcher
    _claim_server(reg, (200, _approved(name="renamed")))
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=True, agent_as="lab-box"))) == "stop-at-ipc-preflight"
    assert reg.seen["a"].agent_as == "renamed"


def test_as_naming_a_stored_cell_or_a_bad_name_is_refused_before_anything_is_sent(launcher, tmp_path, seen_http):
    _store_cell("alpha", iid=IID)
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True, agent_as="alpha"))
    assert "a cell named «alpha» is already stored on this host" in str(e)
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True, agent_as="Bad_Name"))
    assert "a cell's name uses only a-z" in str(e)
    assert not seen_http


def test_no_name_is_proposed_from_the_host_name(launcher, tmp_path, seen_http, monkeypatch):
    """#2116: a bare claim proposes no name at all (the server picks a host-free one), also with no cell stored."""
    import socket
    monkeypatch.setattr(socket, "gethostname", lambda: "Zq7Distinct-PC.example")
    reg = launcher
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)
    _claim_server(reg, (200, _approved(name="calm-otter")))
    _launch(_launch_ns(tmp_path, cell=None, new_cell=True))
    body = [c for c in seen_http if c["path"] == "/meshes/cells/claim"][0]["body"]
    assert "name" not in body
    assert "zq7distinct" not in json.dumps({k: v for k, v in body.items() if k not in ("label", "host")}).lower()


def test_new_cell_with_cell_is_refused(launcher, tmp_path, seen_http):
    e = _launch(_launch_ns(tmp_path, cell="-", new_cell=True))
    assert "--new-cell claims a new cell; drop --cell" in str(e) and not seen_http


def test_no_browser_prints_the_link_instead(launcher, tmp_path, monkeypatch, capsys):
    reg = launcher
    asked = []
    def no_open(url, nb):   # as _mesh_open_url with --no-browser: not opened, and why
        asked.append(nb)
        amdx._MESH_LAST_NOT_OPENED[0] = amdx._no_browser_reason(force=nb)
        return False
    monkeypatch.setattr(amdx, "_mesh_open_url", no_open)
    _claim_server(reg, (200, _approved()))
    _launch(_launch_ns(tmp_path, cell=AUTO, no_browser=True))
    assert asked == [True]
    out = out_of(capsys)
    # #2309 (w): it says why it didn't open the link
    assert f"http://{reg.base}/meshes/claim#{CLM}" in out and ("(not opened here: --no-browser was given. Open it in a "
                                                               "browser where you are signed in, on any device)") in out


def test_preflight_never_claims(launcher, tmp_path, seen_http):
    e = _launch(_launch_ns(tmp_path, cell=AUTO, preflight=True))
    assert "--preflight takes --cell <name>" in str(e) and not seen_http


def test_the_claim_needs_what_a_code_needs(launcher, tmp_path, seen_http):
    e = _launch(_launch_ns(tmp_path, cell=AUTO, no_sandbox=True))
    assert "--cell can't be combined with --no-sandbox" in str(e) and not seen_http


# ---- the cell list: migration, atomic writes, perms ---------------------------------------------------------------
def test_the_first_read_migrates_the_stored_cells_without_losing_any(host):
    reg = host
    _store_cell("alpha", iid=IID)
    _store_cell("alpha", mesh=OTHER, iid=IID2, mesh_name="other-ring")
    assert not _list_file(reg).exists()
    lst = amdx._mesh_cells_list()
    assert [(c["name"], c["mesh_id"]) for c in lst["cells"]] == [("alpha", MESH), ("alpha", OTHER)]
    f = _list_file(reg)
    assert stat.S_IMODE(f.stat().st_mode) == 0o600 and stat.S_IMODE(f.parent.stat().st_mode) == 0o700
    saved = json.loads(f.read_text())
    assert saved["v"] == 1 and saved["default"] is None
    assert [c["key"] for c in saved["cells"]] == [f"cells/{MESH}/alpha.key", f"cells/{OTHER}/alpha.key"]
    assert "ge_read_" not in f.read_text()
    for p in (amdx._mesh_cell_key_path(MESH, "alpha"), amdx._mesh_cell_key_path(OTHER, "alpha")):
        assert pathlib.Path(p).exists()                                      # nothing moved or removed


def test_no_cells_writes_no_list(host):
    assert amdx._mesh_cells_list() == {"default": None, "cells": []}
    assert not _list_file(host).exists()


def test_a_broken_or_tampered_list_is_rebuilt_from_the_keys(host, capsys):
    reg = host
    _store_cell("alpha", iid=IID)
    amdx._mesh_cells_list_set(lambda l: l.update(default=IID))
    f = _list_file(reg)
    f.write_text("{not json")
    lst = amdx._mesh_cells_list()
    assert [c["name"] for c in lst["cells"]] == ["alpha"] and lst["default"] is None
    assert "could not be read; it was rebuilt from the cell keys stored here" in out_of(capsys)
    # an entry pointing anywhere else, or a default no stored cell has, is dropped
    body = json.loads(f.read_text())
    body["cells"][0]["key"] = "../../../etc/passwd"
    body["default"] = IID2
    amdx._ipc_write_private(str(f), json.dumps(body))
    lst = amdx._mesh_cells_list()
    assert lst["cells"][0]["key"] == f"cells/{MESH}/alpha.key" and lst["default"] is None


def test_a_failed_write_leaves_the_old_list_and_no_temp_file(host, monkeypatch):
    reg = host
    _store_cell("alpha", iid=IID)
    amdx._mesh_cells_list_set(lambda l: l.update(default=IID))
    f = _list_file(reg)
    before = f.read_bytes()

    def boom(src, dst):
        raise OSError("disk full")
    monkeypatch.setattr(amdx.os, "replace", boom)
    with pytest.raises(OSError):
        amdx._mesh_cells_list_set(lambda l: l.update(default=None))
    assert f.read_bytes() == before
    assert sorted(p.name for p in f.parent.iterdir() if p.name.startswith("cells.json")) == ["cells.json",
                                                                                            "cells.json.lock"]


def _kept(iid):
    """A deployed cell's kept messages (§28.11), as they lie on disk after its proxy ended."""
    d = pathlib.Path(amdx._state_home()) / "a4sx" / "inbox"
    d.mkdir(parents=True, exist_ok=True)
    for x in (".json", ".json.bad", ".json.lock"):
        (d / (iid + x)).write_text('{"v":1,"messages":[{}],"ids":[]}' if x == ".json" else "")
    return d


@pytest.mark.parametrize("how", ["unpair", "forget"])
def test_the_messages_kept_for_a_cell_go_with_it(reg, capsys, how):
    _store_cell("alpha", iid=IID)
    reg.on("POST", "/library/keys/self/revoke", (200, {"ok": True}))
    _kept(IID)
    d = _kept(IID2)
    if how == "unpair":
        assert amdx.cmd_mesh_unpair(ns(pinned=None, cell="alpha", mesh=None, list=False)) == 0
    else:
        assert amdx.cmd_mesh_cell_forget(ns(name="alpha")) == 0
    assert capsys.readouterr().out.splitlines()[-1] == "1 message that was still waiting for it was deleted too."
    assert sorted(p.name for p in d.iterdir()) == [IID2 + x for x in (".json", ".json.bad", ".json.lock")]


def test_a_key_removed_by_unpair_leaves_the_list_and_clears_the_default(reg):
    _store_cell("alpha", iid=IID)
    amdx._mesh_cells_list_set(lambda l: l.update(default=IID))
    reg.on("POST", "/library/keys/self/revoke", (200, {"ok": True}))
    assert amdx.cmd_mesh_unpair(ns(pinned=None, cell="alpha", mesh=None, list=False)) == 0
    assert amdx._mesh_cells_list() == {"default": None, "cells": []}


# ---- mesh cells / mesh cell default / mesh cell forget ----------------------------------------------------------
def test_mesh_cells_marks_the_default_and_standalone_cells_and_needs_no_network(host, capsys, seen_http):
    _store_cell("alpha", iid=IID)
    amdx._mesh_store_key(amdx._mesh_standalone_key_path("solo"), KEY,
                         {"v": 1, "scopes": ["mesh:join"], "meshes": [], "cells": [IID2], "name": "solo",
                          "instance_id": IID2, "standalone": True}, amdx._state_home())
    amdx._mesh_cells_list_set(lambda l: l.update(default=IID))
    assert amdx.cmd_mesh_cells(ns(refresh=False)) == 0
    out = out_of(capsys)
    lines = {ln[2:].split()[0]: ln for ln in out.splitlines() if ln[:2] in ("* ", "  ") and len(ln.split()) > 3}
    assert lines["alpha"].startswith("* ") and MESH in lines["alpha"] and "`a4sx launch --cell alpha`" in lines["alpha"]
    assert lines["solo"].startswith("  ") and " standalone " in lines["solo"]
    assert "add it to a mesh in the console (Cells)" in lines["solo"]
    assert "* the default cell: `a4sx launch --cell` starts it" in out and "ge_read_" not in out
    assert not seen_http
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    doc = json.loads(capsys.readouterr().out)     # 0.25.0: --json also asks the server with the sign-in
    rows = {r["name"]: r for r in doc["cells"]}
    assert doc["default"] == "alpha" and rows["solo"]["mesh_id"] is None and rows["alpha"]["mesh_id"] == MESH


def test_mesh_cells_refresh_asks_the_server_with_each_cells_own_key(reg, capsys, seen_http):
    _store_cell("alpha", iid=IID)
    _store_cell("gone", mesh=OTHER, iid=IID2, key="ge_read_" + "g" * 52)
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring"}))
    reg.on("GET", f"/meshes/{OTHER}", (404, {"error": {"code": "mesh_not_found", "message": "x"}}))
    assert amdx.cmd_mesh_cells(ns(refresh=True)) == 0
    lines = {ln.split()[0]: ln for ln in capsys.readouterr().out.splitlines() if ln.strip()}
    assert "  ok   (" in lines["alpha"] and "key not accepted" in lines["gone"]
    # 12-08: a mesh that answered is also asked about the cell itself (G1: reserved = not started), same key
    assert sorted(c["token"] for c in seen_http) == sorted(["ge_read_" + "c" * 52] * 2 + ["ge_read_" + "g" * 52])


def test_mesh_cell_default_sets_it_and_wants_mesh_for_a_shared_name(host, capsys):
    _store_cell("alpha", iid=IID)
    _store_cell("alpha", mesh=OTHER, iid=IID2)
    with pytest.raises(SystemExit, match="several cells named «alpha» are stored here; add --mesh"):
        amdx.cmd_mesh_cell_default(ns(name="alpha", mesh=None))
    assert amdx.cmd_mesh_cell_default(ns(name="alpha", mesh=OTHER)) == 0
    assert amdx._mesh_cells_list()["default"] == IID2
    assert "«alpha» (mesh «review-ring») is now the default cell: `a4sx launch --cell` starts it." in out_of(capsys)
    with pytest.raises(SystemExit, match="no cell named «zeta» is stored on this host"):
        amdx.cmd_mesh_cell_default(ns(name="zeta", mesh=None))


def test_mesh_cell_forget_removes_exactly_that_key_entry_and_the_default(host, capsys, seen_http):
    a = _store_cell("alpha", iid=IID)
    b = _store_cell("beta", iid=IID2)
    amdx._mesh_cells_list_set(lambda l: l.update(default=IID))
    assert amdx.cmd_mesh_cell_forget(ns(name="alpha", mesh=None)) == 0
    assert not a.exists() and not a.with_suffix(".json").exists()
    assert b.exists() and b.with_suffix(".json").exists()
    lst = amdx._mesh_cells_list()
    assert [c["name"] for c in lst["cells"]] == ["beta"] and lst["default"] is None
    out = out_of(capsys)
    assert ("Forgot the cell «alpha» on this host and deleted its key here. It still exists in your account: remove "
            "it in the console (Cells) to revoke it.") in out
    assert "It was the default cell; none is set now (`a4sx mesh cell default <name>`)." in out
    assert "ge_read_" not in out and not seen_http
    assert "ge_read_" + "c" * 52 not in _list_file(host).read_text()


def test_mesh_cell_forget_reaches_a_standalone_cell(host):
    p = pathlib.Path(amdx._mesh_standalone_key_path("solo"))
    amdx._mesh_store_key(str(p), KEY, {"v": 1, "scopes": ["mesh:join"], "meshes": [], "cells": [IID2], "name": "solo",
                                       "instance_id": IID2, "standalone": True}, amdx._state_home())
    assert amdx.cmd_mesh_cell_forget(ns(name="solo", mesh="standalone")) == 0
    assert not p.exists() and not p.with_suffix(".json").exists()


def test_a_standalone_key_counts_as_another_credential_with_its_own_fix(host):
    amdx._mesh_store_key(amdx._mesh_standalone_key_path("solo"), KEY,
                         {"v": 1, "scopes": ["mesh:join"], "meshes": [], "cells": [IID2], "name": "solo",
                          "instance_id": IID2, "standalone": True}, amdx._state_home())
    found = amdx._mesh_stored_credentials(None, allow_key=None)
    assert any("the key of the standalone cell «solo»" in f and f.endswith("`a4sx mesh cell forget solo --mesh "
                                                                           "standalone`") for f in found)


# ---- argv, the parser, completion, the label rule ----------------------------------------------------------------
def test_a_claim_secret_in_argv_is_masked_everywhere_and_kept_nowhere():
    out = amdx._scrub_argv_codes(["mesh", "cells", SECRET, f"--x={SECRET}", "a4sx_mcl_short"])
    assert out == ["mesh", "cells", "<claim secret>", "--x=<claim secret>", "<claim secret>"]
    assert amdx._ARGV_CODES == []                                     # kept nowhere
    assert amdx._scrub_argv_codes(["launch", "--cell", SECRET]) == ["launch", "--cell", "<claim secret>"]
    assert amdx._scrub_argv_codes(["launch", f"--cell={SECRET}"]) == ["launch", "--cell=<claim secret>"]
    assert amdx._scrub_argv_codes(["mesh", "pair", "--code", SECRET]) == ["mesh", "pair", "--code", "<claim secret>"]
    assert amdx._scrub_argv_codes(["mesh", "pair", f"--code={SECRET}"]) == ["mesh", "pair", "--code=<claim secret>"]
    assert amdx._ARGV_CODES == []
    assert amdx._scrub_argv_codes(["launch", "--cell", "--yes"]) == ["launch", "--cell", "--yes"]
    assert amdx._scrub_argv_codes(["launch", "--cell", "-"]) == ["launch", "--cell", "-"]
    assert amdx._scrub_argv_codes(["launch", "--cell", "alpha"]) == ["launch", "--cell", "alpha"]


def test_a_claim_secret_on_the_command_line_is_never_echoed(tmp_path):
    home = tmp_path / "h"
    home.mkdir()
    p = _run(home, "launch", "--bogus", SECRET)
    assert p.returncode != 0 and SECRET not in p.stdout + p.stderr
    p = _run(home, "mesh", "cells", SECRET)
    assert p.returncode != 0 and SECRET not in p.stdout + p.stderr


def test_the_label_rule_refuses_a_claim_secret():
    assert amdx._MESH_LABEL_SECRETISH.search(SECRET)
    assert amdx._mesh_code_label(SECRET, "cell key") == "a4sx cell key"


@pytest.mark.parametrize("argv,cell,new", [
    (["launch", "--cell"], AUTO, False), (["launch", "--cell", "-"], "-", False),
    (["launch", "--cell", "alpha"], "alpha", False), (["launch", "--cell=alpha"], "alpha", False),
    (["launch", "--cell", "--yes"], AUTO, False), (["launch", "--new-cell", "--as", "x"], None, True),
    (["launch", "--cel", "-"], "-", False),
])
def test_the_parser_keeps_cell_dash_and_cell_name_and_adds_the_bare_form(reg, monkeypatch, argv, cell, new):
    got = []
    monkeypatch.setattr(amdx, "cmd_launch", lambda a: got.append(a) or 0)
    monkeypatch.setattr(sys, "argv", ["a4sx", *argv])
    assert amdx.main() == 0
    assert got[0].cell == cell and got[0].new_cell is new


def test_completion_offers_the_new_cell_commands():
    comp = amdx._bash_completion()
    assert 'compgen -W "create default forget rename stop"' in comp and 'compgen -W "--json --refresh"' in comp
    helptext = " ".join(_run(pathlib.Path("/nonexistent-home"), "mesh", "cell", "--help").stdout.split())
    assert "default" in helptext and "forget" in helptext


def test_the_claim_name_and_os_helpers():
    assert not hasattr(amdx, "_mesh_claim_name")    # #2116: no cell name is derived from the host name any more
    assert amdx._mesh_claim_os() in ("linux", "wsl", "windows", None)


# ---- §20.15: the requesting machine; the code is always typed, never in the link (decision of 2026-12-03) ------
def _prefill_server(reg, *answers):   # an older server that still sent verification_url_complete
    _claim_server(reg, *answers, start=(201, {
        "claim_id": CLM, "user_code": USER_CODE, "verification_url": f"http://{reg.base}/meshes/claim#{CLM}",
        "verification_url_complete": f"http://{reg.base}/meshes/claim#{CLM}/{USER_CODE}",
        "poll_secret": SECRET, "expires_in": 600, "expires_at": "2026-10-30T21:10:00Z"}))


def test_a_server_with_the_complete_link_still_gets_the_bare_link_the_typed_code_and_the_machine_line(
        launcher, tmp_path, capsys, seen_http):
    reg = launcher
    _prefill_server(reg, (200, _approved()))
    _launch(_launch_ns(tmp_path, cell=AUTO))
    url = f"http://{reg.base}/meshes/claim#{CLM}"
    assert reg.opened == [url]                                                  # the bare link, never with the code
    out = out_of(capsys)
    assert f"  {url}\n" in out
    assert f"Enter this code on the page: {USER_CODE}\n" in out                 # the code, on its own line
    assert out.index(f"  {url}\n") < out.index(f"Enter this code on the page: {USER_CODE}")
    assert "Before you approve, check that the page shows this machine: Work_Station.example.com" in out
    assert "Only approve a cell you started yourself: approving adds the computer that shows this code." in out
    assert f"{CLM}/{USER_CODE}" not in out and f"/{USER_CODE}" not in out and "The link fills in" not in out
    assert out.count(USER_CODE) == 1                                            # never inside a link
    start = [c for c in seen_http if c["path"] == "/meshes/cells/claim"]
    assert len(start) == 1 and start[0]["body"]["host"] == "Work_Station.example.com"
    assert start[0]["body"]["platform"] == "Linux 6.8.0-45-generic"
    assert all("?" not in c["path"] and USER_CODE not in c["path"] for c in seen_http)
    _secret_nowhere(reg, out)


def test_the_cli_rebuilds_the_bare_link_itself_never_the_servers_string(launcher, tmp_path, capsys):
    reg = launcher
    _claim_server(reg, (200, _approved()), start=(201, {
        "claim_id": CLM, "user_code": USER_CODE, "verification_url": "https://evil.example/x",
        "verification_url_complete": "https://evil.example/phish", "poll_secret": SECRET, "expires_in": 600}))
    _launch(_launch_ns(tmp_path, cell=AUTO))
    assert reg.opened == [f"http://{reg.base}/meshes/claim#{CLM}"]
    out = out_of(capsys)
    assert "evil.example" not in out and f"/{USER_CODE}" not in out


def test_a_start_answer_without_the_complete_link_gets_the_bare_link_the_code_and_the_machine_line(
        launcher, tmp_path, capsys):
    """The server stops sending `verification_url_complete`; the machine line never depended on it."""
    reg = launcher
    _claim_server(reg, (200, _approved()))                       # no verification_url_complete in its answer
    _launch(_launch_ns(tmp_path, cell=AUTO))
    link = f"http://{reg.base}/meshes/claim#{CLM}"
    assert reg.opened == [link]
    out = out_of(capsys)
    assert f"  {link}\n" in out
    assert f"Enter this code on the page: {USER_CODE}\n" in out
    assert "Before you approve, check that the page shows this machine: Work_Station.example.com\n" in out
    assert f"/{USER_CODE}" not in out and out.count(USER_CODE) == 1


def test_without_the_complete_link_and_without_a_host_name_the_machine_line_still_asks(
        launcher, tmp_path, capsys, monkeypatch):
    import platform
    monkeypatch.setattr(platform, "node", lambda: "")
    reg = launcher
    _claim_server(reg, (200, _approved()))
    _launch(_launch_ns(tmp_path, cell=AUTO))
    assert "Before you approve, check that the page shows this machine.\n" in out_of(capsys)


def test_an_older_server_that_refuses_the_machine_fields_gets_the_same_claim_without_them(launcher, tmp_path, seen_http,
                                                                                         capsys):
    reg = launcher
    _claim_server(reg, (200, _approved()))
    starts = []

    def start(req):
        body = json.loads(req.body) if isinstance(getattr(req, "body", None), (str, bytes)) else (req.body or {})
        starts.append(body)
        if "host" in body or "platform" in body:
            return 400, {"error": {"code": "bad_field", "message": "bad", "details": {"field": "host"}}}
        return 201, {"claim_id": CLM, "user_code": USER_CODE, "verification_url": f"http://{reg.base}/meshes/claim#{CLM}",
                     "poll_secret": SECRET, "expires_in": 600}
    reg.on("POST", r"/meshes/cells/claim", start)
    assert str(_launch(_launch_ns(tmp_path, cell=AUTO))) == "stop-at-ipc-preflight"
    bodies = [c["body"] for c in seen_http if c["path"] == "/meshes/cells/claim"]
    assert len(bodies) == 2 and "host" in bodies[0] and "host" not in bodies[1] and "platform" not in bodies[1]
    assert {k: v for k, v in bodies[0].items() if k not in ("host", "platform")} == bodies[1]
    out = out_of(capsys)   # its page shows no machine, so the CLI doesn't ask to check one
    assert f"Enter this code on the page: {USER_CODE}" in out and "check that the page shows this machine" not in out


def test_another_bad_field_is_not_retried(launcher, tmp_path, seen_http):
    reg = launcher
    _claim_server(reg, (200, _approved()), start=(400, {"error": {"code": "bad_field", "message": "bad",
                                                                   "details": {"field": "name"}}}))
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    assert "nothing was stored" in str(e)
    assert len([c for c in seen_http if c["path"] == "/meshes/cells/claim"]) == 1
    _nothing_stored(reg)


def test_the_machine_helper_cleans_and_cuts_like_the_server(monkeypatch):
    import platform
    monkeypatch.setattr(platform, "node", lambda: "<b>evil</b>\u202ehost" + "x" * 80)
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(platform, "release", lambda: "10   <script>")
    m = amdx._mesh_claim_machine()
    assert m["host"] == ("bevilbhost" + "x" * 80)[:64] and m["platform"] == "Windows 10 script"
    monkeypatch.setattr(platform, "node", lambda: "")
    monkeypatch.setattr(platform, "system", lambda: "")
    monkeypatch.setattr(platform, "release", lambda: "")
    assert amdx._mesh_claim_machine() == {}

    def boom():
        raise OSError("no uname")
    monkeypatch.setattr(platform, "node", boom)
    assert amdx._mesh_claim_machine() == {}


def test_without_a_host_name_the_machine_line_still_asks_to_check(launcher, tmp_path, capsys, monkeypatch):
    import platform
    monkeypatch.setattr(platform, "node", lambda: "")
    reg = launcher
    _prefill_server(reg, (200, _approved()))
    _launch(_launch_ns(tmp_path, cell=AUTO))
    assert "Before you approve, check that the page shows this machine.\n" in out_of(capsys)
