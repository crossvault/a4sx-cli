"""`launch` with `--mesh`: a new cell in another mesh is given back before anything is stored.

A pasted cell code and a cell made with a provisioning token are compared too, with or without `--yes`.
With `--yes` nobody is asked "Start this cell?", so the mesh is compared by its id as soon as the approval is in: the
new cell is removed again with its own key, and this computer keeps nothing of it. Without `--mesh` there is nothing
to compare, and without `--yes` the person is asked as before.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import signal
import subprocess
import sys
import threading

import pytest

from tests.test_cli_launch_join_pnp import INVITE, _old_server
from tests.test_cli_mesh_cell_claim import (AUTO, KEY, _approved, _claim_server, _host_name, _launch_ns,  # noqa: F401
                                            _list_file, _nothing_stored, seen_http)
from tests.test_cli_mesh_cell_first import (CELL_KEY, CODE, REDEEM, _cell_path, _empty_xdg, _launch,  # noqa: F401
                                            _no_argv_codes, _redeem_ok, _store_cell, launcher)
from tests.test_cli_cell_start_elsewhere import HERE, LOCATE, _here_ok, _loc
from tests.test_cli_mesh_registry import MESH, OTHER, amdx, host, ns, out_of, reg  # noqa: F401
from tests.test_cli_mesh_provision_token import PROVISION, _provisioned, _token_file

ROOT = pathlib.Path(__file__).resolve().parents[1]
REVOKE = "/meshes/cells/self/revoke"
REMOVED = ("a4sx: --mesh asked for {want}, but the browser approved {got}; with --yes nothing was stored and the new "
           "cell's key was revoked")
KEPT = ("a4sx: --mesh asked for {want}, but the browser approved {got}; with --yes nothing was stored (revoking the "
        "unused key on the server failed: remove the cell «work-station» on its mesh's Cells tab in the console)")
NO_MESH_KEPT = ("a4sx: This cell was approved without a mesh, not for «{want}». It wasn't stored here, and a4sx couldn't "
                "confirm that it was removed. Remove it in the mesh console, http://{base}/meshes?tab=cells.")


def _files(reg):  # noqa: F811
    root = reg.home / "state" / "a4sx"
    return {str(p): p.read_bytes() for p in root.rglob("*") if p.is_file() and p.suffix != ".lock"}


def _revokes(seen):
    return [c["token"] for c in seen if c["path"].endswith("/self/revoke")]


@pytest.mark.parametrize("how", [{"cell": AUTO}, {"cell": None, "new_cell": True}])
@pytest.mark.parametrize("answer,got", [
    (_approved(mesh=OTHER), f"mesh {OTHER}"),                       # the wanted mesh's name, another id
    (_approved(mesh=OTHER, mesh_name=MESH), f"mesh {OTHER}"),       # its name is the wanted id
    (_approved(mesh=None), "standalone"),
])
@pytest.mark.parametrize("revoked", [True, False])
def test_with_yes_another_mesh_stores_and_starts_nothing(launcher, tmp_path, capsys, monkeypatch, seen_http, how,
                                                         answer, got, revoked):
    reg = launcher  # noqa: F811
    _claim_server(reg, (200, answer))
    at_revoke = []

    def revoke(_req):   # whatever ends the program from here on, nothing of the cell is on this computer yet
        _nothing_stored(reg)
        at_revoke.append(any(KEY.encode() in b for b in _files(reg).values()))
        return (200, {"status": "revoked"}) if revoked else (500, {"error": {"code": "internal"}})
    reg.on("POST", REVOKE, revoke)
    never = []
    for fn in ("_mesh_store_key", "_mesh_cells_list_set", "_mesh_claim_keep_stored_key", "_mesh_hub_only_note"):
        monkeypatch.setattr(amdx, fn, lambda *a, _fn=fn, **k: never.append(_fn))
    e = _launch(_launch_ns(tmp_path, mesh=MESH, **how))
    text = REMOVED if revoked else KEPT if answer["mesh_id"] else NO_MESH_KEPT
    assert str(e) == text.format(want=MESH, got=got, base=reg.base)
    assert never == [] and at_revoke == [False] and _revokes(seen_http) == [KEY]
    _nothing_stored(reg)
    out = out_of(capsys)
    assert "sel" not in reg.seen and "is stored" not in out and "launch --cell work-station" not in out
    assert "the cell «work-station»" in out                        # where it landed is still said


def test_the_error_of_an_older_server_without_the_cells_own_revoke(launcher, tmp_path, seen_http):
    reg = launcher  # noqa: F811
    _claim_server(reg, (200, _approved(mesh=OTHER)))
    reg.on("POST", REVOKE, (404, {"error": {"code": "not_found", "message": "No such route"}}))
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh=MESH))
    assert str(e) == REMOVED.format(want=MESH, got=f"mesh {OTHER}")
    assert [c["token"] for c in seen_http if c["path"] == "/library/keys/self/revoke"] == [KEY]
    _nothing_stored(reg)


def test_ctrl_c_while_it_is_given_back_stores_nothing(launcher, tmp_path, monkeypatch):
    reg = launcher  # noqa: F811
    _claim_server(reg, (200, _approved(mesh=OTHER)))
    real, n = amdx._mesh_cell_revoke_new, []

    def revoke(base, key):
        n.append(key)
        if len(n) == 1:
            raise KeyboardInterrupt
        return real(base, key)
    monkeypatch.setattr(amdx, "_mesh_cell_revoke_new", revoke)
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh=MESH))
    assert "nothing was stored on this host. The server revoked the new cell's key" in str(e) and n == [KEY, KEY]
    _nothing_stored(reg)


@pytest.mark.parametrize("stored_in", [MESH, OTHER])
def test_a_cell_another_launch_stored_meanwhile_isnt_touched(launcher, tmp_path, seen_http, stored_in):
    """Two launches at once, both named work-station: the other one's cell arrives while this claim is waiting."""
    reg = launcher  # noqa: F811
    _claim_server(reg)
    seen = {}

    def poll(_req):
        if not seen:
            _store_cell("work-station", mesh=stored_in, iid="ins_" + "7" * 32)
            amdx._mesh_cells_list()
            seen.update(_files(reg))
        return 200, _approved(mesh=OTHER)
    reg.on("GET", r"/meshes/cells/claim/clm_[0-9a-f]+", poll)
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh=MESH))
    assert str(e) == REMOVED.format(want=MESH, got=f"mesh {OTHER}")
    assert seen and _files(reg) == seen and _revokes(seen_http) == [KEY]
    assert CELL_KEY not in [c["token"] for c in seen_http]          # the other cell's key isn't even asked about


def test_the_right_mesh_still_starts_and_is_kept(launcher, tmp_path, seen_http):
    reg = launcher  # noqa: F811
    _claim_server(reg, (200, _approved()))
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh=MESH))) == "stop-at-ipc-preflight"
    assert [c["mesh_id"] for c in json.loads(_list_file(reg).read_text())["cells"]] == [MESH] and _revokes(seen_http) == []


def test_yes_without_mesh_takes_the_mesh_that_was_approved(launcher, tmp_path, seen_http):
    reg = launcher  # noqa: F811
    _claim_server(reg, (200, _approved(mesh=OTHER)))
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=True))) == "stop-at-ipc-preflight"
    assert [c["mesh_id"] for c in json.loads(_list_file(reg).read_text())["cells"]] == [OTHER] and _revokes(seen_http) == []


@pytest.mark.parametrize("answer", ["y", "n"])
def test_without_yes_the_person_still_decides(launcher, tmp_path, capsys, monkeypatch, seen_http, answer):
    reg = launcher  # noqa: F811
    _claim_server(reg, (200, _approved(mesh=OTHER)))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: answer)
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh=MESH, yes=False))
    assert f"you named {MESH} with --mesh, but the cell was added to the mesh above" in out_of(capsys)
    if answer == "y":
        assert str(e) == "stop-at-ipc-preflight" and _revokes(seen_http) == []
    else:
        assert _revokes(seen_http) == [KEY]
        _nothing_stored(reg)


def test_mesh_cell_claim_says_the_same(launcher, capsys):
    reg = launcher  # noqa: F811
    _claim_server(reg, (200, _approved(mesh=OTHER)))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_claim(ns(mesh=MESH, yes=True, agent_as=None, no_browser=True, json=False))
    assert str(e.value) == REMOVED.format(want=MESH, got=f"mesh {OTHER}")
    _nothing_stored(reg)


# ---- a pasted cell code, and a cell made with a provisioning token -----------------------------------------------
CODE_REMOVED = ("a4sx: This code is for a cell in the mesh «{got}», not in «{want}». The cell was removed again, and "
                "nothing was stored. The code is used up; get a new one for the mesh you want.")
CODE_KEPT = ("a4sx: This code is for a cell in the mesh «{got}», not in «{want}». The cell wasn't stored here, and a4sx "
             "couldn't confirm that it was removed. Remove it in the mesh console, http://{base}/meshes?tab=cells. The "
             "code is used up; get a new one for the mesh you want.")
MADE_REMOVED = ("a4sx: The server created this cell in the mesh «{got}», not in «{want}». It was removed again, and "
                "nothing was stored.")
MADE_KEPT = ("a4sx: The server created this cell in the mesh «{got}», not in «{want}». It wasn't stored here, and a4sx "
             "couldn't confirm that it was removed. Remove it in the mesh console, http://{base}/meshes?tab=cells.")


def _code_server(reg, revoked=True, **over):  # noqa: F811
    reg.on("POST", REDEEM, _redeem_ok(**over))
    at_revoke = []

    def revoke(_req):
        _nothing_stored(reg)
        at_revoke.append(any(CELL_KEY.encode() in b for b in _files(reg).values()))
        return (200, {"status": "revoked"}) if revoked else (500, {"error": {"code": "internal"}})
    reg.on("POST", REVOKE, revoke)
    for m in (MESH, OTHER):
        reg.on("GET", f"/meshes/{m}", (200, {"mesh_id": m, "name": "review-ring"}))
    return at_revoke


@pytest.mark.parametrize("how", ["-", CODE])
@pytest.mark.parametrize("yes", [True, False])
@pytest.mark.parametrize("revoked", [True, False])
@pytest.mark.parametrize("mesh_name", ["review-ring", OTHER])
def test_a_code_for_another_mesh_stores_and_starts_nothing(launcher, tmp_path, capsys, monkeypatch, seen_http, how, yes,
                                                           revoked, mesh_name):
    reg = launcher  # noqa: F811
    at_revoke = _code_server(reg, revoked, mesh_name=mesh_name)
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    monkeypatch.setattr(amdx, "_mesh_cell_store_reply", lambda *a, **k: pytest.fail("stored"))
    e = _launch(_launch_ns(tmp_path, cell=how, mesh=OTHER, yes=yes))
    assert str(e) == (CODE_REMOVED if revoked else CODE_KEPT).format(got=MESH, want=OTHER, base=reg.base)
    assert at_revoke == [False] and _revokes(seen_http) == [CELL_KEY] and "sel" not in reg.seen
    _nothing_stored(reg)
    assert CODE not in out_of(capsys) + str(e) and [c.path for c in reg.calls].count(REDEEM) == 1


@pytest.mark.parametrize("mesh", [MESH, None])
def test_a_code_for_the_right_mesh_or_without_one_starts(launcher, tmp_path, monkeypatch, seen_http, mesh):
    reg = launcher  # noqa: F811
    _code_server(reg)
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    assert str(_launch(_launch_ns(tmp_path, cell="-", mesh=mesh))) == "stop-at-ipc-preflight"
    assert _revokes(seen_http) == [] and _cell_path().read_text().strip() == CELL_KEY


def test_an_older_server_removes_a_codes_cell_through_its_key(launcher, tmp_path, monkeypatch, seen_http):
    reg = launcher  # noqa: F811
    _code_server(reg)
    reg.on("POST", REVOKE, (404, {"error": {"code": "not_found", "message": "No such route"}}))
    reg.on("POST", "/library/keys/self/revoke", (200, {"status": "revoked"}))
    e = _launch(_launch_ns(tmp_path, cell=CODE, mesh=OTHER))
    assert str(e) == CODE_REMOVED.format(got=MESH, want=OTHER) and _revokes(seen_http) == [CELL_KEY, CELL_KEY]
    _nothing_stored(reg)


def test_ctrl_c_while_a_codes_cell_is_removed_says_it_isnt_confirmed(launcher, tmp_path, monkeypatch):
    reg = launcher  # noqa: F811
    _code_server(reg)

    def stop(*_a):
        raise KeyboardInterrupt
    monkeypatch.setattr(amdx, "_mesh_cell_revoke_new", stop)
    e = _launch(_launch_ns(tmp_path, cell=CODE, mesh=OTHER))
    assert str(e) == CODE_KEPT.format(got=MESH, want=OTHER, base=reg.base)
    _nothing_stored(reg)


def test_a_stored_cell_of_the_same_name_isnt_touched_by_a_code(launcher, tmp_path, seen_http):
    reg = launcher  # noqa: F811
    _code_server(reg)
    reg.on("POST", REVOKE, (200, {"status": "revoked"}))
    _store_cell(iid="ins_" + "8" * 32, key=CELL_KEY[:-1] + "d")
    amdx._mesh_cells_list()
    before = _files(reg)
    e = _launch(_launch_ns(tmp_path, cell=CODE, mesh=OTHER))
    assert str(e) == CODE_REMOVED.format(got=MESH, want=OTHER)
    assert _files(reg) == before and _revokes(seen_http) == [CELL_KEY]
    assert CELL_KEY[:-1] + "d" not in [c["token"] for c in seen_http]


@pytest.mark.parametrize("typed,said,ok", [
    (MESH, MESH, True), ("review-ring", MESH, True), ("review-ring", None, True), (MESH, None, True),
    (OTHER, OTHER, False), ("review-ring", OTHER, False), (OTHER, None, False),
])
@pytest.mark.parametrize("revoked", [True, False])
def test_a_provisioned_cell_must_be_where_it_was_created(launcher, tmp_path, seen_http, typed, said, ok, revoked):
    reg = launcher  # noqa: F811
    at_revoke = _code_server(reg, revoked, name="test-1")
    reg.on("POST", PROVISION, _provisioned(mesh_id=said))
    e = _launch(_launch_ns(tmp_path, cell="-", mesh=typed, agent_as="test-1",
                           provision_token_file=str(_token_file(tmp_path))))
    if ok:
        assert str(e) == "stop-at-ipc-preflight" and at_revoke == []
        return
    assert str(e) == (MADE_REMOVED if revoked else MADE_KEPT).format(got=MESH, want=OTHER, base=reg.base)
    assert at_revoke == [False] and "sel" not in reg.seen
    _nothing_stored(reg)


# ---- a real kill between the answer and the removal --------------------------------------------------------------
DRIVER = """
import json, sys, types
sys.path.insert(0, sys.argv[1])
from cli import amdx
amdx._set_cfg_dir(sys.argv[2])
amdx._mesh_set_nondumpable = lambda: True
amdx._bwrap_ok = lambda: False
amdx._launch_cell_proxy_ok = lambda: None
amdx._cell_launch_prechecks = lambda *a, **k: None
def stop(*a, **k):
    raise SystemExit("stop-at-ipc-preflight")
amdx._ipc_preflight = stop
amdx.cmd_launch(types.SimpleNamespace(**json.loads(sys.stdin.readline())))
"""


@pytest.mark.skipif(os.name == "nt", reason="the driver needs POSIX here")
@pytest.mark.parametrize("path", ["claim", "code"])
@pytest.mark.parametrize("right_mesh", [False, True])
def test_a_real_kill_while_it_is_given_back_leaves_no_key(launcher, tmp_path, path, right_mesh):
    """The process is killed (SIGKILL) while the server holds the removal's answer back: no file on this computer has
    the key. With the right mesh the same search finds it, so it does look in the right place."""
    reg = launcher  # noqa: F811
    asked, go_on = threading.Event(), threading.Event()
    _claim_server(reg, (200, _approved()))
    _code_server(reg)

    def hold(_req):
        asked.set()
        go_on.wait(30)
        return 200, {"status": "revoked"}
    reg.on("POST", REVOKE, hold)
    kw = {"cell": None, "new_cell": True} if path == "claim" else {"cell": CODE}
    a = _launch_ns(tmp_path, mesh=MESH if right_mesh else OTHER, no_browser=True, **kw)
    key = KEY if path == "claim" else CELL_KEY
    p = subprocess.Popen([sys.executable, "-c", DRIVER, str(ROOT), str(reg.home / "cfg")], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=tmp_path)
    try:
        p.stdin.write(json.dumps(vars(a)).encode() + b"\n")
        p.stdin.flush()
        if right_mesh:
            out = p.communicate(timeout=60)[0].decode()
            assert "stop-at-ipc-preflight" in out and not asked.is_set(), out
        else:
            assert asked.wait(60), "the removal was never sent"
            assert p.poll() is None
            p.kill()
            assert p.wait(10) == -signal.SIGKILL
    finally:
        go_on.set()
        if p.poll() is None:
            p.kill()
            p.wait(10)
    held = [f for f in tmp_path.rglob("*") if f.is_file() and key.encode() in f.read_bytes()]
    assert len(held) == (1 if right_mesh else 0), held
    if not right_mesh:
        _nothing_stored(reg)


# ---- `--join` on a server that can't join and add the cell in one approval ---------------------------------------
JOINED = {
    (True, True): "This cell was approved for the mesh «{got}», not for «{want}». It was removed again, and nothing was "
                  "stored.",
    (True, False): "This cell was approved for the mesh «{got}», not for «{want}». Nothing was stored here, but the cell "
                   "couldn't be removed. Remove it on the page of that mesh.",
    (False, True): "This cell was approved without a mesh, not for «{want}». It was removed again, and nothing was "
                   "stored.",
    (False, False): "This cell was approved without a mesh, not for «{want}». It wasn't stored here, and a4sx couldn't "
                    "confirm that it was removed. Remove it in the mesh console, http://{base}/meshes?tab=cells.",
}


@pytest.fixture
def join_old(launcher):  # noqa: F811
    amdx._LAUNCH_JOIN.clear()
    amdx._ARGV_JOINS.clear()

    def set_up(answer, joined):
        _claim_server(launcher, (200, answer))
        _old_server(launcher)
        launcher.on("POST", "/meshes/join", joined)
        return launcher
    yield set_up
    amdx._LAUNCH_JOIN.clear()
    amdx._ARGV_JOINS.clear()


@pytest.mark.parametrize("mesh", [OTHER, None])
@pytest.mark.parametrize("revoked", [True, False])
def test_join_with_yes_and_another_mesh_stores_and_starts_nothing(join_old, tmp_path, capsys, seen_http, mesh, revoked):
    reg = join_old(_approved(mesh=mesh), (201, {"mesh_id": MESH, "name": "pnp", "role": "member"}))  # noqa: F811
    if not revoked:
        reg.on("POST", REVOKE, (500, {"error": {"code": "internal"}}))
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=False, join=INVITE))
    assert str(e) == "a4sx: " + JOINED[(mesh is not None, revoked)].format(got=mesh, want=MESH, base=reg.base)
    assert _revokes(seen_http) == [KEY] and "sel" not in reg.seen and INVITE not in out_of(capsys)
    _nothing_stored(reg)


def test_join_with_yes_and_the_joined_mesh_starts(join_old, tmp_path, seen_http):
    reg = join_old(_approved(), (201, {"mesh_id": MESH, "name": "pnp", "role": "member"}))  # noqa: F811
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=False, join=INVITE))) == "stop-at-ipc-preflight"
    assert reg.seen["sel"] and _revokes(seen_http) == []


@pytest.mark.parametrize("joined", [(409, {"error": {"code": "already_member"}}), (201, {"name": "pnp"})])
def test_join_when_the_server_names_no_mesh_starts_as_before(join_old, tmp_path, seen_http, joined):
    reg = join_old(_approved(mesh=OTHER), joined)  # noqa: F811
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=False, join=INVITE))) == "stop-at-ipc-preflight"
    assert reg.seen["sel"] and _revokes(seen_http) == []


# ---- a cell that last ran on another computer -------------------------------------------------------------------
@pytest.mark.parametrize("yes", [True, False])
def test_a_cell_of_another_mesh_isnt_moved_here(launcher, tmp_path, yes):
    """The server names a cell in another mesh than `--mesh`: refused before its key moves, so the other computer keeps
    the cell."""
    reg = launcher  # noqa: F811
    reg.on("POST", LOCATE, _loc(mesh_id=OTHER))
    reg.on("POST", HERE.replace(MESH, OTHER), _here_ok(mesh_id=OTHER, meshes=[OTHER]))
    e = _launch(_launch_ns(tmp_path, cell="reviewer", mesh=MESH, yes=yes))
    assert str(e) == f"a4sx: the cell «reviewer» is in {OTHER}, not in {MESH}."
    assert [c.path for c in reg.calls] == [LOCATE] and "sel" not in reg.seen
    _nothing_stored(reg)


# ---- the approver's name, and answers that hold no usable key ---------------------------------------------------
@pytest.mark.parametrize("label,said", [
    ("bob», approved by «alice", ", approved by «bob, approved by alice»."), ("Ada", ", approved by «Ada»."),
    ("\u2800", "."), ("«»", ".")])
def test_the_approvers_name_stays_one_name(launcher, tmp_path, capsys, label, said):
    _claim_server(launcher, (200, _approved(label=label)))
    _launch(_launch_ns(tmp_path, cell=None, new_cell=True))
    assert f") is in the mesh «review-ring»{said}\n" in out_of(capsys)


NOT_ONE = ("a4sx: the server answered with a key that is not a key for one cell; it was revoked and nothing was stored",
           "a4sx: the server's answer doesn't hold a key for exactly one cell. Nothing was stored, and a4sx couldn't "
           "confirm that the key was revoked. Check your cells in the mesh console, http://{base}/meshes?tab=cells.")
LONG = "a" * 60
LONG_NAME = (f"a4sx: the cell's name «{LONG}» has more than 48 characters, more than a session name may have here; its key "
             "was revoked and nothing was stored",
             f"a4sx: the cell's name «{LONG}» has more than 48 characters, more than a session name may have here. Nothing "
             "was stored, and a4sx couldn't confirm that its key was revoked. Remove the cell in the mesh console, "
             "http://{base}/meshes?tab=cells.")


@pytest.mark.parametrize("revoked", [True, False])
@pytest.mark.parametrize("how,over,texts", [
    ("claim", {"meshes": [MESH, OTHER]}, NOT_ONE), ("claim", {"cell_name": LONG}, LONG_NAME),
    ("code", {"meshes": [MESH, OTHER]}, NOT_ONE)])
def test_revoked_is_said_only_when_it_was(launcher, tmp_path, monkeypatch, how, over, texts, revoked):
    reg = launcher  # noqa: F811
    if how == "claim":
        _claim_server(reg, (200, _approved(**over)))
        ns_ = _launch_ns(tmp_path, cell=None, new_cell=True)
    else:
        _code_server(reg, **over)
        monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
        ns_ = _launch_ns(tmp_path, cell="-")
    reg.on("POST", REVOKE, (200, {"status": "revoked"}) if revoked else (500, {"error": {"code": "internal"}}))
    assert str(_launch(ns_)) == texts[0 if revoked else 1].replace("{base}", reg.base)
    assert "sel" not in reg.seen
    _nothing_stored(reg)
