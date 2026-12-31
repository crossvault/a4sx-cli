"""#2309: every start of a cell records its folder (and its session) in the cell's
`cell-last-session.json`, not only a start that resumes a saved session.

- `--new-session` and a plain `--cell` start with nothing to resume record the folder before Claude Code runs; the
  session id follows once the watch proves it is the cell's own (its overlay's sessions/<harness pid>.json) and its
  transcript exists;
- a start that resumes a session a4sx picked itself (the cell's protected record, a seeded `--a4sx-session`) records
  it at once;
- an entry of another folder goes at such a start (the next plain start no longer moves back there); a last session
  of the same folder stays until the new one has a transcript;
- the person's private session id is never written; `-- --resume <id>` is never taken on trust;
- a scripted `-p` run writes nothing; the record's format, its cap and its private file mode are unchanged.
Every test runs with a temp HOME and a temp CLAUDE_CONFIG_DIR (state dirs under tmp_path).
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import sys

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, ns, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import CODE, _launch, _launch_ns, _redeem_ok, launcher  # noqa: F401
from tests.test_cli_mesh_cell_first import CARD, REDEEM  # noqa: F401
from tests.test_cli_cell_resume_2036 import _hermetic, _registry, PID, PRIVATE  # noqa: F401

SID = "0b6f9c1e-4d2a-4c8e-9f00-123456789abc"
NEW = "5e5e5e5e-7777-4888-9999-aaaabbbbcccc"
NAME = "reviewer"


def test_version():
    assert amdx.__version__ == "1.1.0"


def _write(ov, cwd, sid):
    proj = pathlib.Path(ov, "projects", amdx._project_dir_name(cwd))
    proj.mkdir(parents=True, exist_ok=True)
    (proj / f"{sid}.jsonl").write_text(json.dumps({"sessionId": sid}) + "\n")


def _raw(iid):
    return json.loads(pathlib.Path(amdx._cell_last_file(NAME)).read_text())["cells"].get(iid)


@pytest.fixture
def cell(launcher, tmp_path, monkeypatch):
    """The stored cell (redeemed once), and `start(folder, harness, cell_sid=None, hargs=(), private=False)`: one
    start of it through _ipc_launch in `folder`, with `harness(overlay, cwd, tick)` playing Claude Code."""
    reg = launcher
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    assert str(_launch(_launch_ns(tmp_path, cell="-"))) == "stop-at-ipc-preflight"
    sel = dict(reg.seen["sel"], mesh_id=MESH, registry="https://r.example")
    assert isinstance(sel.get("cell"), dict)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_mesh_launch_parts", lambda pre, pa, sp, h: (pa, (), None))

    def start(folder, harness, cell_sid=None, hargs=(), private=False, program=None):
        os.makedirs(folder, exist_ok=True)
        monkeypatch.chdir(folder)
        cwd = os.path.realpath(os.getcwd())
        if private:   # the person's own session in this folder (the overlay copies their entry on its first run)
            cc = pathlib.Path(os.environ["CLAUDE_CONFIG_DIR"])
            (cc / ".claude.json").write_text(json.dumps({"projects": {cwd: {"lastSessionId": PRIVATE}}}))
            _write(cc, cwd, PRIVATE)

        def supervise(hargv, env, proxy_argv, proxy_env, **kw):
            kw["holder"]["harness_pid"] = PID
            return harness(env["CLAUDE_CONFIG_DIR"], cwd, kw["extra_tick"])
        monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
        monkeypatch.setattr(sys, "argv", ["a4sx", "launch", "--cell", NAME, *(["--", *hargs] if hargs else [])])
        pre = {"name": NAME, "island": "isl", "mesh": sel, "proxy_path": str(tmp_path / "ipc_proxy.py"),
               "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None,
               "cell_sid": cell_sid, **({"harness": program} if program else {})}
        return amdx._ipc_launch(pre, ["claude", *hargs], dict(os.environ), 4242, "s3cret", "")
    start.iid = sel["cell"]["instance_id"]
    return start


# ---- --new-session (and a plain start with nothing to resume) -------------------------------------------------
def test_new_session_in_another_folder_records_the_folder_at_once_then_the_proven_id(cell, tmp_path):
    a, b = str(tmp_path / "restore-a"), str(tmp_path / "work-b")
    os.makedirs(a)
    amdx._cell_last_put(NAME, cell.iid, SID, os.path.realpath(a))   # the record a restore in A left
    seen = {}

    def harness(ov, cwd, tick):
        seen["start"] = _raw(cell.iid)
        _registry(ov, NEW, cwd)          # Claude Code names its session: no transcript before the first prompt
        tick()
        seen["no_transcript"] = _raw(cell.iid)
        _write(ov, cwd, NEW)
        tick()
        seen["typed"] = amdx._cell_last_get(NAME, cell.iid)
        return 0
    assert cell(b, harness) == 0
    here = os.path.realpath(b)
    assert set(seen["start"]) == {"cwd", "at", "program"} and seen["start"]["cwd"] == here   # the folder, before Claude Code
    assert seen["no_transcript"]["cwd"] == here and "sid" not in seen["no_transcript"]
    assert seen["typed"] == {"sid": NEW, "cwd": here}
    assert amdx._cell_last_get(NAME, cell.iid) == {"sid": NEW, "cwd": here}


def test_an_empty_new_session_still_leaves_the_folder_and_no_session_of_another_folder(cell, tmp_path):
    a, b = str(tmp_path / "restore-a"), str(tmp_path / "work-b")
    os.makedirs(a)
    amdx._cell_last_put(NAME, cell.iid, SID, os.path.realpath(a))
    assert cell(b, lambda ov, cwd, tick: (tick(), 0)[1]) == 0   # nobody typed: no transcript, no registry left
    e = _raw(cell.iid)
    assert e["cwd"] == os.path.realpath(b) and "sid" not in e
    assert amdx._cell_last_get(NAME, cell.iid) is None   # the next plain start never moves back into A
    assert amdx._cell_last_backfill(NAME, {"name": NAME, "instance_id": cell.iid}) is None   # nor guesses one


def test_new_session_in_the_same_folder_keeps_the_last_session_until_the_new_one_has_a_transcript(cell, tmp_path):
    a = str(tmp_path / "a")
    os.makedirs(a)
    amdx._cell_last_put(NAME, cell.iid, SID, os.path.realpath(a))
    seen = {}

    def harness(ov, cwd, tick):
        seen["start"] = amdx._cell_last_get(NAME, cell.iid)
        _registry(ov, NEW, cwd)
        tick()
        seen["empty"] = amdx._cell_last_get(NAME, cell.iid)
        _write(ov, cwd, NEW)
        tick()
        return 0
    assert cell(a, harness) == 0
    here = os.path.realpath(a)
    assert seen["start"] == seen["empty"] == {"sid": SID, "cwd": here}
    assert amdx._cell_last_get(NAME, cell.iid) == {"sid": NEW, "cwd": here}


def test_a_plain_start_with_nothing_recorded_writes_the_folder(cell, tmp_path):
    seen = {}

    def harness(ov, cwd, tick):
        seen["start"] = _raw(cell.iid)
        return 0
    assert cell(str(tmp_path / "w"), harness) == 0
    assert seen["start"]["cwd"] == os.path.realpath(str(tmp_path / "w")) and "sid" not in seen["start"]


def test_the_proven_id_is_written_at_the_exit_too(cell, tmp_path):
    def harness(ov, cwd, tick):
        _write(ov, cwd, NEW)
        _registry(ov, NEW, cwd)          # a crash before any tick: the exit reads it
        return 137
    assert cell(str(tmp_path / "w"), harness) == 137
    assert amdx._cell_last_get(NAME, cell.iid) == {"sid": NEW, "cwd": os.path.realpath(str(tmp_path / "w"))}


# ---- a session a4sx picked: the record's own, a seeded --a4sx-session ------------------------------------------
@pytest.mark.parametrize("how", ["resumed", "seeded"])
def test_a_session_a4sx_picked_is_recorded_before_claude_code_runs(how, cell, tmp_path):
    a, b = str(tmp_path / "a"), str(tmp_path / "b")
    os.makedirs(a)
    os.makedirs(b)
    if how == "resumed":   # the record names it in b: the start resumes it there
        amdx._cell_last_put(NAME, cell.iid, SID, os.path.realpath(b))
    else:
        amdx._cell_last_put(NAME, cell.iid, NEW, os.path.realpath(a))   # an older one, elsewhere
    seen = {}

    def harness(ov, cwd, tick):
        seen["start"] = amdx._cell_last_get(NAME, cell.iid)
        return 0
    assert cell(b, harness, cell_sid=SID, hargs=("--resume", SID)) == 0
    assert seen["start"] == {"sid": SID, "cwd": os.path.realpath(b)}


def test_cell_start_sid_takes_only_what_a4sx_picked():
    cellns = {"name": NAME, "instance_id": "ci_1"}

    def a(**kw):
        return type("A", (), {"mesh_cell": cellns, **kw})()
    assert amdx._cell_start_sid(a(_cell_resumed=SID), None) == SID            # from the protected record
    assert amdx._cell_start_sid(a(), NEW) == NEW                              # seeded under a fresh id
    assert amdx._cell_start_sid(a(passthrough=["--resume", PRIVATE]), None) is None   # never `-- --resume <id>`
    assert amdx._cell_start_sid(a(_cell_resumed="../../x"), None) is None
    assert amdx._cell_start_sid(type("A", (), {"mesh_cell": None, "_cell_resumed": SID})(), NEW) is None


def test_cmd_launch_hands_the_picked_session_to_the_start(launcher, tmp_path, monkeypatch):
    """Through cmd_launch (the local sign-in path): a resumed record goes in as cell_sid, --new-session and the
    person's own `-- --resume` don't."""
    iid = None
    reg = launcher
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    assert str(_launch(_launch_ns(tmp_path, cell="-"))) == "stop-at-ipc-preflight"
    iid = reg.seen["sel"]["cell"]["instance_id"]
    here = os.path.realpath(os.getcwd())
    ov = pathlib.Path(amdx._state_home(), "a4sx", "harness", NAME, "claude")
    _write(ov, here, SID)
    amdx._cell_last_put(NAME, iid, SID, here)
    got = {}
    monkeypatch.setattr(amdx, "_ipc_preflight", lambda a, cfg, rp, cp, flags=None: {
        "name": NAME, "island": "isl", "mesh": a.mesh_sel, "proxy_path": "p", "sandbox": False, "config_path": None,
        "cfg": None, "rate": {}, "auto_allow": None, "claude": "claude"})

    def stop(pre, argv, env, port, secret, api_key):
        got["pre"], got["argv"] = pre, argv
        raise SystemExit("stop-at-ipc-launch")
    monkeypatch.setattr(amdx, "_ipc_launch", stop)
    assert str(_launch(_launch_ns(tmp_path, cell=NAME, new_session=False, local_login=True))) == "stop-at-ipc-launch"
    assert got["pre"]["cell_sid"] == SID and got["argv"][got["argv"].index("--resume") + 1] == SID
    assert str(_launch(_launch_ns(tmp_path, cell=NAME, new_session=True, local_login=True))) == "stop-at-ipc-launch"
    assert got["pre"]["cell_sid"] is None
    _write(ov, here, PRIVATE)
    assert str(_launch(_launch_ns(tmp_path, cell=NAME, new_session=False, local_login=True,
                                  passthrough=["--resume", PRIVATE]))) == "stop-at-ipc-launch"
    assert got["pre"]["cell_sid"] is None


# ---- never the person's private session --------------------------------------------------------------------------
def test_the_persons_private_session_is_never_written(cell, tmp_path):
    def harness(ov, cwd, tick):
        _registry(ov, PRIVATE, cwd, pid=PID + 1)   # another process's registry, the person's own session
        tick()
        return 0
    w = str(tmp_path / "w")
    assert cell(w, harness, private=True) == 0
    e = _raw(cell.iid)
    assert e["cwd"] == os.path.realpath(w) and "sid" not in e
    assert PRIVATE not in pathlib.Path(amdx._cell_last_file(NAME)).read_text()


def test_a_scripted_print_run_writes_nothing(cell, tmp_path):
    def harness(ov, cwd, tick):
        _write(ov, cwd, NEW)
        _registry(ov, NEW, cwd)
        tick()
        return 0
    assert cell(str(tmp_path / "w"), harness, hargs=("-p", "x")) == 0
    assert not os.path.exists(amdx._cell_last_file(NAME))


# ---- the program: the desktop app names a command only when it knows what ran there last --------------------
@pytest.mark.parametrize("sid", [None, SID])
def test_every_start_records_its_program_and_a_later_id_keeps_it(cell, tmp_path, sid):
    folder, seen = str(tmp_path / "w"), {}

    def harness(ov, cwd, tick):
        seen["start"] = _raw(cell.iid)["program"]   # before the program runs
        _registry(ov, NEW, cwd)
        _write(ov, cwd, NEW)
        tick()
        seen["typed"] = _raw(cell.iid)
        return 0
    assert cell(folder, harness, cell_sid=sid) == 0
    assert seen["start"] == "claude-code" and seen["typed"]["sid"] == NEW and seen["typed"]["program"] == "claude-code"
    amdx._cell_last_start(NAME, cell.iid, sid, os.path.realpath(folder), "opencode")   # another one in the same folder
    assert _raw(cell.iid)["program"] == "opencode"
    amdx._cell_last_put(NAME, cell.iid, SID, os.path.realpath(folder))   # an id alone says nothing about the program
    assert _raw(cell.iid)["program"] == "opencode"
    assert cell(folder, lambda *_: 0) == 0
    assert _raw(cell.iid)["program"] == "claude-code"


def test_the_launch_hands_over_the_program_it_starts(cell, tmp_path, monkeypatch):
    got = []
    monkeypatch.setattr(amdx, "_cell_last_start", lambda *a: got.append(a[4]))
    for program in (None, "claude-code"):
        assert cell(str(tmp_path / "w"), lambda *_: 0, program=program) == 0
    assert got == ["claude-code", "claude-code"]


# ---- the record: format, cap, mode ---------------------------------------------------------------------------
def test_the_format_and_the_cap_are_unchanged(tmp_path, monkeypatch):
    here = str(tmp_path / "h")
    os.makedirs(here)
    for i in range(amdx.CELL_LAST_SESSION_MAX + 3):
        monkeypatch.setattr(amdx.time, "time", lambda i=i: 1_800_000_000 + i)   # one second apart: a fixed order
        if i % 3 == 0:
            amdx._cell_last_start(NAME, f"ci_{i}", None, here)   # a start with no proven id yet
        elif i % 3 == 1:
            amdx._cell_last_start(NAME, f"ci_{i}", SID, here)
        else:
            amdx._cell_last_put(NAME, f"ci_{i}", SID, here)
    p = pathlib.Path(amdx._cell_last_file(NAME))
    assert oct(p.stat().st_mode & 0o777) == "0o600"
    d = json.loads(p.read_text())
    assert set(d) == {"v", "cells"} and d["v"] == 1
    assert len(d["cells"]) == amdx.CELL_LAST_SESSION_MAX and f"ci_{amdx.CELL_LAST_SESSION_MAX + 2}" in d["cells"]
    for e in d["cells"].values():
        assert set(e) in ({"sid", "cwd", "at"}, {"cwd", "at"}) and isinstance(e["at"], int)
    for bad in (("", None, here), ("ci_x", None, "relative/dir"), (None, None, here)):
        amdx._cell_last_start(NAME, *bad)
    assert json.loads(p.read_text()) == d
    last = f"ci_{amdx.CELL_LAST_SESSION_MAX + 2}"   # a start with no proven id yet, kept
    assert set(d["cells"][last]) == {"cwd", "at"} and amdx._cell_last_get(NAME, last) is None   # nothing to resume


def test_review_the_same_folder_in_another_case_keeps_the_session_on_windows(monkeypatch, tmp_path):
    """Review nit 1: the folder is compared as the other readers compare it (os.path.normcase: case-insensitive on
    Windows), so a --new-session in the same folder spelled in another case keeps the proven session."""
    monkeypatch.setattr(amdx, "_cell_last_file", lambda name: str(tmp_path / "cell-last-session.json"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))   # review: never the real state folder
    a = str(tmp_path / "Work")
    amdx._cell_last_put(NAME, "ins_" + "a" * 32, SID, a)
    monkeypatch.setattr(amdx.os.path, "normcase", lambda p: p.lower())   # as on Windows
    amdx._cell_last_start(NAME, "ins_" + "a" * 32, None, a.lower())
    assert _raw("ins_" + "a" * 32)["sid"] == SID


def test_review_a_typed_resume_of_the_persons_session_is_never_recorded_at_start(cell, tmp_path):
    """Review nit 4: `-- --resume <private id>` handed to the start itself, with no session picked by a4sx."""
    seen = {}

    def harness(ov, cwd, tick):
        seen["start"] = _raw(cell.iid)
        return 0
    w = str(tmp_path / "w2")
    assert cell(w, harness, cell_sid=None, hargs=("--resume", PRIVATE), private=True) == 0
    assert "sid" not in (seen["start"] or {})
    assert PRIVATE not in pathlib.Path(amdx._cell_last_file(NAME)).read_text()


def test_every_start_renews_the_records_time_even_in_the_same_folder(cell, tmp_path, monkeypatch):
    """A plain `--cell` start that resumed the last session in its own folder left the record's old
    time. Every start now writes it: the same session and folder, a new time."""
    a = str(tmp_path / "same")
    os.makedirs(a)
    here = os.path.realpath(a)
    amdx._cell_last_put(NAME, cell.iid, SID, here)
    raw = json.loads(pathlib.Path(amdx._cell_last_file(NAME)).read_text())
    raw["cells"][cell.iid]["at"] = 1000          # an old start
    pathlib.Path(amdx._cell_last_file(NAME)).write_text(json.dumps(raw))
    seen = {}

    def harness(ov, cwd, tick):
        seen["start"] = _raw(cell.iid)
        return 0
    assert cell(a, harness, cell_sid=SID) == 0     # a4sx resumed SID itself
    assert seen["start"]["sid"] == SID and seen["start"]["cwd"] == here and seen["start"]["at"] > 1000
    # and with nothing picked by a4sx (e.g. --new-session) in the same folder: the entry stays, its time is new
    raw = json.loads(pathlib.Path(amdx._cell_last_file(NAME)).read_text())
    raw["cells"][cell.iid]["at"] = 1000
    pathlib.Path(amdx._cell_last_file(NAME)).write_text(json.dumps(raw))
    seen.clear()
    assert cell(a, harness) == 0
    assert seen["start"]["sid"] == SID and seen["start"]["cwd"] == here and seen["start"]["at"] > 1000


def test_review_a_bad_stored_sid_is_dropped_when_the_same_folder_is_renewed(tmp_path, monkeypatch):
    """Review of #2423: the same-folder renewal keeps only a session id the CLI's own rule accepts."""
    monkeypatch.setattr(amdx, "_cell_last_file", lambda name: str(tmp_path / "cell-last-session.json"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))   # review: never the real state folder
    iid, here = "ins_" + "b" * 32, str(tmp_path)
    (tmp_path / "cell-last-session.json").write_text(json.dumps(
        {"v": 1, "cells": {iid: {"sid": "../../not an id", "cwd": here, "at": 1000}}}))
    amdx._cell_last_start(NAME, iid, None, here)
    e = json.loads((tmp_path / "cell-last-session.json").read_text())["cells"][iid]
    assert "sid" not in e and e["cwd"] == here and e["at"] > 1000


def test_review_a_renewed_entry_survives_the_cap_and_the_oldest_other_goes(tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "_cell_last_file", lambda name: str(tmp_path / "cell-last-session.json"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))   # review: never the real state folder
    here = str(tmp_path)
    cells = {f"ins_{i:032d}": {"cwd": here + f"/f{i}", "at": 1000 + i} for i in range(1, amdx.CELL_LAST_SESSION_MAX + 1)}
    mine = "ins_" + "0" * 32          # the oldest entry
    cells[mine] = {"sid": SID, "cwd": here, "at": 999}
    (tmp_path / "cell-last-session.json").write_text(json.dumps({"v": 1, "cells": cells}))
    amdx._cell_last_start(NAME, mine, SID, here)   # its own start renews it
    got = json.loads((tmp_path / "cell-last-session.json").read_text())["cells"]
    assert len(got) == amdx.CELL_LAST_SESSION_MAX and mine in got and got[mine]["sid"] == SID
    assert f"ins_{1:032d}" not in got   # the oldest of the others went instead
