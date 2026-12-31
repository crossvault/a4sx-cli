"""#2309 (e) + (f): after a move away the old computer says where the cell runs now, and a click in the agent host
never takes it back without asking; the take says that the model route is decided per computer.

- the note: a 403 cell_moved (a launch, a probe, `mesh cells --refresh`) or the sign-in's list naming another key
  writes `moved_away` {at, os} into that cell's own sidecar; `mesh cells` and `mesh cells --json` show it;
- the agent host's launch (--agent-host-fd) stops before taking the cell back unless --agent-host-take-back, with the question;
  its row says "runs on another computer now (…)"; the next message «take it back» starts it again with --agent-host-take-back,
  any other message is not sent and repeats the question;
- every start on another computer (a take back too) prints the model-route line.
"""
from __future__ import annotations

import json
import types

import pytest

from tests.test_cli_mesh_registry import MESH, SESSION, amdx, host, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import (CARD, CELL_KEY, IID, _cell_path, _launch, _launch_ns,  # noqa: F401
                                            _store_cell, launcher)
from tests.test_cli_cell_start_elsewhere import (HERE, LOCATE, MOVED, NEW_KEY, TAKING, _e, _here_ok, _loc,
                                                 _no_signin)

P = amdx.PROG
TID = "rtk_" + "1" * 24
NOTE = {"at": "2026-11-20T09:30:00Z", "os": "windows"}
SHOWN = "runs on another computer now (Windows, since 2026-11-20)"
ASK = (f"{P}: «reviewer» runs on another computer now (Windows, since 2026-11-20), so it wasn't taken back to this "
       "one: taking it back ends its key on that computer. To take it back here, send «take it back» as your next "
       f"message (or run `{P} launch --cell reviewer` in a terminal here, signed in). Nothing was started.")
ROUTE = (f"{P}: «reviewer» picks its model route on this computer: its launch profile is the same everywhere, but this "
         f"computer's own sign-ins, its `{P} mesh cell local-login` setting and its Claude Code login apply, so the "
         "model can differ from the computer it ran on. The lines below name the route it uses here.")


def _meta(p):
    return json.loads(p.with_suffix(".json").read_text())


def _with_token_id(p, tid=TID):
    m = _meta(p)
    m["token_id"] = tid
    amdx._ipc_write_private(str(p.with_suffix(".json")), json.dumps(m))


def _ns(p, **kw):
    return types.SimpleNamespace(mesh=None, mesh_cell={"name": "reviewer", "mesh_id": MESH, "instance_id": IID,
                                                       "key": str(p)}, **kw)


# ---- the note ---------------------------------------------------------------------------------------------------
def test_the_agent_hosts_start_asks_before_taking_the_cell_back_and_notes_the_move(reg, tmp_path):
    p = _store_cell()
    with pytest.raises(SystemExit) as e:
        amdx._cell_take_back(_ns(p, agent_host_fd=7), MOVED)
    assert str(e.value.code) == ASK
    assert amdx.CELL_TAKE_BACK_MARK in ASK and "«" + amdx.CELL_TAKE_BACK_WORDS + "»" in ASK
    assert _meta(p)["moved_away"] == NOTE
    assert not [c for c in reg.calls if c.path in (LOCATE, HERE)]            # nothing was asked, nothing changed
    assert p.read_text().strip() == CELL_KEY


def test_with_take_back_the_agent_hosts_start_takes_it_back(reg, tmp_path, capsys):
    p = _store_cell()
    reg.on("POST", LOCATE, _loc())
    reg.on("POST", HERE, _here_ok())
    reg.on("GET", f"/meshes/{MESH}", lambda r: _e(403, "cell_moved", MOVED) if r.auth == f"Bearer {CELL_KEY}"
           else (200, CARD))
    a = _ns(p, agent_host_fd=7, take_back=True)
    amdx._cell_take_back(a, MOVED)
    err = capsys.readouterr().err
    assert TAKING in err and "now runs on this computer" in err and ROUTE in err
    assert _cell_path().read_text().strip() == NEW_KEY
    assert "moved_away" not in _meta(_cell_path())                          # the new sidecar has no note


def test_a_terminal_start_takes_it_back_as_before_and_says_the_route_is_this_computers(launcher, tmp_path, capsys):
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
    assert str(_launch(_launch_ns(tmp_path, cell="reviewer"))) == "stop-at-ipc-preflight"
    err = capsys.readouterr().err
    assert TAKING in err and ROUTE in err
    assert err.index("now runs on this computer") < err.index(ROUTE)


def test_a_note_is_written_only_into_that_cells_own_sidecar_and_only_when_valid(reg):
    p = _store_cell()
    assert amdx._cell_moved_note(str(p), "ins_" + "9" * 32, MOVED) is False   # another instance's sidecar
    assert amdx._cell_moved_note(str(p), IID, {"moved_at": "yesterday", "os": "windows"}) is False
    assert "moved_away" not in _meta(p)
    assert amdx._cell_moved_note(str(p), IID, {"moved_at": MOVED["moved_at"], "os": "beos"}) is True
    assert _meta(p)["moved_away"] == {"at": MOVED["moved_at"], "os": None}
    assert amdx._cell_moved_shown(_meta(p)["moved_away"]) == "runs on another computer now (an unknown system, since " \
                                                             "2026-11-20)"


def test_mesh_cells_shows_the_note_and_refresh_learns_it_from_cell_moved(reg, capsys):
    p = _store_cell()
    reg.on("GET", f"/meshes/{MESH}", _e(403, "cell_moved", MOVED))
    assert amdx.cmd_mesh_cells(types.SimpleNamespace(json=False, refresh=True)) == 0
    out = capsys.readouterr().out
    assert SHOWN in out and f"`{P} launch --cell reviewer` takes it back here" in out
    assert _meta(p)["moved_away"] == NOTE
    reg.calls.clear()
    assert amdx.cmd_mesh_cells(types.SimpleNamespace(json=False, refresh=False)) == 0   # no network: the note
    assert SHOWN in capsys.readouterr().out and not reg.calls


# ---- the agent host ---------------------------------------------------------------------------------------------
def test_the_agent_hosts_row_says_it_runs_on_another_computer(reg):
    p = _store_cell()
    amdx._cell_moved_note(str(p), IID, MOVED)
    (cell,) = amdx._agent_host_cells()
    assert cell["moved"] == NOTE
    fake = types.SimpleNamespace(reg={})
    assert amdx._AhpHost.cell_title(fake, cell, "review-ring") == f"reviewer (review-ring) · {SHOWN}"
    assert amdx._AhpHost.cell_title(fake, {**cell, "moved": None}, "review-ring") == "reviewer (review-ring)"


def test_the_launch_argv_carries_take_back_only_when_answered():
    cell = {"name": "reviewer", "mesh_id": MESH}
    assert amdx.CELL_TAKE_BACK_FLAG not in amdx._agent_host_launch_argv(cell, 5, {})
    argv = amdx._agent_host_launch_argv({**cell, "take_back": True}, 5, {})
    assert amdx.CELL_TAKE_BACK_FLAG in argv[:argv.index("--")]


def test_a_resume_command_never_repeats_take_back():
    argv = ["launch", "--cell", "reviewer", amdx.CELL_TAKE_BACK_FLAG, "--agent-host-fd", "5"]
    out = amdx._cell_resume_tokens("reviewer", argv, "0b2c0f7e-0000-4000-8000-000000000000")
    assert amdx.CELL_TAKE_BACK_FLAG not in out and "--agent-host-fd" not in out



# ---- the agent host, end to end (the fake cell of tests/ahp_fake_cell.py) -------------------------------------
def test_a_click_never_takes_the_cell_back_its_next_message_take_it_back_does(tmp_path, monkeypatch):
    from tests import test_cli_agent_host_p4_cell_last as T
    gen = T.host.__wrapped__(tmp_path, monkeypatch)
    host = next(gen)
    try:
        monkeypatch.setattr(T.amdx, "AHP_RETRY_GUARD_S", 0.0)
        moved = tmp_path / "moved"
        moved.write_text("")
        monkeypatch.setenv("AHP_FAKE_MOVED_FILE", str(moved))
        c = T._client(host)
        c.request("subscribe", {"channel": T.URI})
        c.request("subscribe", {"channel": T.CHAT})
        assert T._launches(host) == 0                     # the click (open + subscribe) starts nothing
        T._prompt(c, "hello")                             # #2331: opening the row starts nothing; the first message does
        env = c.wait(lambda e: e["channel"] == T.URI and e["action"]["type"] == "session/creationFailed",
                     what="the question")
        assert "so it wasn't taken back to this one" in env["action"]["error"]["message"]
        seq = T._prompt(c, "hello")                       # anything else: not sent, the question again, no launch
        env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the rejection")
        assert "send «take it back» as your next message" in env["rejectionReason"]
        assert env["rejectionReason"].endswith("This message wasn't sent.")
        assert T._launches(host) == 1
        seq = T._prompt(c, "  Take it back. ")
        env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the take back")
        assert env["rejectionReason"].startswith("a4sx is taking «alpha» back to this computer")
        c.wait(lambda e: e["channel"] == T.URI and e["action"]["type"] == "session/ready", what="ready")
        runs = T._argv(host)
        assert len(runs) == 1 and "--agent-host-take-back" in runs[0]["argv"]
        assert host.by_uri[T.URI].cell.get("take_back") is True
        assert host.by_uri[T.URI].tries == 2
    finally:
        try:
            next(gen)
        except StopIteration:
            pass


def test_the_cell_field_lists_a_moved_cell_last_and_says_so():
    """#2309 (g): a front end's cell picker never offers a moved-away cell first."""
    cells = [{"name": "away", "instance_id": "ins_" + "1" * 32, "mesh_name": "m", "moved": NOTE},
             {"name": "here", "instance_id": "ins_" + "2" * 32, "mesh_name": "m", "moved": None}]
    prop = amdx._AhpHost._cell_prop(cells)
    assert prop["enum"][:2] == ["ins_" + "2" * 32, "ins_" + "1" * 32]
    assert prop["enumLabels"][:2] == ["here (m)", f"away (m) · {SHOWN}"]


def test_the_default_pick_never_takes_a_moved_cell_while_another_is_there(reg):
    p1 = _store_cell("away", iid="ins_" + "1" * 32)
    _store_cell("here", iid="ins_" + "2" * 32, key="ge_read_" + "h" * 52)
    amdx._cell_moved_note(str(p1), "ins_" + "1" * 32, MOVED)
    amdx._mesh_cells_list_set(lambda l: l.update(default="ins_" + "1" * 32))   # even the default
    cells = amdx._agent_host_cells()
    free = [c for c in cells if not c.get("moved")]
    assert [c["name"] for c in free] == ["here"]
    pick = sorted(free or cells, key=lambda c: (bool(c.get("moved")), not c.get("default")))[0]
    assert pick["name"] == "here"


@pytest.mark.parametrize("case", ["no_token_id", "no_key_id", "same_key"])
def test_the_sign_ins_list_never_marks_a_cell_moved_without_another_key(reg, case):
    p = _store_cell()
    if case != "no_token_id":
        _with_token_id(p)
    row = {"instance_id": IID, "key_id": None if case == "no_key_id" else (
        amdx._mesh_local_key_id({"token_id": TID}) if case == "same_key" else "mky_" + "b" * 32),
        "moved_at": MOVED["moved_at"], "moved_to_os": "windows"}
    c = {"path": str(p), "instance_id": IID}
    assert amdx._cell_moved_from_row(c, row) is None and "moved_away" not in _meta(p)


def test_the_agent_hosts_start_check_learns_a_move_and_the_row_says_so(reg):
    """A moved cell's row asked for a first start in a terminal; the host's start check asks each
    stored mesh cell once, notes the move, and the row says it runs on another computer now."""
    p = _store_cell()
    reg.on("GET", "/me/mesh/cells", lambda r: _e(403, "cell_moved", MOVED) if r.auth == f"Bearer {CELL_KEY}"
           else (200, {"cells": []}))
    said: list = []
    amdx._agent_host_registry_check(types.SimpleNamespace(reg={}, say=said.append))
    assert _meta(p)["moved_away"] == NOTE
    assert said == [f"«reviewer» (review-ring) {SHOWN}: its row asks before taking it back"]
    (cell,) = amdx._agent_host_cells()
    prop = amdx._AhpHost._cell_prop([{**cell, "consent_needed": True}])
    assert prop["enumLabels"][0] == f"reviewer (review-ring) · {SHOWN}"     # never "needs one start in a terminal"
    reg.calls.clear()
    amdx._agent_host_registry_check(types.SimpleNamespace(reg={}, say=said.append))
    assert not reg.calls                                                     # noted: not asked again


def test_the_agent_hosts_launch_asks_the_move_question_before_the_reduced_isolation_one(reg):
    p = _store_cell()
    reg.on("GET", "/me/mesh/cells", _e(403, "cell_moved", MOVED))
    with pytest.raises(SystemExit) as e:
        amdx._cell_moved_first(str(p))
    assert str(e.value.code) == ASK
    reg.on("GET", "/me/mesh/cells", (200, {"cells": []}))
    q = _store_cell("other", iid="ins_" + "3" * 32, key="ge_read_" + "o" * 52)
    assert amdx._cell_moved_first(str(q)) is None                          # not moved: the start goes on


# ---- #2309 (j) and the review's ordering finds ----------------------------------------------------------------------
def test_a_take_back_while_it_runs_there_never_says_it_takes_it_back(reg, capsys):
    from tests.test_cli_cell_start_elsewhere import RUNNING
    p = _store_cell()
    reg.on("POST", LOCATE, _loc(running=True, os="windows", last_seen_age_s=42))
    with pytest.raises(SystemExit) as e:
        amdx._cell_take_back(_ns(p), MOVED)
    assert str(e.value.code) == RUNNING
    assert TAKING not in capsys.readouterr().err                          # no promise the next line takes back


def test_no_to_the_question_before_the_rekey_changes_nothing(reg, monkeypatch, capsys):
    p = _store_cell()
    reg.on("POST", LOCATE, _loc())
    monkeypatch.setattr(amdx, "_cell_consent_can_ask", lambda a: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    a = _ns(p, mesh_consent="ask", mesh_consent_creds=[])
    with pytest.raises(SystemExit) as e:
        amdx._cell_take_back(a, MOVED)
    assert "wasn't started here and stays where it is" in str(e.value.code)
    assert not [c for c in reg.calls if c.path == HERE]                     # never re-keyed
    assert p.read_text().strip() == CELL_KEY


def test_yes_before_the_rekey_is_not_asked_again(reg, monkeypatch):
    p = _store_cell()
    reg.on("POST", LOCATE, _loc())
    reg.on("POST", HERE, _here_ok())
    reg.on("GET", f"/meshes/{MESH}", lambda r: _e(403, "cell_moved", MOVED) if r.auth == f"Bearer {CELL_KEY}"
           else (200, CARD))
    monkeypatch.setattr(amdx, "_cell_consent_can_ask", lambda a: True)
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(1) or "y")
    a = _ns(p, mesh_consent="ask", mesh_consent_creds=[])
    amdx._cell_take_back(a, MOVED)
    assert asked == [1] and a.mesh_consent_said_yes is True
    assert [c for c in reg.calls if c.path == HERE]                         # re-keyed only after the yes
