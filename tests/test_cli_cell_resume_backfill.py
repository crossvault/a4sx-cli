"""CLI 0.31.11: a stored cell with no record yet (its sessions ran under a CLI before 0.31.10) finds its last session
once from its own overlay, then resumes it as 0.31.10 does.

- the projects folder is the person's real one, shared with their own sessions: a transcript alone never says whose
  it is. The overlay's own history.jsonl does: Claude Code writes every prompt there with its sessionId and folder,
  and the person's own Claude Code never writes into it;
- the newest (transcript mtime) such session of this folder is recorded and resumed; none here: the newest of another
  folder is recorded and 0.31.10's other-folder rules apply;
- not certain (another cell of the same name stored or recorded here, a session the person's own Claude Code also had
  a prompt in, two equally new, no transcript left): a new session with one line, nothing recorded;
- a recorded cell, --new-session, Claude Code's own session flags and -p never look.
"""
from __future__ import annotations

import json
import os
import pathlib
import types

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, ns, reg  # noqa: F401
from tests.test_cli_cell_resume_2036 import _hermetic  # noqa: F401
from tests.test_cli_cell_resume_last import IID, NAME, SID, FORK, _overlay, _pick, _transcript, here  # noqa: F401

OLD = "11111111-2222-4333-8444-555555555555"
MINE = "99999999-8888-4777-8666-555555555555"   # a session of the person's own Claude Code
UNSURE = ("a4sx: no earlier session of this cell recorded here; starting a new one — start an old one with "
          "`-- --resume <id>`\n")
RESUMING = "a4sx: resuming the cell's last session (session {}) — start fresh with --new-session\n"
MID, MNAME = "m_testmesh01", "testmesh"
T0 = 1_700_000_000                 # the overlay's last launch started then (2023-11-14T22:13:20Z)
CREATED = "2023-11-14T20:00:00Z"   # this cell's key was stored before it


def _a(**kw):
    base = dict(mesh_cell={"name": NAME, "instance_id": IID, "mesh_id": MID, "mesh_name": MNAME, "created": CREATED},
                new_session=False, session=None, passthrough=[])
    base.update(kw)
    return types.SimpleNamespace(**base)


def _mark():
    ov = _overlay()
    ov.mkdir(parents=True, exist_ok=True)
    (ov / amdx.IPC_OVERLAY_MARKER).write_text("Iaid\n")
    return ov


def _launched(mesh=True, cell=NAME, label=MNAME, at=T0, line_at=None, before_035=False):
    """The files the overlay's last launch left: its settings layer, and (a mesh launch) the launch line (0.38.0: and
    the self-check line after it; `before_035`: the launch line alone, as earlier launches wrote it)."""
    ov = _mark()
    env = {"A4SX_HARNESS": "1", **({amdx.MESH_SESSION_ENV: "1"} if mesh else {})}
    s = ov / amdx.IPC_SETTINGS_FILE
    s.write_text(json.dumps({"env": env, "permissions": {"deny": []}}))
    _aged(s, at)
    if label is not None:
        f = ov / amdx.IPC_LAUNCH_LINE_FILE
        f.write_text(amdx.MESH_TEXT_CELL_LAUNCH_LINE.replace("{cell}", cell).replace("{mesh}", label) + "\n"
                     + ("" if before_035 else amdx.MESH_TEXT_CELL_SELF_CHECK_LINE + "\n"))
        _aged(f, at if line_at is None else line_at)
    return ov


def _history(*rows, where: pathlib.Path | None = None):
    """Prompts (sid, folder[, seconds]) in the overlay's own history.jsonl (or `where`), oldest first; by default
    during the last launch."""
    if where is None:
        where = _overlay()
        if not (where / amdx.IPC_SETTINGS_FILE).exists():
            _launched()
    with open(where / "history.jsonl", "a") as f:
        for i, r in enumerate(rows):
            sid, proj = r[0], r[1]
            t = r[2] if len(r) > 2 else T0 + 10 + i
            f.write(json.dumps({"display": "x", "pastedContents": {}, "timestamp": t * 1000,
                                "project": proj, "sessionId": sid}) + "\n")


def _aged(p: pathlib.Path, t: int):
    os.utime(p, ns=(t * 1_000_000_000, t * 1_000_000_000))
    return p


def _record():
    return amdx._cell_last_all(NAME).get(IID)


# ---- the backfill picks the cell's newest session of this folder -------------------------------------------
def test_backfill_resumes_the_cells_newest_session_here_and_records_it(here, capsys):
    _aged(_transcript(here, OLD), 1_000)
    _aged(_transcript(here, SID), 2_000)
    _history((SID, here), (OLD, here))   # history order doesn't matter: the newest transcript does
    a = _a(passthrough=["--verbose"])
    assert _pick(a, [], False) == SID
    assert a.passthrough == ["--resume", SID, "--verbose"]
    assert capsys.readouterr().err == RESUMING.format(SID[:8])
    assert _record()["sid"] == SID and _record()["cwd"] == here


def test_a_launch_line_written_before_0_35_still_counts(here, capsys):
    # 0.38.0 added the self-check line AFTER the launch line: a cell last started by an older CLI is still found
    _launched(before_035=True)
    _aged(_transcript(here, SID), 2_000)
    _history((SID, here))
    a = _a()
    assert _pick(a, [], False) == SID and capsys.readouterr().err == RESUMING.format(SID[:8])


def test_a_newer_session_in_another_folder_doesnt_beat_this_folders(here, tmp_path, capsys):
    other = str(tmp_path / "elsewhere")
    _aged(_transcript(here, OLD), 1_000)
    _aged(_transcript(other, SID), 9_000)
    _history((OLD, here), (SID, other))
    assert _pick(_a(), [], False) == OLD
    assert capsys.readouterr().err == RESUMING.format(OLD[:8])


# ---- ignores sessions that aren't the cell's ----------------------------------------------------------------
def test_a_newer_transcript_of_the_persons_own_is_never_taken(here, capsys):
    _aged(_transcript(here, OLD), 1_000)
    _aged(_transcript(here, MINE), 5_000)   # newest in the shared projects folder, but not in the overlay's history
    _history((OLD, here))
    _history((MINE, here), where=pathlib.Path(os.environ["CLAUDE_CONFIG_DIR"]))
    assert _pick(_a(), [], False) == OLD
    assert capsys.readouterr().err == RESUMING.format(OLD[:8])


def test_only_the_persons_sessions_in_the_folder_is_a_plain_new_session(here, capsys):
    _aged(_transcript(here, MINE), 5_000)
    _launched()   # an overlay with no history of its own: this cell never had a session
    _history((MINE, here), where=pathlib.Path(os.environ["CLAUDE_CONFIG_DIR"]))
    a = _a()
    assert _pick(a, [], False) is None and a.passthrough == []
    assert capsys.readouterr().err == "" and _record() is None


def test_a_private_session_resumed_in_the_cell_is_unsure(here, capsys):
    _aged(_transcript(here, MINE), 5_000)
    _history((MINE, here))   # someone ran `-- --resume <their own id>` in the cell
    _history((MINE, here), where=pathlib.Path(os.environ["CLAUDE_CONFIG_DIR"]))
    a = _a()
    assert _pick(a, [], False) is None and a.passthrough == []
    assert capsys.readouterr().err == UNSURE and _record() is None


def test_the_persons_history_behind_the_projects_link_counts_too(here, tmp_path, monkeypatch, capsys):
    real = tmp_path / "linked-claude"
    (real / "projects").mkdir(parents=True)
    ov = _launched()
    os.symlink(str(real / "projects"), str(ov / "projects"))
    _aged(_transcript(here, MINE), 5_000)
    _history((MINE, here))
    _history((MINE, here), where=real)
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == UNSURE


def test_a_history_that_is_a_link_is_not_the_overlays_own(here, tmp_path, capsys):
    _aged(_transcript(here, SID), 5_000)
    elsewhere = tmp_path / "h"
    elsewhere.mkdir()
    _history((SID, here), where=elsewhere)
    os.symlink(str(elsewhere / "history.jsonl"), str(_launched() / "history.jsonl"))
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == "" and _record() is None


def test_an_overlay_without_the_a4sx_marker_is_not_read(here, capsys):
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    (_overlay() / amdx.IPC_OVERLAY_MARKER).unlink()
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == "" and _record() is None


# ---- ambiguous -> a new session with one line ---------------------------------------------------------------
def test_another_cell_of_the_same_name_stored_here_is_unsure(here, monkeypatch, capsys):
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    monkeypatch.setattr(amdx, "_mesh_stored_cells", lambda mesh_id=None, name=None: [
        {"name": NAME, "instance_id": IID}, {"name": NAME, "instance_id": "ci_other_mesh"}])
    a = _a()
    assert _pick(a, [], False) is None and a.passthrough == []
    assert capsys.readouterr().err == UNSURE and _record() is None


def test_another_cell_of_the_same_name_recorded_here_is_unsure(here, capsys):
    _aged(_transcript(here, SID), 5_000)
    _aged(_transcript(here, FORK), 6_000)
    _history((SID, here), (FORK, here))
    amdx._cell_last_put(NAME, "ci_other", FORK, here)
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == UNSURE and _record() is None


def test_two_key_files_for_the_name_are_unsure(here, monkeypatch, capsys):
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    monkeypatch.setattr(amdx, "_mesh_cell_keys_on_disk", lambda: [("m1", NAME, "/k1"), ("m2", NAME, "/k2")])
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == UNSURE


def test_two_equally_new_sessions_are_unsure(here, capsys):
    _aged(_transcript(here, SID), 5_000)
    _aged(_transcript(here, OLD), 5_000)
    _history((SID, here), (OLD, here))
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == UNSURE and _record() is None


def test_sessions_without_a_transcript_any_more_are_unsure(here, capsys):
    _history((SID, here))
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == UNSURE and _record() is None


def test_after_an_unsure_start_the_launchs_own_record_counts(here, capsys):
    _aged(_transcript(here, SID), 5_000)
    _aged(_transcript(here, OLD), 5_000)
    _history((SID, here), (OLD, here))
    assert _pick(_a(), [], False) is None
    capsys.readouterr()
    amdx._cell_last_put(NAME, IID, FORK, here)   # that new session ran and was recorded (0.31.10)
    _transcript(here, FORK)
    assert _pick(_a(), [], False) == FORK
    assert capsys.readouterr().err == RESUMING.format(FORK[:8])


# ---- another folder -> the 0.31.10 rules ----------------------------------------------------------------------
def test_only_another_folders_session_follows_the_other_folder_rules(here, tmp_path, capsys):
    other = str(tmp_path / "elsewhere")
    _aged(_transcript(other, SID, {"type": "ai-title", "aiTitle": "Port the API", "sessionId": SID}), 5_000)
    _history((SID, other))
    a = _a()
    assert _pick(a, [], False) is None and a.passthrough == []
    assert capsys.readouterr().err == (
        f"a4sx: the cell's last session «Port the API» (session {SID[:8]}) ran in {other}, not here: starting a new "
        f"session (to resume it, start the cell in that folder: cd {other}; a4sx launch --cell {NAME})\n")
    assert _record() is None   # only reported: this launch records its own new session


def test_another_folder_on_a_terminal_still_asks(here, tmp_path, monkeypatch):
    import io
    import sys
    other = str(tmp_path / "elsewhere")
    _aged(_transcript(other, SID), 5_000)
    _history((SID, other))
    monkeypatch.setattr(sys, "stdin", io.StringIO("n\n"))
    with pytest.raises(SystemExit) as e:
        _pick(_a(), [], True)
    assert "nothing was started" in str(e.value)


# ---- already recorded, or a launch that chose its own session: unchanged ----------------------------------
def test_an_existing_record_is_used_and_the_history_never_read(here, monkeypatch, capsys):
    _aged(_transcript(here, OLD), 1_000)
    _aged(_transcript(here, SID), 9_000)
    _history((OLD, here), (SID, here))
    amdx._cell_last_put(NAME, IID, OLD, here)
    monkeypatch.setattr(amdx, "_cell_history_rows", lambda p: pytest.fail("read the history"))
    assert _pick(_a(), [], False) == OLD
    assert capsys.readouterr().err == RESUMING.format(OLD[:8])
    assert _record()["sid"] == OLD


def test_a_broken_record_of_this_cell_is_not_backfilled(here, capsys):
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    amdx._cell_last_put(NAME, IID, SID, here)
    p = amdx._cell_last_file(NAME)
    d = json.load(open(p))
    d["cells"][IID]["sid"] = "../bad"
    amdx._ipc_write_private(p, json.dumps(d))
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("kw,flags", [
    ({"new_session": True}, []),
    ({"passthrough": ["--resume", OLD]}, []),
    ({"passthrough": ["-p", "hi"]}, []),
    ({"session": "lib-session"}, []),
])
def test_explicit_choices_win_and_nothing_is_backfilled(kw, flags, here, capsys):
    _aged(_transcript(here, SID), 5_000)
    _transcript(here, OLD)   # 0.45.1: an own --resume <id> is checked: it is there
    _history((SID, here))
    a = _a(**kw)
    assert _pick(a, flags, False) is None
    assert "--resume" not in a.passthrough or a.passthrough == ["--resume", OLD]
    assert capsys.readouterr().err == "" and _record() is None


def test_a_profile_session_flag_wins_over_the_backfilled_one(here, capsys):
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    a = _a()
    assert _pick(a, ["--continue"], False) is None and a.passthrough == []
    assert capsys.readouterr().err == ""


# ---- review of #2138: the overlay is the agent name's, not the cell's -----------------------------------------
def test_a_plain_local_launch_under_the_same_name_is_never_taken(here, capsys):
    _launched(mesh=False, label=None)   # `a4sx launch --ipc-proxy --as reviewer`: no mesh, no launch line
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    a = _a()
    assert _pick(a, [], False) is None and a.passthrough == []
    assert capsys.readouterr().err == UNSURE and _record() is None


def test_a_local_launch_after_a_cell_launch_is_never_taken(here, capsys):
    _launched()   # an earlier cell launch left its launch line ...
    _aged(_transcript(here, SID), 5_000)
    _launched(mesh=False, label=None, at=T0 + 3600)   # ... then a plain launch rewrote only the settings layer
    _history((SID, here, T0 + 3700))
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == UNSURE and _record() is None


def test_a_launch_line_from_another_launch_doesnt_count(here, capsys):
    _launched(at=T0, line_at=T0 - 600)
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == UNSURE


@pytest.mark.parametrize("cell,label", [(NAME, "othermesh"), ("someone", MNAME)])
def test_a_mesh_launch_of_another_mesh_or_name_is_never_taken(cell, label, here, capsys):
    _launched(cell=cell, label=label)
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == UNSURE and _record() is None


def test_the_mesh_id_in_the_launch_line_counts_as_this_mesh(here, capsys):
    _launched(label=MID)
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    assert _pick(_a(), [], False) == SID


def test_an_earlier_cell_of_the_same_name_gone_since_is_never_taken(here, capsys):
    _launched()
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    cell = dict(_a().mesh_cell, created="2023-11-15T08:00:00Z")   # this cell's key: stored after that launch
    a = _a(mesh_cell=cell)
    assert _pick(a, [], False) is None
    assert capsys.readouterr().err == UNSURE and _record() is None


@pytest.mark.parametrize("created", [None, "", "yesterday"])
def test_a_key_without_a_readable_creation_time_is_unsure(created, here, capsys):
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    a = _a(mesh_cell=dict(_a().mesh_cell, created=created))
    assert _pick(a, [], False) is None
    assert capsys.readouterr().err == UNSURE


def test_sessions_from_before_the_last_launch_are_never_taken(here, capsys):
    _aged(_transcript(here, OLD), 5_000)
    _aged(_transcript(here, SID), 4_000)
    _history((OLD, here, T0 - 3600), (OLD, here, T0 + 20), (SID, here))   # OLD: resumed into it from earlier
    assert _pick(_a(), [], False) == SID
    assert capsys.readouterr().err == RESUMING.format(SID[:8])


def test_only_a_session_from_before_the_last_launch_is_unsure(here, capsys):
    _aged(_transcript(here, OLD), 5_000)
    _history((OLD, here, T0 - 3600))
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == UNSURE and _record() is None


def test_a_standalone_cell_of_the_same_name_is_unsure(here, monkeypatch, capsys):
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    monkeypatch.setattr(amdx, "_mesh_standalone_cells", lambda name=None: [{"name": NAME, "instance_id": "ci_alone"}])
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == UNSURE and _record() is None


# ---- review 2 of #2138: a non-cell mesh launch under the cell's name leaves the same files ------------------
def _key(path: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    pathlib.Path(path).write_text("k")


def test_a_non_cell_mesh_launch_with_the_same_name_and_mesh_is_never_taken(here, capsys):
    # `a4sx launch --mesh testmesh --as reviewer` on the shared pairing key: its files are the cell's, byte for byte
    pre = {"name": NAME, "mesh": {"mesh_id": MID, "mesh_name": MNAME}}
    ov = _launched()
    line = amdx._cell_launch_line(pre)
    assert (ov / amdx.IPC_LAUNCH_LINE_FILE).read_text() == line + "\n"
    _key(amdx._mesh_pairing_key_path("sandbox"))
    _aged(_transcript(here, MINE), 5_000)
    _history((MINE, here))
    a = _a()
    assert _pick(a, [], False) is None and a.passthrough == []
    assert capsys.readouterr().err == UNSURE and _record() is None


@pytest.mark.parametrize("where", ["uid", "pinned"])
def test_any_key_a_non_cell_mesh_launch_could_use_makes_it_unsure(where, here, capsys):
    _key(amdx._mesh_pairing_key_path("uid") if where == "uid"
         else amdx._mesh_pairing_key_path("reduced", "m_othermesh01"))
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    assert _pick(_a(), [], False) is None
    assert capsys.readouterr().err == UNSURE and _record() is None


def test_without_such_a_key_the_cells_session_is_taken(here, capsys):
    assert not amdx._cell_noncell_mesh_key()
    _aged(_transcript(here, SID), 5_000)
    _history((SID, here))
    assert _pick(_a(), [], False) == SID
