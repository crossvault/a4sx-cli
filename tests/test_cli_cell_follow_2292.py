"""#2292 (5): the conversation follows the cell (#2292 "Private, opt-in", #2328 A).

* `mesh cell follow NAME on|off` is a local setting in cells.json (by instance id), off by default.
* A followed cell that stops cleanly keeps its last conversation as the cell's as-is hand-off copy
  (`store=as_is`, `cell=<instance id>`); anything that goes wrong is one line, never the exit code.
* The next computer that starts the cell offers it: a yes writes it byte for byte under its own session id
  into Claude Code's projects folder for this folder and records it as the cell's last conversation, so the
  start continues it. It never turns follow on there (#2292 "private, opt-in"): only `mesh cell follow NAME
  on` does. A copy this computer already has is not offered.
Every value is synthetic.
"""
import hashlib
import sys
import json
import os
import pathlib
import types

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_cell_follow", cache=False)

IID = "ins_" + "a" * 32
SID = "0f6b2c1e-1111-4222-8333-944455556666"
BODY = (('{"sessionId": "%s",  "type": "user", "cwd": "/home/alice/work", "message": {"content": "hi"}}\n' % SID)
        .encode())
MORE = BODY + b'{"type": "assistant", "message": {"content": "more"}}\n'


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "http://localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    follows = {}
    monkeypatch.setattr(amdx, "_cell_follow_set", lambda iid, on: follows.__setitem__(iid, on))
    return types.SimpleNamespace(tmp=tmp_path, work=work, follows=follows)


def _a(**kw):
    base = dict(new_session=False, session=None, harness=None, passthrough=[])
    base.update(kw)
    return types.SimpleNamespace(**base)


def _row(version="v0.0.2", updated="2026-11-22T10:00:00+00:00"):
    return {"id": "col-lib-0f6b2c1e1111-asis", "as_is": True, "tags": ["label:alpha-conversation", "as-is",
                                                                         f"cell:{IID}"],
            "version": version, "updated_at": updated, "title": "alpha-conversation", "label": "alpha-conversation"}


def _library(monkeypatch, rows, data=BODY):
    calls = {"fetch": 0}
    monkeypatch.setattr(amdx, "_http", lambda m, b, p, **k: (200, {"sessions": rows}) if p == "/library/sessions"
                        else (404, {}))

    def _fetch(base, token, name, session_id=None):
        calls["fetch"] += 1
        return name, "lib-x-asis", data
    monkeypatch.setattr(amdx, "_fetch_session_bytes", _fetch)
    return calls


def _dest(env) -> pathlib.Path:
    return (pathlib.Path(os.path.realpath(env.tmp / "claude")) / "projects"
            / amdx._project_dir_name(os.path.realpath(env.work)) / f"{SID}.jsonl")


def test_the_follow_list_is_kept_by_instance_id():
    lst = {"cells": [{"instance_id": IID, "follow": True}, {"instance_id": "ins_" + "b" * 32, "follow": False}]}
    assert amdx._mesh_cells_local_login_ids(lst, "follow") == [IID]
    assert amdx._mesh_cells_local_login_ids({"follow": [IID, "junk"]}, "follow") == [IID]


def test_a_yes_writes_it_byte_for_byte_and_the_start_continues_it(env, monkeypatch, capsys):
    calls = _library(monkeypatch, [_row()])
    monkeypatch.setattr("builtins.input", lambda prompt: "")
    amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True)
    assert _dest(env).read_bytes() == BODY and calls["fetch"] == 1
    last = amdx._cell_last_get("alpha", IID)
    assert last == {"sid": SID, "cwd": os.path.realpath(env.work)}
    assert env.follows == {}                                                  # owner #2292: never turned on here
    assert "continuing «alpha»'s conversation from the other computer" in capsys.readouterr().err
    # the same copy is not offered (or downloaded) again
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("asked again"))
    amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True)
    assert calls["fetch"] == 1


@pytest.mark.parametrize("answer", ["y", "yes", ""])     # an explicit yes, and Enter (the default)
def test_a_take_over_never_turns_follow_on_here(env, monkeypatch, capsys, answer):
    """Owner #2292 "private, opt-in": only `mesh cell follow NAME on` turns follow on.
    Continuing a conversation saved on another computer writes it and says how to turn follow on; it is not turned
    on, so nothing is saved from this computer at the next stop unless the person asks."""
    _library(monkeypatch, [_row()])
    monkeypatch.setattr("builtins.input", lambda prompt: answer)
    assert amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True) is True
    assert _dest(env).read_bytes() == BODY
    assert env.follows == {}                                                  # _cell_follow_set never called
    err = capsys.readouterr().err
    assert amdx.CELL_TEXT_HANDOFF_TAKEN_NO_FOLLOW.format(name="alpha", prog=amdx.PROG) in err
    assert "when it stops here, it is saved for the next computer again" not in err
    assert not hasattr(amdx, "CELL_TEXT_HANDOFF_TAKEN")                       # that text is gone


def test_follow_is_off_for_a_cell_nobody_turned_it_on_for(tmp_path, monkeypatch):
    """A cell list without a `follow` entry (an existing cell, an older cells.json) reads as off."""
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": [{"instance_id": IID, "name": "alpha"}]})
    assert amdx._cell_follows({"instance_id": IID}) is False
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": [{"instance_id": IID, "follow": False}]})
    assert amdx._cell_follows({"instance_id": IID}) is False


def test_the_resume_step_finds_it_before_the_overlay_exists(env, monkeypatch):
    _library(monkeypatch, [_row()])
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True)
    overlay = os.path.join(amdx._state_home(), "a4sx", "harness", "alpha", "claude")
    assert not os.path.exists(overlay)
    assert amdx._cell_transcript(overlay, SID, os.path.realpath(env.work)) == str(_dest(env))


def test_a_no_changes_nothing(env, monkeypatch):
    calls = _library(monkeypatch, [_row()])
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True)
    assert not _dest(env).exists() and calls["fetch"] == 0 and env.follows == {}


def test_without_a_terminal_it_says_how_and_starts_as_before(env, monkeypatch, capsys):
    calls = _library(monkeypatch, [_row()])
    amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, False)
    assert calls["fetch"] == 0 and "start the cell from a terminal" in capsys.readouterr().err


def test_a_carried_on_copy_replaces_the_older_one_and_a_diverged_one_is_kept(env, monkeypatch, capsys):
    _dest(env).parent.mkdir(parents=True)
    _dest(env).write_bytes(BODY)
    _library(monkeypatch, [_row()], data=MORE)
    monkeypatch.setattr("builtins.input", lambda prompt: "")
    amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True)
    assert _dest(env).read_bytes() == MORE
    other = b'{"sessionId": "%s", "type": "user", "message": {"content": "elsewhere"}}\n' % SID.encode()
    _library(monkeypatch, [_row(version="v0.0.3")], data=other)
    amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True)
    assert _dest(env).read_bytes() == MORE
    assert "a different copy of that conversation" in capsys.readouterr().err


@pytest.mark.parametrize("kw", [{"new_session": True}, {"session": "x"}, {"harness": "codex-cli"},
                                {"passthrough": ["--resume", "abc"]}, {"passthrough": ["-p", "hi"]}])
def test_a_start_that_picks_its_own_session_is_never_asked(env, monkeypatch, kw):
    monkeypatch.setattr(amdx, "_http", lambda *x, **k: pytest.fail("asked the server"))
    amdx._cell_handoff_offer(_a(**kw), {"name": "alpha", "instance_id": IID}, True)


def _transcript_file(env, body=BODY) -> pathlib.Path:
    f = _dest(env)
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(body)
    return f


def test_a_clean_stop_saves_it_as_the_cells_copy(env, monkeypatch, capsys):
    f = _transcript_file(env)
    seen = {}

    def _up(base, token, qs, blob):
        seen["qs"], seen["blob"] = qs, blob
        return 201, {"collection": "col-lib-x-asis", "collection_version": "v0.0.4", "as_is": True,
                     "sha256": hashlib.sha256(blob).hexdigest(), "deletes_on": "2026-12-23"}
    monkeypatch.setattr(amdx, "_push_upload", lambda base, token, qs, blob, attempts=None, **k: (
        seen.update(attempts=attempts), _up(base, token, qs, blob))[1])
    amdx._cell_handoff_save("alpha", IID, SID, str(f))
    assert seen["blob"] == BODY and "store=as_is" in seen["qs"] and f"cell={IID}" in seen["qs"]
    assert f"label=alpha-{SID[:8]}" in seen["qs"] and seen["attempts"] == 2
    err = capsys.readouterr().err
    assert ("«alpha»'s conversation is saved for the next computer: a private as-is copy (col-lib-x-asis), "
            "byte for byte and not scrubbed; it is deleted on 2026-12-23 unless used again") in err
    assert amdx._cell_handoff_seen("alpha", IID) == "col-lib-x-asis@v0.0.4"


@pytest.mark.parametrize("reply,why", [((503, {"error": {"code": "as_is_unavailable", "message": "sealed"}}), "sealed"),
                                       ((201, {"collection": "c"}), "doesn't keep as-is copies yet")])
def test_a_save_that_fails_says_so_in_one_line(env, monkeypatch, capsys, reply, why):
    f = _transcript_file(env)
    monkeypatch.setattr(amdx, "_push_upload", lambda *a, **k: reply)
    amdx._cell_handoff_save("alpha", IID, SID, str(f))
    err = capsys.readouterr().err
    assert "wasn't saved for the next computer" in err and why in err
    assert f"--as-is --as-is-cell {IID} --label alpha-{SID[:8]}" in err     # the command tags it for the cell


def test_not_signed_in_is_said_and_nothing_is_sent(env, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_have_token", lambda: False)
    monkeypatch.setattr(amdx, "_push_upload", lambda *a, **k: pytest.fail("sent"))
    amdx._cell_handoff_save("alpha", IID, SID, str(_transcript_file(env)))
    assert "not signed in here" in capsys.readouterr().err


# ---- review of #2347 ---------------------------------------------------------------------------------
def test_a_link_the_cell_put_there_is_never_read_or_sent(env, monkeypatch, capsys):
    secret = env.tmp / "id_fake"
    secret.write_bytes(b"-----FAKE KEY-----\n")
    d = _dest(env)
    d.parent.mkdir(parents=True, exist_ok=True)
    d.symlink_to(secret)
    monkeypatch.setattr(amdx, "_push_upload", lambda *a, **k: pytest.fail("sent"))
    amdx._cell_handoff_save("alpha", IID, SID, str(d))
    err = capsys.readouterr().err
    assert "isn't a plain file in your Claude Code projects folder" in err and "push " not in err


def test_a_file_outside_the_projects_folder_is_never_read(env, monkeypatch, capsys):
    f = env.tmp / "elsewhere.jsonl"
    f.write_bytes(BODY)
    monkeypatch.setattr(amdx, "_push_upload", lambda *a, **k: pytest.fail("sent"))
    amdx._cell_handoff_save("alpha", IID, SID, str(f))
    assert "isn't a plain file" in capsys.readouterr().err


def test_a_fifo_at_the_destination_never_blocks_and_is_kept(env, monkeypatch, capsys):
    d = _dest(env)
    d.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(d)
    _library(monkeypatch, [_row()])
    monkeypatch.setattr("builtins.input", lambda prompt: "")
    assert amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True) is False
    assert "a different copy of that conversation" in capsys.readouterr().err
    import stat
    assert stat.S_ISFIFO(os.lstat(d).st_mode)


def test_a_linked_project_folder_is_never_written_into(env, monkeypatch, capsys):
    elsewhere = env.tmp / "elsewhere"
    elsewhere.mkdir()
    d = _dest(env)
    d.parent.parent.mkdir(parents=True, exist_ok=True)
    d.parent.symlink_to(elsewhere, target_is_directory=True)
    _library(monkeypatch, [_row()])
    monkeypatch.setattr("builtins.input", lambda prompt: "")
    assert amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True) is False
    assert list(elsewhere.iterdir()) == [] and "is a link" in capsys.readouterr().err


def test_a_new_copy_is_private_to_you(env, monkeypatch):
    _library(monkeypatch, [_row()])
    monkeypatch.setattr("builtins.input", lambda prompt: "")
    amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True)
    assert (os.stat(_dest(env)).st_mode & 0o777) == 0o600


def test_a_no_is_remembered_and_a_newer_copy_is_asked_again(env, monkeypatch):
    _library(monkeypatch, [_row()])
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt: asked.append(prompt) or "n")
    amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True)
    amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True)
    assert len(asked) == 1
    _library(monkeypatch, [_row(version="v0.0.9")])
    amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True)
    assert len(asked) == 2


def test_anything_unexpected_never_stops_the_start(env, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_load_session", lambda: sys.exit("a4sx: the session file isn't a regular file"))
    assert amdx._cell_handoff_offer(_a(), {"name": "alpha", "instance_id": IID}, True) is False
    assert "couldn't be taken over" in capsys.readouterr().err


def test_a_save_whose_sign_in_file_is_odd_never_changes_the_exit(env, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_load_session", lambda: sys.exit("odd"))
    amdx._cell_handoff_save("alpha", IID, SID, str(_transcript_file(env)))
    assert "wasn't saved for the next computer (odd)" in capsys.readouterr().err


def test_push_takes_the_hidden_cell_tag(env, monkeypatch, tmp_path):
    f = _transcript_file(env)
    sent = {}
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "http://localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    monkeypatch.setattr(amdx, "_hint", lambda *_: None)

    def _up(base, token, qs, blob, attempts=None, **k):
        sent["qs"] = qs
        return 201, {"collection": "c", "as_is": True, "sha256": hashlib.sha256(blob).hexdigest()}
    monkeypatch.setattr(amdx, "_push_upload", _up)
    a = types.SimpleNamespace(jsonl=str(f), latest=False, no_scrub=False, keep_pii=False, dry_run=False,
                              fail_on_scrub=False, tag=None, id=None, desc=None, label="x", title=None, into=None,
                              parent=None, compact=False, as_is=True, asis_cell=IID)
    assert amdx.cmd_push(a) == 0 and f"cell={IID}" in sent["qs"]
    with pytest.raises(SystemExit):
        amdx.cmd_push(types.SimpleNamespace(**{**vars(a), "asis_cell": "../x"}))


# ---- review 2 of #2347: folder by folder, never through a swapped link ----------------------------------
def test_the_save_never_reads_through_a_swapped_projects_link(env, monkeypatch, capsys):
    """The path the exit save gets runs through the overlay's `projects` link, which the cell can swap: the read
    opens the person's real projects folder instead, folder by folder."""
    other = env.tmp / "other-projects"
    folder = amdx._project_dir_name(os.path.realpath(env.work))
    (other / folder).mkdir(parents=True)
    (other / folder / f"{SID}.jsonl").write_bytes(b"secret of another cell\n")
    overlay = env.tmp / "overlay"
    overlay.mkdir()
    (overlay / "projects").symlink_to(other, target_is_directory=True)
    monkeypatch.setattr(amdx, "_push_upload", lambda *a, **k: pytest.fail("sent"))
    amdx._cell_handoff_save("alpha", IID, SID, str(overlay / "projects" / folder / f"{SID}.jsonl"))
    assert "isn't a plain file in your Claude Code projects folder" in capsys.readouterr().err


def test_a_project_folder_swapped_for_a_link_after_the_check_writes_nothing(env):
    elsewhere = env.tmp / "elsewhere"
    elsewhere.mkdir()
    d = _dest(env)
    d.parent.parent.mkdir(parents=True, exist_ok=True)
    dest = amdx._cell_handoff_dest(os.path.realpath(env.work), SID)
    assert dest == str(d)
    d.parent.symlink_to(elsewhere, target_is_directory=True)         # swapped right after the check
    with pytest.raises(OSError):
        amdx._cell_handoff_write(dest, BODY)
    assert list(elsewhere.iterdir()) == []


def test_the_fallback_command_quotes_every_part(env, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_push_upload", lambda *a, **k: (400, {"error": {"code": "x", "message": "refused"}}))
    amdx._cell_handoff_save("alpha", IID, SID, str(_transcript_file(env)))
    assert f"--as-is-cell {IID} --label alpha-{SID[:8]}" in capsys.readouterr().err



def test_the_hidden_cell_tag_reads_only_a_plain_file_in_the_projects_folder(env, monkeypatch):
    """Review 3 of #2347: the fallback command never follows the overlay link a cell can repoint."""
    outside = env.tmp / "x.jsonl"
    outside.write_bytes(b"PRIVATE\n")
    monkeypatch.setattr(amdx, "_push_upload", lambda *a, **k: pytest.fail("sent"))
    a = types.SimpleNamespace(jsonl=str(outside), latest=False, no_scrub=False, keep_pii=False, dry_run=False,
                              fail_on_scrub=False, tag=None, id=None, desc=None, label="x", title=None, into=None,
                              parent=None, compact=False, as_is=True, asis_cell=IID)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_push(a)
    assert "nothing was read or sent" in str(e.value)


def test_the_fallback_command_names_the_real_projects_path(env, monkeypatch, capsys):
    folder = amdx._project_dir_name(os.path.realpath(env.work))
    _transcript_file(env)
    overlay = env.tmp / "overlay"
    overlay.mkdir()
    (overlay / "projects").symlink_to(env.tmp / "claude" / "projects", target_is_directory=True)
    monkeypatch.setattr(amdx, "_push_upload", lambda *a, **k: (400, {"error": {"code": "x", "message": "refused"}}))
    amdx._cell_handoff_save("alpha", IID, SID, str(overlay / "projects" / folder / f"{SID}.jsonl"))
    err = capsys.readouterr().err
    assert str(_dest(env)) in err and str(overlay) not in err


def test_follow_round_trips_through_the_real_cell_list_file(tmp_path, monkeypatch):
    """#2347 review: the real cells.json read and save (only the key store is stubbed). An older cells.json without
    a `follow` entry reads as off and stays off through other writes; `on` survives other writes; `off` clears it."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    row = {"name": "alpha", "instance_id": IID, "mesh_id": "msh_" + "1" * 32, "mesh_name": "lab",
           "created": "2026-11-01T00:00:00Z", "key": str(tmp_path / "key.pem")}
    monkeypatch.setattr(amdx, "_mesh_stored_cells", lambda *a, **k: [dict(row)])
    monkeypatch.setattr(amdx, "_mesh_standalone_cells", lambda *a, **k: [])
    monkeypatch.setattr(amdx, "_mesh_key_meta", lambda *a, **k: {})
    p = pathlib.Path(amdx._mesh_cells_list_path())
    p.parent.mkdir(parents=True, exist_ok=True)
    old = {"default": None, "cells": [{"name": "alpha", "instance_id": IID, "mesh_id": row["mesh_id"],
                                       "mesh_name": "lab", "base": None, "key": amdx._mesh_cell_ref(row["mesh_id"], "alpha"),
                                       "created": row["created"], "needs_approval": False}]}
    p.write_text(json.dumps(old))
    os.chmod(p, 0o600)
    cell = {"instance_id": IID}
    assert amdx._cell_follows(cell) is False                                  # an older file: off
    amdx._mesh_cells_list_set(lambda lst: None)                               # another write
    assert amdx._cell_follows(cell) is False and "follow" not in json.loads(p.read_text())
    amdx._cell_follow_set(IID, True)                                          # `mesh cell follow alpha on`
    assert amdx._cell_follows(cell) is True and json.loads(p.read_text())["follow"] == [IID]
    amdx._mesh_cells_list_set(lambda lst: None)                               # another write keeps it
    assert amdx._cell_follows(cell) is True
    amdx._cell_follow_set(IID, False)                                         # `… off`
    assert amdx._cell_follows(cell) is False and "follow" not in json.loads(p.read_text())


# --- the on/off line: «name» (where): …, never run together ------------------------------

@pytest.mark.parametrize("cell,where", [({"mesh_id": "msh_1", "mesh_name": "desktop-mesh"}, "mesh «desktop-mesh»"),
                                        ({"mesh_id": "msh_1"}, "mesh msh_1"),
                                        ({"mesh_id": None}, "standalone")])
@pytest.mark.parametrize("on", [True, False])
def test_the_follow_line_puts_the_mesh_in_brackets(monkeypatch, capsys, cell, where, on):
    c = {"name": "win-cell", "instance_id": "ins_" + "a" * 26, **cell}
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda: [c])
    monkeypatch.setattr(amdx, "_mesh_cell_pick", lambda cells, name, mesh: c)
    monkeypatch.setattr(amdx, "_cell_follow_set", lambda iid, v: None)
    import types as _t
    assert amdx.cmd_mesh_cell_follow(_t.SimpleNamespace(name="win-cell", state="on" if on else "off", mesh=None)) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"«win-cell» ({where}): its conversation ")
    assert "»mesh" not in out and "»standalone" not in out
