"""CLI 0.31.10: restarting a stored cell resumes the cell's last Claude Code session by default.

- a4sx records the cell's session id (and its folder) per cell on this host while the cell runs, and again when it
  ends: the id can change during a launch (a fork, a /clear, a resume into a new id), the last one counts. Only an id
  with its transcript replaces the one before (a session nobody typed in has none);
- `a4sx launch --cell X` without a session of its own resumes that id, with one line saying so, if its transcript is
  still there; #2289: from another folder too, the launch moving into the folder it ran in (only on the cell's
  protected record), with one line; a missing transcript or a folder not on this host starts a new session with one
  line;
- `--new-session`, Claude Code's own session flags after `--` or in the profile, and `--a4sx-session` win;
- the record sits in the cell's a4sx state dir, which the cell may neither read nor write (deny rules, sandbox).
Every test runs with a temp HOME and a temp CLAUDE_CONFIG_DIR: never the real ~/.claude.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import sys
import types

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, ns, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import CODE, _launch, _launch_ns, _redeem_ok, launcher  # noqa: F401
from tests.test_cli_mesh_cell_first import CARD, REDEEM  # noqa: F401
from tests.test_cli_cell_resume_2036 import _hermetic, _registry, PID  # noqa: F401

SID = "0b6f9c1e-4d2a-4c8e-9f00-123456789abc"
FORK = "5e5e5e5e-7777-4888-9999-aaaabbbbcccc"
IID = "ci_test_instance_1"
NAME = "reviewer"


def _overlay() -> pathlib.Path:
    return pathlib.Path(amdx._state_home(), "a4sx", "harness", NAME, "claude")


def _transcript(cwd: str, sid: str = SID, *records) -> pathlib.Path:
    proj = _overlay() / "projects" / amdx._project_dir_name(cwd)
    proj.mkdir(parents=True, exist_ok=True)
    os.makedirs(cwd, exist_ok=True)   # 0.45.1: the folder it ran in is there (a gone one says so, see below)
    p = proj / f"{sid}.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in ({"sessionId": sid},) + records))
    return p


def _a(**kw):
    base = dict(mesh_cell={"name": NAME, "instance_id": IID}, new_session=False, session=None, passthrough=[])
    base.update(kw)
    return types.SimpleNamespace(**base)


def _pick(a, flags=(), interactive=True):
    """Both steps as cmd_launch runs them: the decision before any mint, then the profile's flags, then the line."""
    amdx._cell_resume_decide(a, NAME, interactive)
    sid = amdx._cell_resume_apply(a, list(flags))
    amdx._cell_resume_say(a)
    return sid


@pytest.fixture
def here(tmp_path, monkeypatch):
    d = tmp_path / "proj"
    d.mkdir()
    monkeypatch.chdir(d)
    return os.path.realpath(str(d))


def test_version():
    assert amdx.__version__ == "1.1.1"


# ---- the pick -------------------------------------------------------------------------------------------------
def test_a_restart_resumes_the_recorded_session_with_one_line(here, capsys):
    _transcript(here, SID, {"type": "ai-title", "aiTitle": "Old name", "sessionId": SID},
                {"type": "custom-title", "customTitle": "Fix the\x1b[2J parser", "sessionId": SID},
                {"type": "ai-title", "aiTitle": "Later ai title", "sessionId": SID})
    amdx._cell_last_put(NAME, IID, SID, here)
    a = _a(passthrough=["--verbose"])
    assert _pick(a, [], False) == SID
    assert a.passthrough == ["--resume", SID, "--verbose"]   # first: --resume takes its value
    assert capsys.readouterr().err == (f"a4sx: resuming «Fix the[2J parser» (session {SID[:8]}) — start fresh with "
                                       "--new-session\n")


def test_without_a_title_the_line_says_the_cells_last_session(here, capsys):
    _transcript(here)
    amdx._cell_last_put(NAME, IID, SID, here)
    assert _pick(_a(), [], True) == SID
    assert capsys.readouterr().err == (f"a4sx: resuming the cell's last session (session {SID[:8]}) — start fresh "
                                       "with --new-session\n")


def test_nothing_recorded_is_a_plain_new_session(here, capsys):
    a = _a()
    assert _pick(a, [], True) is None
    assert a.passthrough == [] and capsys.readouterr().err == ""


def test_another_cells_record_is_not_this_ones(here, capsys):
    _transcript(here)
    amdx._cell_last_put(NAME, "ci_other", SID, here)
    assert _pick(_a(), [], True) is None
    assert capsys.readouterr().err == ""


def _there_line(title: str, other: str, here: str) -> str:
    return (f"a4sx: resuming {title} (session {SID[:8]}) in {other}, the folder it ran in, not here ({here}): Claude "
            f"Code continues a conversation only in its own folder. To start a new one here instead: a4sx launch "
            f"--cell {NAME} --new-session\n")


@pytest.mark.parametrize("interactive", [False, True])
def test_another_folder_continues_there_in_one_line(interactive, here, tmp_path, monkeypatch, capsys):
    """#2289 item 3: the cell always continues its last conversation, from whichever folder it starts: the launch
    moves into the folder that conversation ran in (Claude Code resumes only there). No question, on a terminal or
    not, and one line."""
    other = str(tmp_path / "elsewhere")
    _transcript(other, SID, {"type": "ai-title", "aiTitle": "Port the API", "sessionId": SID})
    amdx._cell_last_put(NAME, IID, SID, other)
    monkeypatch.setattr(amdx, "_cell_profile_ask", lambda q: pytest.fail(f"asked: {q}"))
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    a = _a(passthrough=["--verbose"])
    assert _pick(a, [], interactive) == SID
    assert a.passthrough == ["--resume", SID, "--verbose"]
    assert os.path.realpath(os.getcwd()) == os.path.realpath(other)
    out = capsys.readouterr()
    assert out.out == "" and out.err == _there_line("«Port the API»", other, here)


def test_another_folder_without_a_title_says_the_cells_last_session(here, tmp_path, capsys):
    other = str(tmp_path / "elsewhere")
    _transcript(other)
    amdx._cell_last_put(NAME, IID, SID, other)
    assert _pick(_a(), [], True) == SID and os.getcwd() == os.path.realpath(other)
    assert capsys.readouterr().err == _there_line("the cell's last session", other, here)


def test_new_session_in_another_folder_starts_fresh_here_without_a_move(here, tmp_path, capsys):
    other = str(tmp_path / "elsewhere")
    _transcript(other)
    amdx._cell_last_put(NAME, IID, SID, other)
    a = _a(new_session=True)
    assert _pick(a, [], True) is None and a.passthrough == [] and os.getcwd() == here
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("own", [["-p", "do it"], ["--print", "do it"], ["--continue"]])
def test_print_or_an_own_session_flag_in_another_folder_never_moves(own, here, tmp_path, capsys):
    other = str(tmp_path / "elsewhere")
    _transcript(other)
    amdx._cell_last_put(NAME, IID, SID, other)
    a = _a(passthrough=list(own))
    assert _pick(a, [], True) is None and a.passthrough == own and os.getcwd() == here
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("flags,harness", [(["--continue"], "claude-code"), (["-p"], "claude-code"), ([], "codex")])
def test_a_profile_that_wont_resume_moves_the_launch_back(flags, harness, here, tmp_path, capsys):
    """The move happens before the mint; the profile is known only later: if its flags choose a session (or -p), or
    it runs another harness, the launch goes back to the folder it was started in, before the cwd refusals."""
    other = str(tmp_path / "elsewhere")
    _transcript(other)
    amdx._cell_last_put(NAME, IID, SID, other)
    a = _a()
    amdx._cell_resume_decide(a, NAME, True)
    assert os.getcwd() == os.path.realpath(other)
    amdx._cell_resume_keep(a, {"flags": flags}, harness)
    assert os.getcwd() == here and amdx._cell_resume_apply(a, flags) is None
    amdx._cell_resume_say(a)
    assert a.passthrough == [] and capsys.readouterr().err == ""


def test_a_backfilled_session_of_another_folder_is_never_a_move(here, tmp_path, monkeypatch, capsys):
    """Only the cell's protected record moves the launch: a session found from the overlay (which the cell can
    write) keeps the old behaviour, a new session here with the line that names the folder."""
    other = str(tmp_path / "elsewhere")
    _transcript(other)
    monkeypatch.setattr(amdx, "_cell_last_backfill", lambda name, cell: {"sid": SID, "cwd": other})
    a = _a()
    assert _pick(a, [], False) is None and a.passthrough == [] and os.getcwd() == here
    assert capsys.readouterr().err == (
        f"a4sx: the cell's last session (session {SID[:8]}) ran in {other}, not here: starting a new session (to "
        f"resume it, start the cell in that folder: cd {other}; a4sx launch --cell {NAME})\n")


def test_a_recorded_folder_a4sx_wont_start_in_is_refused_without_a_move(here, tmp_path, monkeypatch):
    """The folder from the record passes the checks a start there would: never the a4sx state dir (or inside it),
    and one that contains it only with --mesh-reduced-isolation."""
    inside = os.path.join(amdx._state_home(), "a4sx", "work")
    _transcript(inside)
    amdx._cell_last_put(NAME, IID, SID, inside)
    with pytest.raises(SystemExit) as e:
        _pick(_a(), [], True)
    assert str(e.value) == (
        f"a4sx: the cell's last session (session {SID[:8]}) ran in {amdx._tilde(inside)}, which is inside the a4sx "
        f"state dir ({amdx._tilde(os.path.join(amdx._state_home(), 'a4sx'))}): a4sx never starts an agent there, so nothing was started. "
        f"To start a new session here instead: a4sx launch --cell {NAME} --new-session")
    assert os.getcwd() == here
    above = os.path.dirname(amdx._state_home())   # contains the state dir
    _transcript(above)
    amdx._cell_last_put(NAME, IID, SID, above)
    monkeypatch.setattr(amdx, "_IPC_RISK_ACCEPTED", [False])
    with pytest.raises(SystemExit) as e:
        _pick(_a(), [], True)
    assert "which contains the a4sx state dir" in str(e.value) and "To continue it there anyway, add " \
        "--mesh-reduced-isolation. To start a new session here instead: a4sx launch --cell" in str(e.value)
    assert os.getcwd() == here
    monkeypatch.setattr(amdx, "_IPC_RISK_ACCEPTED", [True])   # accepted for this launch: it goes there
    assert _pick(_a(), [], True) == SID and os.getcwd() == os.path.realpath(above)


# ---- #2300 review: links, the check-then-move race, relative paths, PWD --------------------------------------
def _linked_refusal(folder: str) -> str:
    return (f"a4sx: the cell's last session (session {SID[:8]}) ran in {folder}, which isn't the same folder any more: "
            "a link now stands in its place or in the place of a folder above it, so nothing was started. Continuing "
            "that conversation isn't possible while a link stands there: put the real folder back at that path, or "
            f"start fresh. To start a new session here instead: a4sx launch --cell {NAME} --new-session")


@pytest.mark.parametrize("at", ["folder", "parent"])
def test_2300_a_recorded_folder_swapped_for_a_link_is_refused(at, here, tmp_path, capsys):
    """Every writer records a resolved folder; a link put in its place (or a parent's) after that would move the
    launch, with the sandbox's write access, wherever the link leads (a fake ~/.ssh in the review's probe)."""
    parent = tmp_path / "work"
    rec = parent / "proj"
    _transcript(str(rec))
    amdx._cell_last_put(NAME, IID, SID, str(rec))
    target = tmp_path / "fake-ssh" / "proj"
    target.mkdir(parents=True)
    if at == "folder":
        rec.rmdir()
        rec.symlink_to(target)
    else:
        rec.rmdir()
        parent.rmdir()
        parent.symlink_to(target.parent)
    with pytest.raises(SystemExit) as e:
        _pick(_a(), [], True)
    assert str(e.value) == _linked_refusal(str(rec)) and os.getcwd() == here
    os.chdir(target)                                   # cd to where the link leads: still refused, as the text says
    with pytest.raises(SystemExit):
        _pick(_a(), [], True)
    os.chdir(here)
    a = _a(new_session=True)                          # the command it names works: a new session here
    assert _pick(a, [], True) is None and a.passthrough == [] and os.getcwd() == here
    rec.unlink() if at == "folder" else parent.unlink()   # the real folder back at that path: it continues there
    rec.mkdir(parents=True)
    assert _pick(_a(), [], True) == SID and os.getcwd() == str(rec)


def test_2300_the_move_back_is_verified_too(here, tmp_path, monkeypatch):
    other = str(tmp_path / "elsewhere")
    _transcript(other)
    amdx._cell_last_put(NAME, IID, SID, other)
    a = _a()
    amdx._cell_resume_decide(a, NAME, True)
    assert os.getcwd() == other
    real = os.chdir
    monkeypatch.setattr(amdx.os, "chdir", lambda p: real(other if p == here else p))   # lands somewhere else
    with pytest.raises(SystemExit) as e:
        amdx._cell_resume_keep(a, {}, "codex")
    assert str(e.value) == (
        f"a4sx: the folder this launch was in changed while it moved to the cell's last folder, and it couldn't go "
        f"back to {here}, so nothing was started. Start it again from the folder you want")


def test_2300_agents_takes_a_file_too():
    assert amdx._cell_abs_path_args(["--agents", "agents.json", "-p", "hi"], "/B") == [
        "--agents", "/B/agents.json", "-p", "hi"]
    assert amdx._cell_abs_path_args(["--agents", '{"r": {}}', "--agents=a.json"], "/B") == [
        "--agents", '{"r": {}}', "--agents=/B/a.json"]


def test_2300_a_swap_between_the_check_and_the_move_moves_back_and_starts_nothing(launcher, tmp_path, monkeypatch,
                                                                                 capsys):
    from tests.test_cli_mesh_cell_first import _store_cell
    _store_cell()
    cell = amdx._mesh_find_cell(NAME, None)
    a_dir, b_dir, target = tmp_path / "a", tmp_path / "b", tmp_path / "elsewhere"
    b_dir.mkdir()
    target.mkdir()
    _transcript(str(a_dir))
    A = os.path.realpath(str(a_dir))
    amdx._cell_last_put(NAME, cell["instance_id"], SID, A)
    monkeypatch.chdir(b_dir)
    real = amdx._ipc_cwd_conflicts

    def swap(cwd):   # runs after the link check, right before the os.chdir
        if os.path.normcase(cwd) == os.path.normcase(A) and not os.path.islink(A):
            os.rmdir(A)
            os.symlink(str(target), A)
        return real(cwd)
    monkeypatch.setattr(amdx, "_ipc_cwd_conflicts", swap)
    started = []
    monkeypatch.setattr(amdx, "_cell_model_access", lambda *a, **k: started.append("mint"))
    monkeypatch.setattr(amdx, "_ipc_launch", lambda *a, **k: started.append("harness"))
    a = _launch_ns(tmp_path, cell=NAME, new_session=False, local_login=True, passthrough=[])
    assert str(_launch(a)) == _linked_refusal(A)
    assert os.getcwd() == os.path.realpath(str(b_dir)) and started == []


def test_2300_relative_path_arguments_keep_pointing_at_the_starting_folder(here, tmp_path, monkeypatch):
    other = str(tmp_path / "elsewhere")
    _transcript(other)
    amdx._cell_last_put(NAME, IID, SID, other)
    monkeypatch.setenv("A4SX_CONFIG", "my-config.json")
    monkeypatch.setenv("PWD", here)
    a = _a(passthrough=["--mcp-config", "mcp.json", "--add-dir", "lib", "docs", "--verbose", "--mcp-config={\"x\": 1}",
                        "--settings=s.json", "--system-prompt-file", "/abs/p.md", "--model", "opus"], config="cfg.json")
    amdx._cell_resume_decide(a, NAME, True)
    assert os.getcwd() == other and os.environ["PWD"] == other
    assert a.passthrough == ["--mcp-config", f"{here}/mcp.json", "--add-dir", f"{here}/lib", f"{here}/docs",
                             "--verbose", "--mcp-config={\"x\": 1}", f"--settings={here}/s.json",
                             "--system-prompt-file", "/abs/p.md", "--model", "opus"]
    assert a.config == f"{here}/cfg.json" and os.environ["A4SX_CONFIG"] == f"{here}/my-config.json"
    prof = {"flags": ["--add-dir", "shared", "--append-system-prompt-file=extra.md"]}   # the profile's, later
    amdx._cell_resume_keep(a, prof, "claude-code")
    assert prof["flags"] == ["--add-dir", f"{here}/shared", f"--append-system-prompt-file={here}/extra.md"]
    assert amdx._cell_resume_apply(a, prof["flags"]) == SID and a.passthrough[:3] == [
        "--resume", SID, "--mcp-config"]


def test_a_recorded_folder_this_account_cant_open_is_refused(here, tmp_path):
    other = tmp_path / "locked"
    _transcript(str(other))
    amdx._cell_last_put(NAME, IID, SID, str(other))
    other.chmod(0o000)
    try:
        if os.access(str(other), os.X_OK):
            pytest.skip("running as a user that ignores folder permissions")
        with pytest.raises(SystemExit) as e:
            _pick(_a(), [], True)
        assert f"ran in {other}, which this account can't open, so nothing was started." in str(e.value)
        assert os.getcwd() == here
    finally:
        other.chmod(0o700)


def test_a_gone_transcript_starts_fresh_with_one_line(here, capsys):
    amdx._cell_last_put(NAME, IID, SID, here)   # recorded, then the transcript was deleted
    a = _a()
    assert _pick(a, [], True) is None and a.passthrough == []
    assert capsys.readouterr().err == (f"a4sx: the cell's last session (session {SID[:8]}) has no transcript here any "
                                       "more: starting a new session\n")


@pytest.mark.parametrize("own", [["--resume", FORK], ["-r"], ["--continue"], ["-c"], ["--resume=" + FORK],
                                 ["--session-id", FORK], ["--fork-session"], ["--from-pr", "12"],
                                 ["-p", "do it"], ["--print", "do it"]])
def test_claude_codes_own_session_flags_win(own, here, capsys):
    _transcript(here)
    _transcript(here, FORK)   # 0.45.1: an own --resume <id> is checked: it is there
    amdx._cell_last_put(NAME, IID, SID, here)
    a = _a(passthrough=list(own))
    assert _pick(a, [], True) is None
    assert a.passthrough == own and capsys.readouterr().err == ""


def test_a_session_flag_in_the_profile_wins_too(here):
    _transcript(here)
    amdx._cell_last_put(NAME, IID, SID, here)
    assert _pick(_a(), ["--continue"], True) is None


def test_new_session_and_a_seeded_library_session_win(here, capsys):
    _transcript(here)
    amdx._cell_last_put(NAME, IID, SID, here)
    for a in (_a(new_session=True), _a(session="my-base"), _a(session="")):
        assert _pick(a, [], True) is None and a.passthrough == []
    assert capsys.readouterr().err == ""


def test_new_session_without_a_cell_is_refused(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["a4sx", "launch", "--new-session"])
    for fn in ("_set_cfg_dir", "_rewrite_legacy_base", "_rename_notice"):
        monkeypatch.setattr(amdx, fn, lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_migrate_config", lambda: None)
    with pytest.raises(SystemExit) as e:
        amdx.main()
    assert str(e.value) == "a4sx: --new-session goes with --cell (other launches start a new session anyway)"


def test_the_resume_line_drops_new_session():
    toks = amdx._cell_resume_tokens(NAME, ["launch", "--cell", NAME, "--new-session", "--local-login"], SID)
    assert toks == ["a4sx", "launch", "--cell", NAME, "--local-login", "--", "--resume", SID]


# ---- the store ----------------------------------------------------------------------------------------------
def test_the_store_is_private_and_bounded(here):
    for i in range(amdx.CELL_LAST_SESSION_MAX + 3):
        amdx._cell_last_put(NAME, f"ci_{i}", SID, here)
    p = pathlib.Path(amdx._cell_last_file(NAME))
    assert oct(p.stat().st_mode & 0o777) == "0o600"
    cells = json.loads(p.read_text())["cells"]
    assert len(cells) <= amdx.CELL_LAST_SESSION_MAX and f"ci_{amdx.CELL_LAST_SESSION_MAX + 2}" in cells
    for bad in (("", SID, here), (IID, "../../x", here), (IID, SID, "relative/dir"), (IID, None, here)):
        amdx._cell_last_put(NAME, *bad)
    assert amdx._cell_last_get(NAME, IID) is None


def test_the_store_is_outside_what_the_cell_may_read_or_write(here, tmp_path):
    store = os.path.realpath(amdx._cell_last_file(NAME))
    overlay = os.path.realpath(str(_overlay()))
    assert not store.startswith(overlay + os.sep)   # never in the cell's own (readable) overlay
    read_dirs, _files = amdx._mesh_read_denied(NAME)
    assert any(store.startswith(os.path.realpath(d) + os.sep) for d in read_dirs)
    dirs, _f = amdx._ipc_protected_paths(str(_overlay()), NAME, "isl", None, here)
    assert any(store.startswith(os.path.realpath(d) + os.sep) for d in dirs)
    _overlay().mkdir(parents=True, exist_ok=True)
    s = json.loads(pathlib.Path(amdx._ipc_settings(str(_overlay()), NAME, "isl", 1, "s", True, cwd=here,
                                                   mesh={"tier": "sandbox"})).read_text())
    agents = os.path.join(amdx._state_home(), "a4sx", "agents")
    deny = s["permissions"]["deny"]
    assert f"Read(/{agents}/**)" in deny and f"Edit(/{agents}/**)" in deny
    assert agents in s["sandbox"]["filesystem"]["denyRead"] and agents in s["sandbox"]["filesystem"]["denyWrite"]


# ---- recording, through _ipc_launch -------------------------------------------------------------------------
def _drive(launcher, tmp_path, monkeypatch, argv, harness, hargs=()):
    from tests.test_cli_cell_resume_2036 import _drive as drive
    return drive(launcher, tmp_path, monkeypatch, argv, harness, hargs=hargs)


def _iid(launcher) -> str:
    return launcher.seen["sel"]["cell"]["instance_id"]


def _write(ov, cwd, sid):
    proj = pathlib.Path(ov, "projects", amdx._project_dir_name(cwd))
    proj.mkdir(parents=True, exist_ok=True)
    (proj / f"{sid}.jsonl").write_text(json.dumps({"sessionId": sid}) + "\n")


def test_the_session_is_recorded_and_a_fork_replaces_it(launcher, tmp_path, monkeypatch):
    seen = {}

    def harness(ov, cwd, tick):
        _write(ov, cwd, SID)
        _registry(ov, SID, cwd)
        tick()
        seen["first"] = amdx._cell_last_get(NAME, _iid(launcher))
        _registry(ov, FORK, cwd)          # a fork (or /clear): a new id, no transcript yet
        os.utime(pathlib.Path(ov, "sessions", f"{PID}.json"), ns=(os.stat(ov).st_mtime_ns, 2 ** 62))
        tick()
        seen["no_transcript_yet"] = amdx._cell_last_get(NAME, _iid(launcher))
        _write(ov, cwd, FORK)
        tick()
        seen["forked"] = amdx._cell_last_get(NAME, _iid(launcher))
        return 0
    assert _drive(launcher, tmp_path, monkeypatch, ["launch", "--cell", "-", "--", "--resume", SID], harness) == 0
    cwd = os.path.realpath(os.getcwd())
    assert seen["first"] == {"sid": SID, "cwd": cwd}
    assert seen["no_transcript_yet"] == {"sid": SID, "cwd": cwd}   # an empty session never replaces the last one
    assert seen["forked"] == {"sid": FORK, "cwd": cwd}
    assert amdx._cell_last_get(NAME, _iid(launcher)) == {"sid": FORK, "cwd": cwd}   # the last one, after the exit


def test_the_final_id_is_recorded_at_the_exit_even_without_a_tick(launcher, tmp_path, monkeypatch):
    def harness(ov, cwd, tick):
        _write(ov, cwd, SID)
        _registry(ov, SID, cwd)          # a crash: the registry stays, no tick read it
        return 137
    assert _drive(launcher, tmp_path, monkeypatch, ["launch", "--cell", "-"], harness) == 137
    assert amdx._cell_last_get(NAME, _iid(launcher)) == {"sid": SID, "cwd": os.path.realpath(os.getcwd())}


def test_a_scripted_print_run_never_replaces_the_last_session(launcher, tmp_path, monkeypatch):
    def harness(ov, cwd, tick):
        _write(ov, cwd, SID)
        _registry(ov, SID, cwd)
        tick()
        return 0
    assert _drive(launcher, tmp_path, monkeypatch, ["launch", "--cell", "-", "--", "-p", "x"], harness,
                  hargs=("-p", "x")) == 0
    assert amdx._cell_last_get(NAME, _iid(launcher)) is None


def test_the_persons_private_session_is_never_recorded(launcher, tmp_path, monkeypatch):
    from tests.test_cli_cell_resume_2036 import _drive as drive
    assert drive(launcher, tmp_path, monkeypatch, ["launch", "--cell", "-"], lambda ov, cwd, tick: 0,
                 private=True) == 0
    assert amdx._cell_last_get(NAME, _iid(launcher)) is None


# ---- through cmd_launch: the restart ------------------------------------------------------------------------
def test_a_restart_through_cmd_launch_resumes_the_recorded_session(launcher, tmp_path, monkeypatch, capsys):
    def harness(ov, cwd, tick):
        _write(ov, cwd, SID)
        _registry(ov, SID, cwd)
        tick()
        return 0
    assert _drive(launcher, tmp_path, monkeypatch, ["launch", "--cell", "-", "--", "--resume", SID], harness) == 0
    capsys.readouterr()
    # the restart: `a4sx launch --cell reviewer --local-login`, up to the harness's command line
    got = {}
    monkeypatch.setattr(amdx, "_ipc_preflight", lambda a, cfg, rp, cp, flags=None: {
        "name": NAME, "island": "isl", "mesh": a.mesh_sel, "proxy_path": "p", "sandbox": False, "config_path": None,
        "cfg": None, "rate": {}, "auto_allow": None, "claude": "claude"})

    def stop(pre, argv, env, port, secret, api_key):
        got["argv"] = argv
        raise SystemExit("stop-at-ipc-launch")
    monkeypatch.setattr(amdx, "_ipc_launch", stop)
    a = _launch_ns(tmp_path, cell=NAME, new_session=False, local_login=True,
                   passthrough=["--verbose"])
    assert str(_launch(a)) == "stop-at-ipc-launch"
    argv = got["argv"]
    assert argv[argv.index("--resume") + 1] == SID and argv[-1] == "--verbose"
    err = capsys.readouterr().err
    assert f"a4sx: resuming the cell's last session (session {SID[:8]}) — start fresh with --new-session" in err
    assert "(the cell's last session)" in err and "new blank session" not in err
    # --new-session: a new session
    b = _launch_ns(tmp_path, cell=NAME, new_session=True, local_login=True, passthrough=[])
    assert str(_launch(b)) == "stop-at-ipc-launch"
    assert "--resume" not in got["argv"]
    capsys.readouterr()
    # 0.45.1 (Windows): the restart line it prints, `-- --resume <id>`, reaches Claude Code and says so
    c = _launch_ns(tmp_path, cell=NAME, new_session=False, local_login=True, passthrough=["--resume", SID])
    assert str(_launch(c)) == "stop-at-ipc-launch"
    assert got["argv"][got["argv"].index("--resume") + 1] == SID and got["argv"].count("--resume") == 1
    err = capsys.readouterr().err
    assert f"(the session {SID[:8]} you passed with --resume)" in err and "new blank session" not in err


def test_2289_a_restart_from_another_folder_starts_the_harness_in_the_sessions_folder(launcher, tmp_path,
                                                                                       monkeypatch, capsys):
    """#2289 item 3 through cmd_launch: the session ran in A (here: the agent host's folder), the cell is started in
    B (a herdr pane): the harness starts in A with --resume, the launch line says A, the line says why."""
    from tests.test_cli_mesh_cell_first import _store_cell
    _store_cell()
    cell = amdx._mesh_find_cell(NAME, None)
    a_dir, b_dir = tmp_path / "vscode-folder", tmp_path / "herdr-folder"
    b_dir.mkdir()
    _transcript(str(a_dir))
    amdx._cell_last_put(NAME, cell["instance_id"], SID, os.path.realpath(str(a_dir)))
    monkeypatch.chdir(b_dir)
    got = {}
    monkeypatch.setattr(amdx, "_ipc_preflight", lambda a, cfg, rp, cp, flags=None: got.update(pre=os.getcwd()) or {
        "name": NAME, "island": "isl", "mesh": a.mesh_sel, "proxy_path": "p", "sandbox": False, "config_path": None,
        "cfg": None, "rate": {}, "auto_allow": None, "claude": "claude"})

    def stop(pre, argv, env, port, secret, api_key):
        got["argv"], got["cwd"] = argv, os.getcwd()
        raise SystemExit("stop-at-ipc-launch")
    monkeypatch.setattr(amdx, "_ipc_launch", stop)
    a = _launch_ns(tmp_path, cell=NAME, new_session=False, local_login=True, passthrough=[])
    assert str(_launch(a)) == "stop-at-ipc-launch"
    A = os.path.realpath(str(a_dir))
    assert got["pre"] == A and got["cwd"] == A
    assert got["argv"][got["argv"].index("--resume") + 1] == SID
    err = capsys.readouterr().err
    assert _there_line("the cell's last session", A, os.path.realpath(str(b_dir))).strip() in err
    assert f" in {A}" in err.split("launching ", 1)[1].splitlines()[0]
    # --new-session in B: B, and no --resume
    monkeypatch.chdir(b_dir)
    b = _launch_ns(tmp_path, cell=NAME, new_session=True, local_login=True, passthrough=[])
    assert str(_launch(b)) == "stop-at-ipc-launch"
    assert got["cwd"] == os.path.realpath(str(b_dir)) and "--resume" not in got["argv"]


# ---- review of #2136 ----------------------------------------------------------------------------------------
def test_new_still_means_new_cell_and_not_an_ambiguous_abbreviation(monkeypatch):
    seen = {}
    monkeypatch.setattr(amdx, "cmd_launch", lambda a: seen.setdefault("a", a) and 0)
    for fn in ("_set_cfg_dir", "_rewrite_legacy_base", "_rename_notice"):
        monkeypatch.setattr(amdx, fn, lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_migrate_config", lambda: None)
    monkeypatch.setattr(sys, "argv", ["a4sx", "launch", "--new"])
    amdx.main()
    assert seen["a"].new_cell is True and seen["a"].new_session is False


@pytest.mark.parametrize("body", ["{not json", "[1, 2]", '{"cells": [1]}', '{"cells": {"ci_test_instance_1": 5}}',
                                  '{"cells": {"ci_test_instance_1": {"sid": "../x", "cwd": "/w"}}}',
                                  '{"cells": {"ci_test_instance_1": {"sid": "' + SID + '", "cwd": "rel"}}}'])
def test_a_corrupt_store_is_a_plain_new_session(body, here, capsys):
    _transcript(here)
    amdx._cell_last_put(NAME, IID, SID, here)
    pathlib.Path(amdx._cell_last_file(NAME)).write_text(body)
    a = _a()
    assert _pick(a) is None and a.passthrough == [] and capsys.readouterr().err == ""
    amdx._cell_last_put(NAME, IID, SID, here)   # and the next record replaces it
    assert amdx._cell_last_get(NAME, IID) == {"sid": SID, "cwd": here}


def test_a_folder_reached_through_a_link_is_the_same_folder(here, tmp_path, monkeypatch):
    _transcript(here)
    amdx._cell_last_put(NAME, IID, SID, here)
    link = tmp_path / "via-link"
    link.symlink_to(here)
    monkeypatch.chdir(link)
    assert _pick(_a()) == SID


def test_a_case_only_difference_is_the_same_folder_where_paths_ignore_case(here, monkeypatch):
    up = os.path.join(os.path.dirname(here), os.path.basename(here).upper())   # only the test's own folder
    assert up != here
    _transcript(here)
    amdx._cell_last_put(NAME, IID, SID, up)
    _transcript(up)
    monkeypatch.setattr(os.path, "normcase", lambda p: p.lower())   # as on Windows
    assert _pick(_a()) == SID


def test_the_move_to_the_sessions_folder_comes_before_any_router_key_is_minted(launcher, here, tmp_path, monkeypatch,
                                                                                 capsys):
    # `here`: monkeypatch.chdir restores the test's folder at teardown, as the launch moves into the session's folder
    other = str(tmp_path / "elsewhere")
    _transcript(other)
    minted = []
    monkeypatch.setattr(amdx, "_cell_model_access", lambda *a, **k: minted.append(os.getcwd()) or None)
    monkeypatch.setattr(amdx, "_cell_premint_refusals", lambda a: None)
    from tests.test_cli_mesh_cell_first import _store_cell
    _store_cell()
    cell = amdx._mesh_find_cell(NAME, None)
    amdx._cell_last_put(NAME, cell["instance_id"], SID, other)
    seen = {}
    monkeypatch.setattr(amdx, "_ipc_preflight", lambda *a, **k: seen.update(cwd=os.getcwd()) or (_ for _ in ()).throw(
        SystemExit("stop-at-ipc-preflight")))
    a = _launch_ns(tmp_path, cell=NAME, new_session=False, passthrough=[])
    assert str(_launch(a)) == "stop-at-ipc-preflight"
    assert seen["cwd"] == os.path.realpath(other)   # the cwd refusals check the session's folder
    assert all(c == os.path.realpath(other) for c in minted)


def test_another_harness_or_an_odd_name_is_never_asked(here, tmp_path, capsys):
    other = str(tmp_path / "elsewhere")
    _transcript(other)
    amdx._cell_last_put(NAME, IID, SID, other)
    a = _a(harness="codex")
    amdx._cell_resume_decide(a, NAME, True)   # would ask, and stdin has nothing to answer
    assert a._cell_resume is None and capsys.readouterr().err == ""
    b = _a()
    amdx._cell_resume_decide(b, "../x", True)
    assert b._cell_resume is None


# ---- 0.45.1: the launch line's "(…)" names the session Claude Code's own flags choose -------------------------
@pytest.mark.parametrize("passthrough,flags,want", [
    ([], [], "new blank session"),
    (["--verbose"], [], "new blank session"),
    (["--resume", "0123456789abcdef"], [], "the session 01234567 you passed with --resume"),
    (["-r=0123456789abcdef"], [], "the session 01234567 you passed with -r"),
    (["--resume"], [], "the session you pick in Claude Code's list, as --resume asks"),
    (["--resume", "--verbose"], [], "the session you pick in Claude Code's list, as --resume asks"),
    (["--continue"], [], "this folder's most recent session, as --continue asks"),
    (["--fork-session", "-c"], [], "this folder's most recent session, as -c asks"),
    (["--session-id", "deadbeef-0000"], [], "the session deadbeef you passed with --session-id"),
    (["--resume", "x\x1b[2J"], [], "the session you pick in Claude Code's list, as --resume asks"),
    ([], ["--continue"], "this folder's most recent session, as --continue asks"),
    (["-p", "hi"], [], "new blank session"),
])
def test_0451_the_launch_kind_names_the_session_flag(passthrough, flags, want):
    a = types.SimpleNamespace(passthrough=passthrough)
    assert amdx._launch_kind(a, [], flags) == want


def test_0451_a_base_or_the_cells_last_session_still_wins():
    assert amdx._launch_kind(types.SimpleNamespace(passthrough=["--resume", "x"]), ["--resume", "y"]) == "from base"
    a = types.SimpleNamespace(passthrough=["--resume", "abc"], _cell_resumed="abc")
    assert amdx._launch_kind(a, []) == "the cell's last session"


# ---- #2245: a provisioned (or otherwise created) cell restarts as the stored cell -------------------------------
def test_2245_a_provisioned_cell_restarts_by_its_stored_name(monkeypatch):
    argv = ["launch", "--cell", "-", "--provision-token-file", "/run/t/token", "--mesh", "msh_" + "1" * 32,
            "--as", "smoke-1", "--mesh-reduced-isolation"]
    monkeypatch.setattr(amdx, "_mesh_stored_cells", lambda mesh_id=None, name=None: [{"name": name}])
    toks = amdx._cell_resume_tokens("smoke-1", argv, None)
    assert toks == ["a4sx", "launch", "--cell", "smoke-1", "--mesh-reduced-isolation"]
    assert not any("provision" in t for t in toks) and "--as" not in toks
    # the same name stored in two meshes: --mesh stays, so the restart picks this one
    monkeypatch.setattr(amdx, "_mesh_stored_cells", lambda mesh_id=None, name=None: [{"name": name}] * 2)
    toks = amdx._cell_resume_tokens("smoke-1", argv, SID)
    assert toks == ["a4sx", "launch", "--cell", "smoke-1", "--mesh", "msh_" + "1" * 32, "--mesh-reduced-isolation",
                    "--", "--resume", SID]


def test_2245_a_stored_cells_own_flags_are_kept(monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_stored_cells", lambda mesh_id=None, name=None: [{"name": name}])
    argv = ["launch", "--cell", NAME, "--mesh", "msh_" + "1" * 32, "--mesh-reduced-isolation"]
    assert amdx._cell_resume_tokens(NAME, argv, None) == ["a4sx", "launch", "--cell", NAME, "--mesh",
                                                           "msh_" + "1" * 32, "--mesh-reduced-isolation"]
