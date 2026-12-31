"""CLI 0.59.4 (#2295): a cell's overlay links IPC_OVERLAY_LINKS to the person's own ~/.claude/<entry>. When the person
renames or deletes one of those while the link exists, the next start used to die silently in Claude Code (WinError 3 /
ENOENT). Now a4sx's own dangling link is handled before the overlay's checks: projects gets an empty private folder of
the person's at that path (the link stays) and one line; every other entry only loses a4sx's own link, in one line
(settings.json on Linux/macOS stays linked ahead, #2057). Something of the person's in the way, or a folder a4sx can't
make, refuses with the command and nothing changed; a link pointing elsewhere keeps its foreign-link refusal.
Everything lives under tmp_path."""
from __future__ import annotations

import errno
from tests._builders import load_python_module
import os
import pathlib
import shlex
import stat
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_2295_dangling", cache=False)

AID = "I" + "A" * 43
SHORT = "AAAAAAAA"
CWD = "/w/proj"
ASIDE = "projects.a4sx-aside-20261121T101500Z"


@pytest.fixture
def env(monkeypatch, tmp_path, short_tmp_dir):
    state, user = tmp_path / "state", tmp_path / "user-claude"
    state.mkdir()
    user.mkdir()
    run = short_tmp_dir   # short: unix socket paths cap at 107 bytes (removed at teardown)
    run.chmod(0o700)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(user))
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: str(run))
    monkeypatch.setattr(amdx.time, "gmtime", lambda *a: amdx.time.struct_time((2026, 11, 21, 10, 15, 0, 5, 325, 0)))
    del amdx._IPC_OVERLAY_SAID[:]
    return {"tmp": tmp_path, "user": user}


def _launch() -> pathlib.Path:
    return pathlib.Path(amdx._ipc_overlay("alice", AID, SHORT, CWD)[0])


def _linked(env, *entries) -> pathlib.Path:
    """The person has these entries; the cell's first launch links them."""
    for e in entries:
        p = env["user"] / e
        if e.endswith((".json", ".md")):
            p.write_text("{}" if e.endswith(".json") else "# mine\n")
        else:
            p.mkdir()
    o = _launch()
    for e in entries:
        assert os.readlink(o / e) == str(env["user"] / e)
    return o


def _made(up) -> str:
    return (f"your own Claude projects folder ({amdx._tilde(str(up))}) was missing (renamed or deleted), so a4sx made "
            "an empty one there to let «alice» start; its earlier conversations are not in it, so --resume won't find "
            "them unless you put that folder back.")


def test_version():
    assert amdx.__version__ == "1.1.1"


# ---- projects (Linux/macOS) ---------------------------------------------------------------------------------------
def test_a_dangling_projects_link_gets_an_empty_private_folder_the_link_stays_and_one_line(env, capsys):
    o = _linked(env, "projects")
    (env["user"] / "projects" / "-w-proj").mkdir()
    (env["user"] / "projects" / "-w-proj" / "s.jsonl").write_text("x\n")
    os.rename(env["user"] / "projects", env["user"] / "projects.old")   # the person renamed it
    capsys.readouterr()
    assert _launch() == o                                                # the launch goes on
    up = env["user"] / "projects"
    st = os.lstat(up)
    assert stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700 and os.listdir(up) == []
    assert os.readlink(o / "projects") == str(up)                        # the link stays
    assert capsys.readouterr().err == f"{amdx.PROG}: {_made(up)}\n"
    assert amdx._IPC_OVERLAY_SAID == [_made(up)]                         # the launch's notices get it
    assert (env["user"] / "projects.old" / "-w-proj" / "s.jsonl").read_text() == "x\n"   # theirs, untouched
    assert _launch() == o and capsys.readouterr().err == "" and amdx._IPC_OVERLAY_SAID == []   # said once


def test_the_launch_hands_the_line_to_the_session_and_the_log():
    src = (ROOT / "cli" / "amdx.py").read_text()
    body = src[src.index("def _ipc_launch_locked("):]
    body = body[:body.index("\ndef ", 1)]   # the whole function (a fixed window broke when it grew)
    assert 'for said in _IPC_OVERLAY_SAID:' in body and 'notices.say_session("overlay-projects", said)' in body


def test_the_whole_config_folder_gone_is_made_private_too_and_the_others_drop_in_one_line(env, capsys):
    o = _linked(env, "projects", "skills", "CLAUDE.md")
    for e in ("skills", "projects"):
        os.rmdir(env["user"] / e)
    os.unlink(env["user"] / "CLAUDE.md")
    os.rmdir(env["user"])
    capsys.readouterr()
    assert _launch() == o
    u = env["user"]
    assert stat.S_IMODE(os.lstat(u).st_mode) == 0o700 and stat.S_IMODE(os.lstat(u / "projects").st_mode) == 0o700
    made = (f"your own Claude projects folder ({u / 'projects'}) was missing (renamed or deleted), so a4sx made an "
            f"empty one there (and your Claude config folder {u}, missing too) to let «alice» start; its earlier "
            "conversations are not in it, so --resume won't find them unless you put that folder back.")
    dropped = (f"your own Claude CLAUDE.md and skills (in {u}) were missing (renamed or deleted), so a4sx removed the "
               "cell's links to them to let «alice» start; the cell runs without them, as Claude Code does for anyone "
               "who has none, and the next launch links them again once they're back.")
    assert amdx._IPC_OVERLAY_SAID == [made, dropped]
    assert not os.path.lexists(o / "skills") and not os.path.lexists(o / "CLAUDE.md")
    assert os.readlink(o / "settings.json") == str(u / "settings.json")   # linked ahead, as always (#2057)


def test_a_parent_a4sx_cant_write_refuses_with_the_command_and_nothing_changes(env, monkeypatch, capsys):
    o = _linked(env, "projects")
    os.rmdir(env["user"] / "projects")
    up = env["user"] / "projects"
    real = amdx.pf_mkdir_private

    def mk(p):   # as root a chmod 0500 wouldn't stop the mkdir: the refusal of an unwritable parent, simulated
        if str(p) == str(up):
            raise PermissionError(errno.EACCES, "Permission denied", str(p))
        return real(p)
    monkeypatch.setattr(amdx, "pf_mkdir_private", mk)
    capsys.readouterr()
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    assert str(e.value) == (
        f"refusing to start «alice»: your own Claude projects folder ({up}), which the cell's Claude config links to, "
        "is missing (renamed or deleted), and a4sx couldn't make an empty one there: Permission denied. Nothing was "
        "changed, and the cell doesn't start: Claude Code can't start without that folder. Put your projects folder "
        f"back at {up}, or fix that and make an empty one yourself, private to you: mkdir -m 700 -- "
        f"{shlex.quote(str(up))} — then launch again.")
    assert not os.path.lexists(up) and os.readlink(o / "projects") == str(up) and amdx._IPC_OVERLAY_SAID == []
    monkeypatch.setattr(amdx, "pf_mkdir_private", real)
    subprocess.run(["sh", "-c", f"mkdir -m 700 -- {shlex.quote(str(up))}"], check=True, timeout=30)   # the fix
    assert _launch() == o and amdx._IPC_OVERLAY_SAID == []               # the person's own folder: nothing to say


def test_a_config_folder_made_then_projects_failing_removes_that_empty_folder_again(env, monkeypatch):
    o = _linked(env, "projects")
    os.rmdir(env["user"] / "projects")
    os.unlink(o / "settings.json")                                       # (its link-ahead remakes the folder)
    os.rmdir(env["user"])
    monkeypatch.setattr(amdx, "_ipc_link_ahead", lambda *a: None)
    real = amdx.pf_mkdir_private

    def mk(p):
        if str(p).endswith("projects"):
            raise OSError(errno.ENOSPC, "No space left on device", str(p))
        return real(p)
    monkeypatch.setattr(amdx, "pf_mkdir_private", mk)
    with pytest.raises(amdx.ConfigError, match="couldn't make an empty one there: No space left on device"):
        _launch()
    assert not os.path.lexists(env["user"])                              # nothing changed


@pytest.mark.parametrize("kind", ["file", "dangling-link", "link-to-file"])
def test_something_of_yours_in_the_way_refuses_with_mv_and_nothing_changes(env, kind):
    o = _linked(env, "projects")
    up = env["user"] / "projects"
    os.rmdir(up)
    elsewhere = env["tmp"] / "dotfiles-projects"
    if kind == "file":
        up.write_text("not a folder")
        what = "a file"
    elif kind == "dangling-link":
        up.symlink_to(elsewhere)
        what = f"a link to {elsewhere}, which is missing"
    else:
        elsewhere.write_text("x")
        up.symlink_to(elsewhere)
        what = f"a link to {elsewhere}, which isn't a folder"
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    cmd = f"mv -n -- {shlex.quote(str(up))} {shlex.quote(str(env['user'] / ASIDE))}"
    assert str(e.value) == (
        f"refusing to start «alice»: the cell's Claude config links to your own Claude projects folder ({up}), but "
        f"that is {what}, not a folder, so Claude Code couldn't save the cell's conversations there and wouldn't "
        f"start. a4sx doesn't change what is yours, so nothing was changed. Move it aside: {cmd} — then launch "
        "again: a4sx makes an empty projects folder there (or put your projects folder back in its place first).")
    assert os.path.lexists(up) and not os.path.isdir(up) and os.readlink(o / "projects") == str(up)
    assert not elsewhere.exists() if kind == "dangling-link" else True   # never followed or made
    subprocess.run(["sh", "-c", cmd], check=True, timeout=30)             # the command works
    assert _launch() == o and os.path.isdir(up) and amdx._IPC_OVERLAY_SAID == [_made(up)]


# ---- the other entries (Linux/macOS) ------------------------------------------------------------------------------
def test_a_dangling_claude_md_link_is_dropped_in_one_line_and_linked_again_once_back(env, capsys):
    o = _linked(env, "CLAUDE.md")
    os.rename(env["user"] / "CLAUDE.md", env["tmp"] / "CLAUDE.md.bak")
    capsys.readouterr()
    assert _launch() == o and not os.path.lexists(o / "CLAUDE.md")
    text = (f"your own Claude CLAUDE.md ({env['user'] / 'CLAUDE.md'}) was missing (renamed or deleted), so a4sx removed "
            "the cell's link to it to let «alice» start; the cell runs without it, as Claude Code does for anyone who "
            "has none, and the next launch links it again once it's back.")
    assert capsys.readouterr().err == f"{amdx.PROG}: {text}\n" and amdx._IPC_OVERLAY_SAID == [text]
    assert (env["tmp"] / "CLAUDE.md.bak").read_text() == "# mine\n"
    assert _launch() == o and amdx._IPC_OVERLAY_SAID == []               # nothing left to say
    os.rename(env["tmp"] / "CLAUDE.md.bak", env["user"] / "CLAUDE.md")
    assert _launch() == o and os.readlink(o / "CLAUDE.md") == str(env["user"] / "CLAUDE.md")


def test_a_dangling_settings_link_stays_linked_ahead_on_posix(env, capsys):
    """#2057: settings.json is linked even before you have one (a file made later is picked up); Claude Code reads a
    missing settings file as none. So its dangling link is the normal state on Linux/macOS: kept, nothing said."""
    o = _linked(env, "settings.json")
    os.unlink(env["user"] / "settings.json")
    capsys.readouterr()
    assert _launch() == o and os.readlink(o / "settings.json") == str(env["user"] / "settings.json")
    assert capsys.readouterr().err == "" and amdx._IPC_OVERLAY_SAID == []


def test_a_dangling_skills_link_is_dropped_never_made_again(env, capsys):
    o = _linked(env, "skills")
    os.rmdir(env["user"] / "skills")
    capsys.readouterr()
    assert _launch() == o and not os.path.lexists(o / "skills") and not os.path.lexists(env["user"] / "skills")
    assert amdx._IPC_OVERLAY_SAID == [
        f"your own Claude skills ({env['user'] / 'skills'}) was missing (renamed or deleted), so a4sx removed the "
        "cell's link to it to let «alice» start; the cell runs without it, as Claude Code does for anyone who has "
        "none, and the next launch links it again once it's back."]


def test_your_own_entry_that_is_itself_a_dangling_link_is_left_alone(env, capsys):
    o = _linked(env, "skills")
    os.rmdir(env["user"] / "skills")
    (env["user"] / "skills").symlink_to(env["tmp"] / "dotfiles-skills")   # yours: points nowhere
    assert _launch() == o and os.readlink(o / "skills") == str(env["user"] / "skills")
    assert os.path.islink(env["user"] / "skills") and amdx._IPC_OVERLAY_SAID == []


def test_a_foreign_dangling_link_still_refuses_as_before_and_is_never_touched(env, tmp_path):
    o = _linked(env)
    planted = tmp_path / "elsewhere" / "skills"                           # missing, outside your config
    (o / "skills").symlink_to(planted)
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    assert str(e.value).startswith(f"refusing the overlay: {o / 'skills'} is a link a4sx did not make (to {planted}): "
                                   "it points somewhere other than your own skills")
    assert os.readlink(o / "skills") == str(planted) and not planted.parent.exists()
    assert amdx._IPC_OVERLAY_SAID == []


def test_a_foreign_projects_link_still_refuses_and_nothing_is_made(env, tmp_path):
    o = _linked(env)
    planted = tmp_path / "elsewhere" / "projects"
    (o / "projects").symlink_to(planted)
    with pytest.raises(amdx.ConfigError, match="is a link a4sx did not make"):
        _launch()
    assert not planted.parent.exists() and not os.path.lexists(env["user"] / "projects")


def test_a_dangling_link_not_owned_by_you_is_left_to_the_owner_refusal(env, monkeypatch):
    o = _linked(env, "skills")
    os.rmdir(env["user"] / "skills")
    real = os.lstat

    class St:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, k):
            return 4242 if k == "st_uid" else getattr(self._st, k)
    monkeypatch.setattr(amdx.os, "lstat", lambda p, *a, **k: St(real(p)) if str(p) == str(o / "skills")
                        else real(p, *a, **k))
    with pytest.raises(amdx.ConfigError, match="is owned by uid 4242, not by you"):
        _launch()
    assert os.path.islink(o / "skills")


# ---- Windows (simulated: sys.platform win32, the ACL reads faked; a symlink stands in for the junction) -------------
ME = "S-1-5-21-1111-2222-3333-1001"
FA = 0x1F01FF


@pytest.fixture
def win(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(amdx, "_pf_win_user_sid", lambda: ME)
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda p: (ME, [(0, 0, FA, ME), (0, 0, FA, "S-1-5-18")]))
    monkeypatch.setattr(amdx, "_ipc_win_sources_check", lambda *a, **k: None)   # #2108's source check: its own tests
    monkeypatch.setattr(amdx.time, "gmtime", lambda *a: amdx.time.struct_time((2026, 11, 21, 10, 15, 0, 5, 325, 0)))
    made = []
    u, o = tmp_path / "u", tmp_path / "harness" / "cell01" / "claude"
    u.mkdir()
    o.mkdir(parents=True)
    real_mkdir = os.mkdir

    def create_dir(p):   # CreateDirectoryW with the private DACL, recorded
        made.append(str(p))
        real_mkdir(p, 0o700)
    monkeypatch.setattr(amdx, "_pf_win_create_dir", create_dir)
    monkeypatch.setattr(amdx.os, "mkdir", lambda *a, **k: pytest.fail("a plain os.mkdir on Windows"))
    del amdx._IPC_OVERLAY_SAID[:]
    return {"u": u, "o": o, "made": made}


def _junction(o: pathlib.Path, u: pathlib.Path, e: str):
    import posix
    posix.symlink(str(u / e), str(o / e))


def test_windows_a_dangling_projects_junction_gets_a_private_folder_through_the_windows_helper(win, capsys):
    o, u = win["o"], win["u"]
    _junction(o, u, "projects")
    amdx._ipc_overlay_check_win(str(o), str(u))
    assert win["made"] == [str(u / "projects")] and os.path.isdir(u / "projects")
    assert os.readlink(o / "projects") == str(u / "projects")            # the junction stays
    text = (f"your own Claude projects folder ({u / 'projects'}) was missing (renamed or deleted), so a4sx made an "
            "empty one there to let «cell01» start; its earlier conversations are not in it, so --resume won't find "
            "them unless you put that folder back.")
    assert amdx._IPC_OVERLAY_SAID == [text] and capsys.readouterr().err == f"{amdx.PROG}: {text}\n"
    del amdx._IPC_OVERLAY_SAID[:]
    amdx._ipc_overlay_check_win(str(o), str(u))                          # now fine, nothing more said
    assert amdx._IPC_OVERLAY_SAID == [] and win["made"] == [str(u / "projects")]


def test_windows_the_helper_failing_refuses_with_new_item(win, monkeypatch):
    o, u = win["o"], win["u"]
    _junction(o, u, "projects")

    def deny(p):
        raise PermissionError(errno.EACCES, "Access is denied.", str(p))   # Windows' text ends in a full stop
    monkeypatch.setattr(amdx, "_pf_win_create_dir", deny)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(o), str(u))
    assert ("refusing to start «cell01»: your own Claude projects folder" in str(e.value)
            and "couldn't make an empty one there: Access is denied. Nothing was changed" in str(e.value)
            and ".." not in str(e.value)
            and f"make an empty one yourself, private to you: New-Item -ErrorAction Stop -ItemType Directory -Path '{u / 'projects'}' | "
                f"Out-Null; icacls '{u / 'projects'}' /inheritance:r /grant:r '*{ME}:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' — "
                "then launch again." in str(e.value))
    assert not os.path.lexists(u / "projects") and os.path.islink(o / "projects")


def test_windows_a_file_in_the_way_refuses_with_rename_item(win):
    o, u = win["o"], win["u"]
    _junction(o, u, "projects")
    (u / "projects").write_text("x")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(o), str(u))
    assert f"but that is a file, not a folder" in str(e.value)
    assert f"Move it aside: Rename-Item -LiteralPath '{u / 'projects'}' -NewName '{ASIDE}' — then launch" in str(e.value)
    assert (u / "projects").read_text() == "x" and win["made"] == []


def test_windows_dangling_settings_and_a_skills_junction_are_dropped_in_one_line(win, monkeypatch):
    """Windows never links settings.json ahead (a dangling link fails the ownership test): there it is dropped like
    the rest. A directory junction is removed as a directory entry (os.rmdir removes the link, not its target)."""
    o, u = win["o"], win["u"]
    _junction(o, u, "settings.json")
    _junction(o, u, "skills")
    real_lstat, rmdirs = os.lstat, []

    class St:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, k):
            return 0x10 | 0x400 if k == "st_file_attributes" else getattr(self._st, k)
    monkeypatch.setattr(amdx.os, "lstat", lambda p, *a, **k: St(real_lstat(p)) if str(p) == str(o / "skills")
                        else real_lstat(p, *a, **k))
    monkeypatch.setattr(amdx.os, "rmdir", lambda p: (rmdirs.append(str(p)), os.unlink(p)))
    amdx._ipc_overlay_check_win(str(o), str(u))
    assert rmdirs == [str(o / "skills")] and os.listdir(o) == []
    assert amdx._IPC_OVERLAY_SAID == [
        f"your own Claude settings.json and skills (in {u}) were missing (renamed or deleted), so a4sx removed the "
        "cell's links to them to let «cell01» start; the cell runs without them, as Claude Code does for anyone who "
        "has none, and the next launch links them again once they're back."]


def test_windows_a_foreign_junction_still_refuses(win, tmp_path):
    o, u = win["o"], win["u"]
    import posix
    posix.symlink(str(tmp_path / "elsewhere" / "projects"), str(o / "projects"))
    with pytest.raises(amdx.ConfigError, match="is a link a4sx did not make"):
        amdx._ipc_overlay_check_win(str(o), str(u))
    assert win["made"] == [] and not os.path.lexists(u / "projects")


# ---- review of #2296 ----------------------------------------------------------------------------------------------
def test_plugins_dropped_then_the_cell_makes_its_own_then_yours_comes_back_refuses_with_the_command_said(env, capsys):
    """Claude Code makes plugins/ in its config dir by itself: the line says the next launch after yours is back
    refuses until the cell's is moved aside, with the command, and that command works."""
    o = _linked(env, "plugins")
    os.rmdir(env["user"] / "plugins")
    capsys.readouterr()
    assert _launch() == o and not os.path.lexists(o / "plugins")
    cmd = (f"mv -n -- {shlex.quote(str(o / 'plugins'))} "
           f"{shlex.quote(str(o / 'plugins.a4sx-aside-20261121T101500Z'))}")
    text = (f"your own Claude plugins folder ({env['user'] / 'plugins'}) was missing (renamed or deleted), so a4sx "
            "removed the cell's link to it to let «alice» start; the cell runs without your plugins. Claude Code may "
            "make a plugins folder of the cell's own meanwhile (it does for its plugin marketplace); if it does, the "
            f"first launch after yours is back refuses until you move the cell's aside: {cmd} — then a4sx links "
            "yours again.")
    assert amdx._IPC_OVERLAY_SAID == [text] and capsys.readouterr().err == f"{amdx.PROG}: {text}\n"
    (o / "plugins").mkdir()                                              # Claude Code in the cell
    (o / "plugins" / "known_marketplaces.json").write_text("{}")
    (env["user"] / "plugins").mkdir()                                    # yours, back
    with pytest.raises(amdx.ConfigError, match="is a real folder where a link to your own plugins belongs"):
        _launch()
    subprocess.run(["sh", "-c", cmd], check=True, timeout=30)             # the command the line gave
    assert _launch() == o and os.readlink(o / "plugins") == str(env["user"] / "plugins")
    assert (o / "plugins.a4sx-aside-20261121T101500Z" / "known_marketplaces.json").read_text() == "{}"


def test_plugins_and_others_dropped_say_two_lines(env):
    o = _linked(env, "plugins", "skills")
    os.rmdir(env["user"] / "plugins")
    os.rmdir(env["user"] / "skills")
    assert _launch() == o
    assert len(amdx._IPC_OVERLAY_SAID) == 2 and amdx._IPC_OVERLAY_SAID[0].startswith("your own Claude skills (")
    assert amdx._IPC_OVERLAY_SAID[1].startswith("your own Claude plugins folder (")


def test_a_link_that_cant_be_removed_refuses_with_rm_and_says_what_was_done_already(env, monkeypatch, capsys):
    o = _linked(env, "projects", "agents", "skills")
    for e in ("projects", "agents", "skills"):
        os.rmdir(env["user"] / e)
    real = amdx._ipc_unlink_link

    def bad(p):
        if p.endswith("skills"):
            raise PermissionError(errno.EACCES, "Permission denied", p)
        return real(p)
    monkeypatch.setattr(amdx, "_ipc_unlink_link", bad)
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    u = env["user"]
    assert str(e.value) == (
        f"refusing to start «alice»: your own Claude skills ({u / 'skills'}) is missing (renamed or deleted), and a4sx "
        f"couldn't remove the cell's link to it ({o / 'skills'}): Permission denied. Already done before that: a4sx "
        f"made an empty projects folder at {u / 'projects'}; a4sx removed the cell's link to your agents; nothing else "
        f"was changed. The cell doesn't start. Remove the link: rm -- {shlex.quote(str(o / 'skills'))} — that removes "
        "only the link, never anything of yours — then launch again.")
    assert os.path.isdir(u / "projects") and not os.path.lexists(o / "agents") and os.path.islink(o / "skills")
    assert "removed the cell's link to it to let «alice» start" in capsys.readouterr().err   # the agents line, said


def test_a_link_that_cant_be_removed_first_says_nothing_else_changed(env, monkeypatch):
    o = _linked(env, "skills")
    os.rmdir(env["user"] / "skills")
    monkeypatch.setattr(amdx, "_ipc_unlink_link",
                        lambda p: (_ for _ in ()).throw(OSError(errno.EBUSY, "Device or resource busy", p)))
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    assert ": Device or resource busy. Nothing else was changed. The cell doesn't start. Remove the link: rm -- " \
        in str(e.value)


def test_a_target_back_before_the_removal_keeps_the_link_and_says_nothing(env, monkeypatch):
    o = _linked(env, "skills")
    os.rmdir(env["user"] / "skills")
    real, calls = amdx._ipc_dangling_own, []

    def spy(p, src):
        r = real(p, src)
        if p.endswith("skills"):
            calls.append(r)
            if len(calls) == 1:
                os.mkdir(src)   # yours, back between the scan and the removal
        return r
    monkeypatch.setattr(amdx, "_ipc_dangling_own", spy)
    assert _launch() == o and os.readlink(o / "skills") == str(env["user"] / "skills")
    assert amdx._IPC_OVERLAY_SAID == [] and calls[0] is True


def test_a_projects_folder_that_appears_while_a4sx_looks_is_taken_silently(env, monkeypatch):
    o = _linked(env, "projects")
    up = env["user"] / "projects"
    os.rmdir(up)
    real = amdx.pf_mkdir_private

    def mk(p):
        if str(p) == str(up):
            os.mkdir(p, 0o755)   # another launch of this cell, or you
        return real(p)
    monkeypatch.setattr(amdx, "pf_mkdir_private", mk)
    assert _launch() == o and os.path.isdir(up) and amdx._IPC_OVERLAY_SAID == []


def test_a_file_that_appears_while_a4sx_looks_refuses(env, monkeypatch):
    o = _linked(env, "projects")
    up = env["user"] / "projects"
    os.rmdir(up)
    real = amdx.pf_mkdir_private

    def mk(p):
        if str(p) == str(up):
            up.write_text("x")
        return real(p)
    monkeypatch.setattr(amdx, "pf_mkdir_private", mk)
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    assert (f"links to your own Claude projects folder ({up}), but that is something that appeared there while a4sx "
            f"looked, not a folder") in str(e.value)
    assert f"Move it aside: mv -n -- {shlex.quote(str(up))} {shlex.quote(str(env['user'] / ASIDE))}" in str(e.value)
    assert up.read_text() == "x" and amdx._IPC_OVERLAY_SAID == []


def test_a_file_at_your_config_path_appearing_while_a4sx_looks_refuses_naming_it(env, monkeypatch):
    o = _linked(env, "projects")
    os.unlink(o / "settings.json")
    monkeypatch.setattr(amdx, "_ipc_link_ahead", lambda *a: None)
    u = env["user"]
    os.rmdir(u / "projects")
    os.rmdir(u)
    real = amdx.pf_mkdir_private

    def mk(p):
        if str(p) == str(u):
            u.write_text("x")
        return real(p)
    monkeypatch.setattr(amdx, "pf_mkdir_private", mk)
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    cmd = f"mv -n -- {shlex.quote(str(u))} {shlex.quote(str(env['tmp'] / 'user-claude.a4sx-aside-20261121T101500Z'))}"
    assert str(e.value) == (
        f"refusing to start «alice»: the cell's Claude config links into your own Claude config folder ({u}), which "
        "was missing, but while a4sx made it something else appeared there instead of a folder, so Claude Code "
        "couldn't save the cell's conversations in it and wouldn't start. a4sx doesn't change what is yours, so "
        f"nothing was changed. Move it aside: {cmd} — then launch again: a4sx makes an empty Claude config folder "
        "with an empty projects folder there (or put your Claude config folder back in its place first).")
    assert "projects folder (" + str(u) + ")" not in str(e.value) and u.read_text() == "x"


def test_the_parent_missing_too_names_two_private_steps_never_mkdir_p(env, monkeypatch):
    o = _linked(env, "projects")
    os.unlink(o / "settings.json")
    monkeypatch.setattr(amdx, "_ipc_link_ahead", lambda *a: None)
    u = env["user"]
    os.rmdir(u / "projects")
    os.rmdir(u)
    real = amdx.pf_mkdir_private

    def mk(p):
        if str(p).endswith("projects"):
            raise OSError(errno.ENOSPC, "No space left on device", str(p))
        return real(p)
    monkeypatch.setattr(amdx, "pf_mkdir_private", mk)
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    cmd = f"mkdir -m 700 -- {shlex.quote(str(u))} && mkdir -m 700 -- {shlex.quote(str(u / 'projects'))}"
    assert ("couldn't make an empty one there: No space left on device. Nothing was changed, and the cell doesn't "
            f"start: Claude Code can't start without that folder.") in str(e.value)
    assert f"make an empty one yourself, private to you: {cmd} — then launch again." in str(e.value)
    assert not os.path.lexists(u)
    subprocess.run(["sh", "-c", f"umask 022; {cmd}"], check=True, timeout=30)
    assert stat.S_IMODE(os.stat(u).st_mode) == 0o700 and stat.S_IMODE(os.stat(u / "projects").st_mode) == 0o700


def test_a_rollback_that_fails_names_the_folder_left(env, monkeypatch):
    o = _linked(env, "projects")
    os.unlink(o / "settings.json")
    monkeypatch.setattr(amdx, "_ipc_link_ahead", lambda *a: None)
    u = env["user"]
    os.rmdir(u / "projects")
    os.rmdir(u)
    real = amdx.pf_mkdir_private

    def mk(p):
        if str(p).endswith("projects"):
            raise OSError(errno.ENOSPC, "No space left on device", str(p))
        return real(p)
    monkeypatch.setattr(amdx, "pf_mkdir_private", mk)
    real_rmdir = os.rmdir
    monkeypatch.setattr(amdx.os, "rmdir", lambda p, *a, **k: (_ for _ in ()).throw(
        OSError(errno.EBUSY, "Device or resource busy", p)) if str(p) == str(u) else real_rmdir(p, *a, **k))
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    assert (f"couldn't make an empty one there: No space left on device. a4sx had made your Claude config folder {u} "
            "for it and couldn't remove that empty folder again (Device or resource busy); nothing else was changed, "
            "and the cell doesn't start: Claude Code can't start without that folder.") in str(e.value)
    assert "Nothing was changed" not in str(e.value)
    assert f"private to you: mkdir -m 700 -- {shlex.quote(str(u / 'projects'))} — then" in str(e.value)
    assert os.path.isdir(u)


def test_a_config_folder_behind_your_dangling_link_is_made_and_the_line_says_through_which_link(env, monkeypatch):
    t = env["tmp"]
    real_dir = t / "data" / "claude"
    real_dir.mkdir(parents=True)
    link = t / "dotclaude"
    link.symlink_to(real_dir)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(link))
    (real_dir / "projects").mkdir()
    o = _launch()
    os.rmdir(real_dir / "projects")
    os.unlink(o / "settings.json")
    monkeypatch.setattr(amdx, "_ipc_link_ahead", lambda *a: None)
    os.rmdir(real_dir)                                                   # e.g. a drive not mounted
    assert _launch() == o and os.path.isdir(real_dir / "projects")
    assert amdx._IPC_OVERLAY_SAID == [
        f"your own Claude projects folder ({real_dir / 'projects'}) was missing (renamed or deleted), so a4sx made an "
        f"empty one there (and your Claude config folder, missing too: made through your link {link} → {real_dir}) to "
        "let «alice» start; its earlier conversations are not in it, so --resume won't find them unless you put that "
        "folder back."]


def test_windows_a_link_that_cant_be_removed_names_the_powershell_command(win, monkeypatch):
    o, u = win["o"], win["u"]
    _junction(o, u, "CLAUDE.md")
    _junction(o, u, "skills")
    real_lstat = os.lstat

    class St:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, k):
            return 0x10 | 0x400 if k == "st_file_attributes" else getattr(self._st, k)
    monkeypatch.setattr(amdx.os, "lstat", lambda p, *a, **k: St(real_lstat(p)) if str(p) == str(o / "skills")
                        else real_lstat(p, *a, **k))
    monkeypatch.setattr(amdx.os, "rmdir", lambda p: (_ for _ in ()).throw(
        PermissionError(errno.EACCES, "Access is denied. ", str(p))))
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(o), str(u))
    assert str(e.value) == (
        f"refusing to start «cell01»: your own Claude skills ({u / 'skills'}) is missing (renamed or deleted), and "
        f"a4sx couldn't remove the cell's link to it ({o / 'skills'}): Access is denied. Already done before that: "
        "a4sx removed the cell's link to your CLAUDE.md; nothing else was changed. The cell doesn't start. Remove the "
        f"link in PowerShell: [System.IO.Directory]::Delete('{o / 'skills'}') — that removes only the link, never "
        "anything of yours — then launch again.")


def test_windows_a_file_link_that_cant_be_removed_names_remove_item(win, monkeypatch):
    o, u = win["o"], win["u"]
    _junction(o, u, "CLAUDE.md")
    monkeypatch.setattr(amdx.os, "unlink", lambda p, *a, **k: (_ for _ in ()).throw(
        PermissionError(errno.EACCES, "Access is denied", str(p))))
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(o), str(u))
    assert (f"Access is denied. Nothing else was changed. The cell doesn't start. Remove the link in PowerShell: "
            f"Remove-Item -LiteralPath '{o / 'CLAUDE.md'}' — that removes") in str(e.value)


def test_windows_the_command_for_a_link_gone_meanwhile_never_raises(win, monkeypatch):
    o, u = win["o"], win["u"]
    _junction(o, u, "skills")

    def gone(p):
        os.unlink(p)   # removed by someone else, and the removal here then fails
        raise FileNotFoundError(errno.ENOENT, "The system cannot find the file specified", p)
    monkeypatch.setattr(amdx, "_ipc_unlink_link", gone)
    with pytest.raises(amdx.ConfigError, match=r"Remove the link in PowerShell: Remove-Item -LiteralPath"):
        amdx._ipc_overlay_check_win(str(o), str(u))


def test_windows_your_config_folder_missing_too_is_made_through_the_helper(win, capsys):
    o, u = win["o"], win["u"]
    _junction(o, u, "projects")
    os.rmdir(u)
    amdx._ipc_overlay_check_win(str(o), str(u))
    assert win["made"] == [str(u), str(u / "projects")]
    assert amdx._IPC_OVERLAY_SAID == [
        f"your own Claude projects folder ({u / 'projects'}) was missing (renamed or deleted), so a4sx made an empty "
        f"one there (and your Claude config folder {u}, missing too) to let «cell01» start; its earlier conversations "
        "are not in it, so --resume won't find them unless you put that folder back."]


def test_windows_your_config_folder_made_then_projects_failing_is_rolled_back(win, monkeypatch):
    o, u = win["o"], win["u"]
    _junction(o, u, "projects")
    os.rmdir(u)
    made, real_mkdir = [], amdx._pf_win_create_dir

    def create_dir(p):
        if str(p).endswith("projects"):
            raise PermissionError(errno.EACCES, "Access is denied", str(p))
        real_mkdir(p)
    monkeypatch.setattr(amdx, "_pf_win_create_dir", create_dir)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(o), str(u))
    assert not os.path.lexists(u) and win["made"] == [str(u)]
    icacls = "/inheritance:r /grant:r '*{}:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'".format(ME)
    assert (f"Nothing was changed, and the cell doesn't start: Claude Code can't start without that folder. Put your "
            f"projects folder back at {u / 'projects'}, or fix that and make an empty one yourself, private to you: "
            f"New-Item -ErrorAction Stop -ItemType Directory -Path '{u}' | Out-Null; icacls '{u}' {icacls}; New-Item "
            f"-ErrorAction Stop -ItemType Directory -Path '{u / 'projects'}' | Out-Null; icacls '{u / 'projects'}' "
            f"{icacls} — then launch again.") in str(e.value)
    cmd = str(e.value).split("private to you: ", 1)[1].split(" — then launch again", 1)[0]
    steps = cmd.split("; ")   # every New-Item stops the line when it fails, so no icacls runs on what was there
    assert len(steps) == 4 and all(x.startswith("New-Item -ErrorAction Stop ") for x in steps[0::2])
    assert all(x.startswith("icacls ") for x in steps[1::2])


def test_windows_a_junction_seen_by_its_reparse_tag_is_handled(win, monkeypatch):
    """A real junction: lstat doesn't call it a link (no S_IFLNK), only st_reparse_tag IO_REPARSE_TAG_MOUNT_POINT
    says so, and readlink gives its target with the \\\\?\\ prefix."""
    o, u = win["o"], win["u"]
    _junction(o, u, "skills")
    p = str(o / "skills")
    real_lstat, real_readlink, rmdirs = os.lstat, os.readlink, []

    class St:
        st_mode = stat.S_IFDIR | 0o700
        st_reparse_tag = 0xA0000003
        st_file_attributes = 0x10 | 0x400

        def __getattr__(self, k):
            return getattr(real_lstat(p), k)
    def lstat(q, *a, **k):
        r = real_lstat(q, *a, **k)   # FileNotFoundError once removed, as for a real junction
        return St() if str(q) == p else r
    monkeypatch.setattr(amdx.os, "lstat", lstat)
    monkeypatch.setattr(amdx.os, "readlink", lambda q, *a, **k: "\\\\?\\" + str(u / "skills") if str(q) == p
                        else real_readlink(q, *a, **k))
    monkeypatch.setattr(amdx.os, "rmdir", lambda q: (rmdirs.append(str(q)), os.unlink(q)))
    assert amdx._ipc_win_is_link(p) and amdx._ipc_dangling_own(p, str(u / "skills"))
    amdx._ipc_overlay_check_win(str(o), str(u))
    assert rmdirs == [p] and os.listdir(o) == []
    assert amdx._IPC_OVERLAY_SAID[0].startswith(f"your own Claude skills ({u / 'skills'}) was missing")


def test_a_link_that_vanishes_during_its_removal_counts_as_removed(env, monkeypatch):
    o = _linked(env, "skills")
    os.rmdir(env["user"] / "skills")
    real = os.unlink

    def unlink(p, *a, **k):
        if str(p) == str(o / "skills"):
            real(p)   # someone else removed it first
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(p))
        return real(p, *a, **k)
    monkeypatch.setattr(amdx.os, "unlink", unlink)
    assert _launch() == o and not os.path.lexists(o / "skills")
    assert amdx._IPC_OVERLAY_SAID[0].startswith("your own Claude skills (")


def test_windows_a_junction_that_vanishes_during_its_rmdir_counts_as_removed(win, monkeypatch):
    o, u = win["o"], win["u"]
    _junction(o, u, "skills")
    real_lstat = os.lstat

    class St:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, k):
            return 0x10 | 0x400 if k == "st_file_attributes" else getattr(self._st, k)
    monkeypatch.setattr(amdx.os, "lstat", lambda p, *a, **k: St(real_lstat(p)) if str(p) == str(o / "skills")
                        else real_lstat(p, *a, **k))

    def rmdir(p):
        os.unlink(p)
        raise FileNotFoundError(errno.ENOENT, "The system cannot find the file specified", str(p))
    monkeypatch.setattr(amdx.os, "rmdir", rmdir)
    amdx._ipc_overlay_check_win(str(o), str(u))
    assert os.listdir(o) == [] and amdx._IPC_OVERLAY_SAID[0].startswith("your own Claude skills (")


def test_an_os_error_text_never_ends_in_two_full_stops():
    assert amdx._ipc_err_text(PermissionError(errno.EACCES, "Access is denied.")) == "Access is denied"
    assert amdx._ipc_err_text(OSError(errno.ENOENT, "The system cannot find the path specified. \r\n")) == \
        "The system cannot find the path specified"
    assert amdx._ipc_err_text(OSError(errno.ENOSPC, "No space left on device")) == "No space left on device"


def test_the_overlay_checks_refusals_are_for_the_person_not_the_proxy(env, tmp_path):
    """#2295: `a4sx launch --cell` showed "a4sx: --ipc-proxy: refusing to start …". Every refusal of the overlay
    check is an IpcOverlayRefusal (a ConfigError still), which the launch shows without the internal prefix."""
    o = _linked(env, "projects")
    os.rmdir(env["user"] / "projects")
    (env["user"] / "projects").write_text("x")
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _launch()
    assert isinstance(e.value, amdx.ConfigError) and str(e.value).startswith("refusing to start «alice»:")
    os.unlink(env["user"] / "projects")
    os.unlink(o / "projects")
    (o / "projects").symlink_to(tmp_path / "elsewhere")                   # the foreign-link refusal: the same
    with pytest.raises(amdx.IpcOverlayRefusal, match="^refusing the overlay: "):
        _launch()


@pytest.mark.parametrize("exc,shown", [
    (lambda: amdx.IpcOverlayRefusal("refusing to start «alice»: why."), "a4sx: refusing to start «alice»: why."),
    (lambda: amdx.ConfigError("the harness runtime dir /x is too long for unix sockets"),
     "a4sx: --ipc-proxy: the harness runtime dir /x is too long for unix sockets"),
    (lambda: OSError(errno.EACCES, "Permission denied"), "a4sx: --ipc-proxy: [Errno 13] Permission denied")])
def test_the_launch_shows_an_overlay_refusal_without_the_ipc_proxy_prefix_and_keeps_it_for_the_rest(
        monkeypatch, exc, shown):
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda *a: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda *a: {"aid": AID, "short_id": SHORT})

    def overlay(*a):
        raise exc()
    monkeypatch.setattr(amdx, "_ipc_overlay", overlay)
    pre = {"name": "alice", "island": "default", "mesh": None, "proxy_path": "/nonexistent/ipc-proxy"}
    with pytest.raises(SystemExit) as e:
        amdx._ipc_launch_locked(pre, ["claude"], {}, None, None, "")
    assert e.value.code == shown


@pytest.mark.parametrize("cls", ["ConfigError", "A4sxStateError"])
def test_windows_the_source_check_before_the_links_refuses_without_the_prefix(env, monkeypatch, cls):
    """#2108's first source check (before any link is made) is inside the overlay's refusals too. An A4sxStateError
    stays one (only marked), so whatever catches it as such still does."""
    _linked(env)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)                  # Windows from the source check on
    monkeypatch.setattr(amdx, "_ipc_secure_dir", lambda p, base: p)      # (its Windows folder steps: their own tests)
    exc = getattr(amdx, cls)

    def refuse(*a, **k):
        raise exc("refusing to start the cell: your Claude config folder can be changed by another account.")
    monkeypatch.setattr(amdx, "_ipc_win_sources_check", refuse)
    with pytest.raises(exc) as e:
        _launch()
    assert amdx._ipc_overlay_refused(e.value)
    if cls == "A4sxStateError":
        assert type(e.value) is amdx.A4sxStateError
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda *a: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda *a: {"aid": AID, "short_id": SHORT})
    pre = {"name": "alice", "island": "default", "mesh": None, "proxy_path": "/nonexistent/ipc-proxy"}
    with pytest.raises(SystemExit) as x:
        amdx._ipc_launch_locked(pre, ["claude"], {}, None, None, "")
    assert x.value.code == ("a4sx: refusing to start the cell: your Claude config folder can be changed by another "
                            "account.")
