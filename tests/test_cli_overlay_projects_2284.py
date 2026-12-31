"""CLI 0.59.2 (#2284): a cell started before the person had a ~/.claude/projects of their own keeps its transcripts in
a real projects/ folder of its overlay. After the person's first plain Claude Code session (which makes
~/.claude/projects), the cell's next start used to be refused. Now that folder is merged into the person's own (never
over anything there), the overlay gets its link, one line says so, and --resume finds the transcripts through the link.
Everything else in the overlay keeps its refusal. Everything lives under tmp_path (the real cross-filesystem test also
uses a scratch folder of its own in the worktree, removed by name).

Review of #2288: the walk uses directory fds (a folder swapped for a link is never followed), files move by link +
unlink and folders by a no-replace rename (never over a name that appeared), OS errors become a text, the aside name
is unique, and the EXDEV copy is durable before the cell's file goes."""
from __future__ import annotations

import errno
from tests._builders import load_python_module
import json
import os
import pathlib
import sys
import tempfile

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_2284_projects", cache=False)

AID = "I" + "A" * 43
SHORT = "AAAAAAAA"
SID = "0b6f3c1e-2a4d-4e8f-9a1b-3c5d7e9f1a2b"
SID2 = "1c7a4d2f-3b5e-4f90-8b2c-4d6e8fa02b3c"
CWD = "/w/proj"
SLUG = "-w-proj"
ASIDE = "projects.a4sx-aside-20261121T101500Z"


@pytest.fixture
def env(monkeypatch, tmp_path, short_tmp_dir):
    state, user = tmp_path / "state", tmp_path / "user-claude"
    state.mkdir()
    run = short_tmp_dir   # short: unix socket paths cap at 107 bytes (removed at teardown)
    run.chmod(0o700)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(user))
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: str(run))
    monkeypatch.setattr(amdx.time, "gmtime", lambda *a: amdx.time.struct_time((2026, 11, 21, 10, 15, 0, 5, 325, 0)))
    return {"tmp": tmp_path, "user": user}


def _launch() -> pathlib.Path:
    return pathlib.Path(amdx._ipc_overlay("alice", AID, SHORT, CWD)[0])


def _cell_first(env, sids=(SID,)) -> pathlib.Path:
    """The cell's first launch (no ~/.claude/projects yet), then Claude Code writing its transcripts in the overlay."""
    o = _launch()
    assert not os.path.lexists(o / "projects")
    for s in sids:
        (o / "projects" / SLUG).mkdir(parents=True, exist_ok=True)
        (o / "projects" / SLUG / f"{s}.jsonl").write_text(json.dumps({"sessionId": s, "cwd": CWD}) + "\n")
    (o / "projects" / SLUG / SID).mkdir(exist_ok=True)               # Claude Code's per-session folder
    (o / "projects" / SLUG / SID / "subagents.jsonl").write_text("x\n")
    return o


def _plain_session(env) -> pathlib.Path:
    """The person's first plain Claude Code session: it makes ~/.claude/projects."""
    (env["user"] / "projects" / "-home-me").mkdir(parents=True)
    (env["user"] / "projects" / "-home-me" / "mine.jsonl").write_text("mine\n")
    return env["user"] / "projects"


class _St:
    """An os.stat_result with another owner."""

    def __init__(self, st, uid):
        self._st, self._uid = st, uid

    def __getattr__(self, k):
        return self._uid if k == "st_uid" else getattr(self._st, k)


def _foreign(monkeypatch, name, uid=4242):
    """The entry `name` (as the fd walk sees it, relative to its folder) is owned by `uid`."""
    real = os.stat

    def stat(path, *a, dir_fd=None, follow_symlinks=True, **k):
        r = real(path, *a, dir_fd=dir_fd, follow_symlinks=follow_symlinks, **k)
        return _St(r, uid) if dir_fd is not None and path == name else r
    monkeypatch.setattr(amdx.os, "stat", stat)


def _exdev(monkeypatch):
    """The cell's folder and the person's projects folder on two filesystems (links and renames between two different
    folders fail with EXDEV; within one folder they work)."""
    real_link, real_ren = os.link, amdx._ipc_proj_renameat

    def link(a, b, *k, src_dir_fd=None, dst_dir_fd=None, **kw):
        if src_dir_fd is not None and dst_dir_fd is not None and src_dir_fd != dst_dir_fd \
                and os.fstat(src_dir_fd).st_ino != os.fstat(dst_dir_fd).st_ino:
            raise OSError(errno.EXDEV, "Invalid cross-device link")
        return real_link(a, b, *k, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, **kw)

    def ren(sfd, s_, dfd, d_):
        if os.fstat(sfd).st_ino != os.fstat(dfd).st_ino:
            raise OSError(errno.EXDEV, "Invalid cross-device link")
        return real_ren(sfd, s_, dfd, d_)
    monkeypatch.setattr(amdx.os, "link", link)
    monkeypatch.setattr(amdx, "_ipc_proj_renameat", ren)


def _text_moved(n, up, left=""):
    what = f"this cell's {n} saved conversation{'' if n == 1 else 's'}" if n else "this cell's saved Claude Code project files"
    return (f"{amdx.PROG}: moved {what} from the cell's own Claude config into your own projects folder "
            f"({amdx._tilde(str(up))}), because you now have one and the cell links to it, as it does to your other "
            f"Claude files; the cell's --resume and \"continue its last conversation\" find them there.{left}")


WHY_LEFT = ("the same name was already in your projects folder, it is a link a4sx doesn't follow, or it couldn't be "
            "moved")


def test_version():
    assert amdx.__version__ == "1.1.2"


def test_cell_first_then_a_plain_session_then_the_next_start_migrates_links_and_says_so(env, capsys):
    o = _cell_first(env, (SID, SID2))
    up = _plain_session(env)
    assert _launch() == o                                          # not refused
    assert os.path.islink(o / "projects") and os.readlink(o / "projects") == str(up)
    assert sorted(p.name for p in (up / SLUG).iterdir()) == sorted([f"{SID}.jsonl", f"{SID2}.jsonl", SID])
    assert (up / SLUG / SID / "subagents.jsonl").read_text() == "x\n"
    assert (up / "-home-me" / "mine.jsonl").read_text() == "mine\n"  # the person's own, untouched
    assert not any(".a4sx-aside-" in p.name for p in o.iterdir())  # nothing left over: nothing set aside
    text = (f"moved this cell's 2 saved conversations from the cell's own Claude config into your own projects folder "
            f"({amdx._tilde(str(up))}), because you now have one and the cell links to it, as it does to your other "
            "Claude files; the cell's --resume and \"continue its last conversation\" find them there.")
    assert capsys.readouterr().err.splitlines() == [f"{amdx.PROG}: {text}"]   # one line
    assert amdx._IPC_OVERLAY_SAID == [text]
    assert _launch() == o and capsys.readouterr().err == ""        # the next start: the link, nothing to say
    assert amdx._IPC_OVERLAY_SAID == []


def test_one_conversation_is_said_in_the_singular(env, capsys):
    o = _launch()
    (o / "projects" / SLUG).mkdir(parents=True)
    (o / "projects" / SLUG / f"{SID}.jsonl").write_text("{}\n")
    _plain_session(env)
    _launch()
    assert "moved this cell's 1 saved conversation from" in capsys.readouterr().err


def test_a_slug_clash_moves_file_by_file_never_overwrites_and_names_what_stays(env, capsys):
    o = _cell_first(env, (SID, SID2))
    up = _plain_session(env)
    (up / SLUG).mkdir()
    (up / SLUG / f"{SID}.jsonl").write_text("the person's own\n")   # the same name: theirs stays
    assert _launch() == o
    assert (up / SLUG / f"{SID}.jsonl").read_text() == "the person's own\n"
    assert json.loads((up / SLUG / f"{SID2}.jsonl").read_text())["sessionId"] == SID2   # free name: moved
    assert (up / SLUG / SID / "subagents.jsonl").read_text() == "x\n"                    # a free folder: moved
    aside = o / ASIDE
    assert os.path.islink(o / "projects") and aside.is_dir()
    assert json.loads((aside / SLUG / f"{SID}.jsonl").read_text())["sessionId"] == SID   # the cell's copy, kept
    assert sorted(str(p.relative_to(aside)) for p in aside.rglob("*")) == [SLUG, f"{SLUG}/{SID}.jsonl"]
    err = capsys.readouterr().err
    assert err.splitlines() == [_text_moved(1, up, (
        f" 1 item was not moved ({WHY_LEFT}; nothing of yours was overwritten) and kept in {amdx._tilde(str(aside))}. "
        f"1 saved conversation kept in {amdx._tilde(str(aside))}: a file with that name is already in your projects "
        f"folder ({amdx._tilde(str(up))}), so compare the two before moving one."))]
    assert _launch() == o                                           # the aside folder is the overlay's own: accepted


def test_a_file_where_the_person_has_a_folder_is_a_clash(env, capsys):
    o = _launch()
    (o / "projects").mkdir()
    (o / "projects" / "notes").write_text("cell")                  # a top-level file of the cell's
    (o / "projects" / "free").write_text("free")
    up = _plain_session(env)
    (up / "notes").mkdir()
    _launch()
    assert (up / "notes").is_dir() and (up / "free").read_text() == "free"
    assert (o / ASIDE / "notes").read_text() == "cell"
    err = capsys.readouterr().err
    assert "1 item was not moved" in err and "None of it is a saved conversation, so --resume is not affected." in err


def test_a_symlink_inside_the_cells_projects_is_never_followed_or_moved(env, tmp_path, capsys):
    o = _cell_first(env)
    secret = tmp_path / "elsewhere"
    secret.mkdir()
    (secret / "x.jsonl").write_text("not the cell's")
    os.symlink(secret, o / "projects" / "-linked")                  # a link at the top level
    os.symlink(secret / "x.jsonl", o / "projects" / SLUG / f"{SID2}.jsonl")   # and one inside a slug
    up = _plain_session(env)
    _launch()
    assert not os.path.lexists(up / "-linked") and not os.path.lexists(up / SLUG / f"{SID2}.jsonl")
    assert (up / SLUG / f"{SID}.jsonl").is_file() and (up / SLUG / SID / "subagents.jsonl").is_file()
    aside = o / ASIDE
    assert os.path.islink(aside / "-linked") and os.path.islink(aside / SLUG / f"{SID2}.jsonl")
    assert (secret / "x.jsonl").read_text() == "not the cell's" and sorted(os.listdir(secret)) == ["x.jsonl"]
    assert "2 items were not moved" in capsys.readouterr().err


def test_a_foreign_owner_inside_still_refuses_and_nothing_changes(env, monkeypatch):
    o = _cell_first(env, (SID, SID2))
    up = _plain_session(env)
    bad = o / "projects" / SLUG / f"{SID2}.jsonl"
    _foreign(monkeypatch, f"{SID2}.jsonl")
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    p, aside = amdx._tilde(str(o / "projects")), amdx._tilde(str(o / ASIDE))
    assert str(e.value) == (
        f"refusing the overlay: {p} is a real folder where a link to your own projects belongs. a4sx moves the cell's "
        "saved conversations into your own projects folder by itself only when everything in it is yours and a plain "
        f"file, folder or link, and {amdx._tilde(str(bad))} is owned by uid 4242, not by you, so nothing was changed "
        f"and the cell's conversations are all still in {p}. Fix that one entry (move it out of that folder, or make "
        "it yours), then launch again: a4sx then moves the rest by itself. Or move the whole folder aside: mv -n "
        f"{o / 'projects'} {o / ASIDE} — then launch again: a4sx links your own projects there, and the cell's "
        f"conversations stay readable in {aside}, though --resume finds them only once they are moved into your "
        "projects folder.")
    assert (o / "projects").is_dir() and not os.path.islink(o / "projects")
    assert sorted(os.listdir(up)) == ["-home-me"] and bad.is_file()  # nothing moved


def test_the_projects_folder_itself_foreign_keeps_the_old_refusal(env, monkeypatch):
    o = _cell_first(env)
    _plain_session(env)
    real, target = os.lstat, str(o / "projects")

    class St:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, k):
            return 4242 if k == "st_uid" else getattr(self._st, k)

    monkeypatch.setattr(amdx.os, "lstat", lambda p, *a, **k: St(real(p)) if str(p) == target else real(p, *a, **k))
    with pytest.raises(amdx.ConfigError, match=r"is owned by uid 4242, not by you"):
        _launch()


def test_a_fifo_inside_still_refuses(env):
    o = _cell_first(env)
    _plain_session(env)
    os.mkfifo(o / "projects" / SLUG / "pipe")
    with pytest.raises(amdx.ConfigError, match=r"is neither a file nor a folder \(a FIFO, a socket or a device\)"):
        _launch()
    assert (o / "projects" / SLUG / f"{SID}.jsonl").is_file()


@pytest.mark.parametrize("entry,kind", [("settings.json", "file"), ("skills", "folder"), ("plugins", "folder")])
def test_the_other_overlay_entries_still_refuse_exactly_as_before(env, entry, kind):
    o = _launch()
    if kind == "file":
        if os.path.lexists(o / entry):
            os.unlink(o / entry)
        (o / entry).write_text('{"permissions": {"allow": ["Bash(ls)"]}}')
        (env["user"] / entry).write_text("{}")
    else:
        (o / entry / "mine").mkdir(parents=True)
        (env["user"] / entry).mkdir()
    p = o / entry
    aside = f"{entry}.a4sx-aside-20261121T101500Z"
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    assert str(e.value) == (
        f"refusing the overlay: {amdx._tilde(str(p))} is a real {kind} where a link to your own {entry} belongs. It "
        f"was made inside the cell before you had your own {entry}, and a4sx never overwrites what a cell saved, so "
        f"nothing was changed. Move it aside: mv -n {p} {o / aside} — then launch again: a4sx links your own {entry} "
        f"there, and whatever the cell had saved stays in {aside}.")
    assert not os.path.islink(p)


def test_projects_without_your_own_projects_folder_stays_the_cells(env):
    o = _cell_first(env)
    assert _launch() == o
    assert (o / "projects").is_dir() and not os.path.islink(o / "projects")


def test_resume_finds_the_moved_transcript(env, monkeypatch, capsys):
    work = env["tmp"] / "work"
    work.mkdir()
    cwd, slug = str(work), amdx._project_dir_name(str(work))
    o = _launch()
    (o / "projects" / slug).mkdir(parents=True)
    (o / "projects" / slug / f"{SID}.jsonl").write_text(json.dumps({"sessionId": SID, "cwd": cwd}) + "\n")
    up = _plain_session(env)
    iid = "ci_" + "a" * 24
    amdx._cell_last_put("alice", iid, SID, cwd)
    before = amdx._cell_transcript(str(o), SID, cwd)
    assert before == str(o / "projects" / slug / f"{SID}.jsonl")
    _launch()
    path = amdx._cell_transcript(str(o), SID, cwd)                 # the same path, now through the link
    assert path == before and os.path.realpath(path) == str(up / slug / f"{SID}.jsonl")
    assert amdx._cell_transcript(str(o), SID, None) is not None    # the any-folder lookup too
    last = amdx._AhpHost._cell_last({"name": "alice", "instance_id": iid})   # the agent host's "continue"
    assert last and last["sid"] == SID and os.path.realpath(last["file"]) == str(up / slug / f"{SID}.jsonl")
    monkeypatch.chdir(work)
    amdx._cell_own_resume_check("alice", ["--resume", SID], iid)   # `-- --resume <id>`: no "no transcript" exit


def test_another_filesystem_copies_then_unlinks(env, monkeypatch, capsys):
    o = _cell_first(env, (SID, SID2))
    up = _plain_session(env)
    os.utime(o / "projects" / SLUG / f"{SID}.jsonl", (1_700_000_000, 1_700_000_000))
    _exdev(monkeypatch)
    copied, synced = [], []
    real_copy, real_fsync = amdx._ipc_proj_copy, os.fsync
    monkeypatch.setattr(amdx, "_ipc_proj_copy", lambda sd, n, dd, st, acc: copied.append(n) or real_copy(sd, n, dd, st, acc))
    real_unlink = os.unlink
    order = []

    def fsync(fd):
        order.append(("fsync", os.readlink(f"/proc/self/fd/{fd}")))
        return real_fsync(fd)

    def unlink(path, *a, dir_fd=None, **k):
        order.append(("unlink", path))
        return real_unlink(path, *a, dir_fd=dir_fd, **k)
    monkeypatch.setattr(amdx.os, "fsync", fsync)
    monkeypatch.setattr(amdx.os, "unlink", unlink)
    assert _launch() == o
    assert sorted(copied) == sorted([f"{SID}.jsonl", f"{SID2}.jsonl", "subagents.jsonl"])
    assert json.loads((up / SLUG / f"{SID}.jsonl").read_text())["sessionId"] == SID
    assert os.stat(up / SLUG / f"{SID}.jsonl").st_mtime == 1_700_000_000   # its time kept
    assert (up / SLUG / SID / "subagents.jsonl").read_text() == "x\n"
    assert os.path.islink(o / "projects") and not any(".a4sx-aside-" in p.name for p in o.iterdir())
    assert not [p for p in (up / SLUG).iterdir() if ".a4sx-move-" in p.name]   # no temp copy left
    # durable: the person's folder is fsynced after the new name (and the temp name's unlink), before the cell's file goes
    i = order.index(("unlink", f"{SID}.jsonl"))
    assert ("fsync", str(up / SLUG)) in order[:i] and order[i - 1] == ("fsync", str(up / SLUG))
    assert order[i - 2][0] == "unlink" and ".a4sx-move-" in order[i - 2][1]
    assert "moved this cell's 2 saved conversations" in capsys.readouterr().err


def test_a_copy_that_fails_never_removes_the_cells_file(env, monkeypatch, capsys):
    o = _cell_first(env)
    up = _plain_session(env)
    _exdev(monkeypatch)
    real_fsync = os.fsync

    def fsync(fd):
        if ".a4sx-move-" in os.readlink(f"/proc/self/fd/{fd}"):
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_fsync(fd)
    monkeypatch.setattr(amdx.os, "fsync", fsync)
    _launch()
    monkeypatch.setattr(amdx.os, "fsync", real_fsync)
    aside = o / ASIDE
    assert json.loads((aside / SLUG / f"{SID}.jsonl").read_text())["sessionId"] == SID   # kept, aside
    assert not os.path.lexists(up / SLUG / f"{SID}.jsonl")
    assert not [p for p in (up / SLUG).iterdir() if ".a4sx-move-" in p.name]
    err = capsys.readouterr().err
    assert err.startswith(f"{amdx.PROG}: linked your own projects folder (") and "moved this" not in err
    assert "1 saved conversation kept there can't be resumed until moved back" in err


def test_a_crash_after_the_copy_before_the_unlink_keeps_both_and_the_next_start_sets_the_cells_aside(env, monkeypatch):
    o = _cell_first(env)
    up = _plain_session(env)
    _exdev(monkeypatch)
    real_unlink = os.unlink

    class Crash(BaseException):
        pass

    def unlink(path, *a, dir_fd=None, **k):
        if path == f"{SID}.jsonl" and dir_fd is not None:
            raise Crash()
        return real_unlink(path, *a, dir_fd=dir_fd, **k)
    monkeypatch.setattr(amdx.os, "unlink", unlink)
    with pytest.raises(Crash):
        _launch()
    monkeypatch.setattr(amdx.os, "unlink", real_unlink)
    assert (o / "projects" / SLUG / f"{SID}.jsonl").exists() and (up / SLUG / f"{SID}.jsonl").exists()
    assert not [p for p in (up / SLUG).iterdir() if "a4sx-move" in p.name]   # the temp name went before
    _launch()                                                        # the next start
    assert os.path.islink(o / "projects")
    assert (o / ASIDE / SLUG / f"{SID}.jsonl").exists()             # the cell's copy kept aside


@pytest.fixture
def xfs(env, monkeypatch, tmp_path):
    """A real second filesystem: the person's Claude config in a scratch folder of the worktree (ext4 here), the
    overlay under tmp_path (/tmp: overlayfs here). Skipped where both are on one filesystem. Removed by name."""
    try:
        scratch = pathlib.Path(tempfile.mkdtemp(prefix=".xfs2284-", dir=str(ROOT)))
    except OSError as x:
        pytest.skip(f"no scratch folder in the worktree ({x.strerror})")
    made = []
    try:
        if os.stat(scratch).st_dev == os.stat(tmp_path).st_dev:
            pytest.skip("the worktree and tmp_path are on one filesystem here")
        user = scratch / "claude"
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(user))
        env["user"] = user
        yield {"scratch": scratch, "user": user, "made": made}
    finally:
        for f in [scratch / "claude" / "projects" / SLUG / SID / "subagents.jsonl",
                  scratch / "claude" / "projects" / SLUG / f"{SID}.jsonl",
                  scratch / "claude" / "projects" / SLUG / f"{SID2}.jsonl",
                  scratch / "claude" / "projects" / "-home-me" / "mine.jsonl"]:
            try:
                os.unlink(f)
            except FileNotFoundError:
                pass
        for d in [scratch / "claude" / "projects" / SLUG / SID, scratch / "claude" / "projects" / SLUG,
                  scratch / "claude" / "projects" / "-home-me", scratch / "claude" / "projects", scratch / "claude",
                  scratch]:
            try:
                os.rmdir(d)
            except FileNotFoundError:
                pass


def test_a_real_second_filesystem_copies_reads_back_and_unlinks(xfs, env, capsys):
    o = _cell_first(env, (SID, SID2))
    up = _plain_session(env)
    assert os.stat(o / "projects").st_dev != os.stat(up).st_dev
    assert _launch() == o
    assert os.path.islink(o / "projects") and os.readlink(o / "projects") == str(up)
    assert sorted(os.listdir(up / SLUG)) == sorted([SID, f"{SID}.jsonl", f"{SID2}.jsonl"])
    assert json.loads((up / SLUG / f"{SID2}.jsonl").read_text())["sessionId"] == SID2
    assert (up / SLUG / SID / "subagents.jsonl").read_text() == "x\n"
    assert not any(".a4sx-aside-" in p.name for p in o.iterdir())
    assert amdx._cell_transcript(str(o), SID, CWD) == str(o / "projects" / SLUG / f"{SID}.jsonl")
    assert "moved this cell's 2 saved conversations" in capsys.readouterr().err


# ---- review of #2288: swaps, overwrites, errors, the aside name ------------------------------------------------------
def test_a_folder_swapped_for_a_link_during_the_merge_is_never_followed(env, tmp_path, monkeypatch, capsys):
    o = _cell_first(env)
    up = _plain_session(env)
    (up / SLUG).mkdir()                                              # the merge path (the whole move: the same check)
    outside = tmp_path / "outside-secret"
    outside.mkdir()
    (outside / "id_rsa").write_text("KEY")
    s = o / "projects" / SLUG
    real_lstat, real_merge, armed, done = amdx._ProjDir.lstat, amdx._ipc_proj_merge, [], []

    def merge(*a, **k):
        armed.append(1)
        return real_merge(*a, **k)

    def lstat(self, name):
        r = real_lstat(self, name)
        if armed and name == SLUG and self.path == str(o / "projects") and not done:
            done.append(1)
            os.rename(s, str(s) + ".real")      # the swap, after the check
            os.symlink(outside, s)
        return r
    monkeypatch.setattr(amdx, "_ipc_proj_merge", merge)
    monkeypatch.setattr(amdx._ProjDir, "lstat", lstat)
    _launch()
    assert done and sorted(os.listdir(outside)) == ["id_rsa"] and (outside / "id_rsa").read_text() == "KEY"
    assert os.listdir(up / SLUG) == []
    assert os.path.islink(o / ASIDE / SLUG) and (o / ASIDE / (SLUG + ".real") / f"{SID}.jsonl").is_file()


def test_a_name_that_appears_after_the_check_is_never_overwritten(env, monkeypatch, capsys):
    o = _cell_first(env)
    up = _plain_session(env)
    (up / SLUG).mkdir()
    real_lstat = amdx._ProjDir.lstat

    def lstat(self, name):
        r = real_lstat(self, name)
        if self.path == str(up / SLUG) and name == f"{SID}.jsonl" and r is None:
            (up / SLUG / name).write_text("PERSON\n")   # appears between the check and the move
        return r
    monkeypatch.setattr(amdx._ProjDir, "lstat", lstat)
    _launch()
    assert (up / SLUG / f"{SID}.jsonl").read_text() == "PERSON\n"
    assert json.loads((o / ASIDE / SLUG / f"{SID}.jsonl").read_text())["sessionId"] == SID


def test_an_unreadable_subfolder_refuses_with_the_text_not_a_raw_error(env, monkeypatch):
    o = _cell_first(env)
    _plain_session(env)
    real_open = os.open

    def op(path, flags, *a, dir_fd=None, **k):
        if dir_fd is not None and path == SID:
            raise PermissionError(errno.EACCES, "Permission denied", path)
        return real_open(path, flags, *a, dir_fd=dir_fd, **k)
    monkeypatch.setattr(amdx.os, "open", op)
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    assert "[Errno" not in str(e.value)
    assert (f"and {amdx._tilde(str(o / 'projects' / SLUG / SID))} is unreadable (Permission denied), so nothing was "
            "changed") in str(e.value)
    assert (o / "projects" / SLUG / f"{SID}.jsonl").is_file()


def test_a_step_that_fails_midway_says_what_moved_and_where_the_rest_is(env, monkeypatch):
    o = _cell_first(env)
    up = _plain_session(env)
    (up / SLUG).mkdir()
    real_mkdir = os.mkdir

    def mkdir(path, *a, dir_fd=None, **k):
        if dir_fd is not None and path == SID:
            raise PermissionError(errno.EACCES, "Permission denied", path)
        return real_mkdir(path, *a, dir_fd=dir_fd, **k)
    monkeypatch.setattr(amdx.os, "mkdir", mkdir)
    monkeypatch.setattr(amdx, "_ipc_proj_renameat", lambda *a: False)   # no no-replace rename: mkdir + merge
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    p = amdx._tilde(str(o / "projects"))
    assert str(e.value) == (
        f"refusing the overlay: a4sx couldn't finish moving the cell's saved conversations from {p} into your own "
        f"projects folder ({amdx._tilde(str(up))}): {amdx._tilde(str(up / SLUG / SID))}: Permission denied. Nothing "
        "was lost or overwritten: what had moved is in your projects folder under its own name, and the rest is still "
        f"in {p}. Fix that ({amdx._tilde(str(up / SLUG / SID))}: Permission denied), then "
        f"launch again: a4sx goes on where it stopped. Or move the folder aside: mv -n {o / 'projects'} {o / ASIDE} — "
        f"then launch again: a4sx links your own projects there, and the cell's conversations stay readable in "
        f"{amdx._tilde(str(o / ASIDE))}.")
    monkeypatch.setattr(amdx.os, "mkdir", real_mkdir)
    _launch()                                                        # fixed: goes on where it stopped
    assert os.path.islink(o / "projects") and (up / SLUG / SID / "subagents.jsonl").is_file()
    assert (up / SLUG / f"{SID}.jsonl").is_file()


def test_an_aside_name_taken_in_the_same_second_gets_a_counter(env, capsys):
    o = _cell_first(env, (SID, SID2))
    up = _plain_session(env)
    (up / SLUG).mkdir()
    (up / SLUG / f"{SID}.jsonl").write_text("theirs\n")             # forces a leftover
    (o / ASIDE).mkdir()
    (o / ASIDE / "x").write_text("an earlier aside, same second")
    _launch()
    assert (o / ASIDE / "x").read_text() == "an earlier aside, same second" and sorted(os.listdir(o / ASIDE)) == ["x"]
    assert (o / (ASIDE + "-2") / SLUG / f"{SID}.jsonl").is_file() and os.path.islink(o / "projects")
    assert f"kept in {amdx._tilde(str(o / (ASIDE + '-2')))}." in capsys.readouterr().err


def test_nothing_moved_says_so_without_moved_and_names_the_folder(env, tmp_path, capsys):
    o = _cell_first(env, (SID, SID2))
    up = _plain_session(env)
    outside = tmp_path / "out"
    outside.mkdir()
    os.symlink(outside, up / SLUG)                                   # your slug is a link: never merged through
    _launch()
    assert os.listdir(outside) == [] and os.path.islink(o / "projects")
    aside = amdx._tilde(str(o / ASIDE))
    assert capsys.readouterr().err.splitlines() == [
        f"{amdx.PROG}: linked your own projects folder ({amdx._tilde(str(up))}) into the cell's Claude config, because "
        "you now have one and the cell links to your other Claude files too; nothing of the cell's own projects folder "
        f"could be moved there ({WHY_LEFT}; nothing of yours was overwritten), so all of it is kept in {aside}. 2 saved "
        f"conversations kept there can't be resumed until moved back: move each <folder>/<session id>.jsonl from "
        f"{aside} into the same folder in {amdx._tilde(str(up))}, never over a file of yours (mv -n)."]


def test_the_link_step_failing_says_where_everything_is(env, monkeypatch):
    o = _cell_first(env, (SID, SID2))
    up = _plain_session(env)
    (up / SLUG).mkdir()
    (up / SLUG / f"{SID}.jsonl").write_text("theirs\n")
    real = os.symlink

    def symlink(a, b, *k, dir_fd=None, **kw):
        if dir_fd is not None and b == "projects":
            raise OSError(errno.EROFS, "Read-only file system", b)
        return real(a, b, *k, dir_fd=dir_fd, **kw)
    monkeypatch.setattr(amdx.os, "symlink", symlink)
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    assert "[Errno" not in str(e.value) and ": Read-only file system. Nothing was lost or overwritten" in str(e.value)
    assert f"and the rest is still in {amdx._tilde(str(o / ASIDE))}. Fix that" in str(e.value)
    assert "Or move the folder aside" not in str(e.value)
    monkeypatch.setattr(amdx.os, "symlink", real)
    _launch()                                                        # the next start makes the link
    assert os.path.islink(o / "projects") and (o / ASIDE / SLUG / f"{SID}.jsonl").is_file()


def test_a_projects_folder_gone_meanwhile_just_gets_the_link(env, monkeypatch):
    o = _cell_first(env)
    up = _plain_session(env)
    real = amdx._ipc_proj_lock

    def lock(overlay):   # another launch of this name moved it while this one waited for the lock
        fd = real(overlay)
        os.rename(o / "projects", o / "elsewhere")
        return fd
    monkeypatch.setattr(amdx, "_ipc_proj_lock", lock)
    assert _launch() == o and os.readlink(o / "projects") == str(up)


def test_a_whole_slug_swapped_for_a_link_right_before_the_rename_goes_back(env, tmp_path, monkeypatch):
    o = _cell_first(env)
    up = _plain_session(env)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "id_rsa").write_text("KEY")
    s = o / "projects" / SLUG
    real, done = amdx._ipc_proj_renameat, []

    def ren(sfd, a, dfd, b):
        if a == SLUG and not done:
            done.append(1)
            os.rename(s, str(s) + ".real")
            os.symlink(outside, s)
        return real(sfd, a, dfd, b)
    monkeypatch.setattr(amdx, "_ipc_proj_renameat", ren)
    _launch()
    assert done and sorted(os.listdir(outside)) == ["id_rsa"]
    assert not os.path.lexists(up / SLUG)                            # no link left in your projects folder
    assert os.path.islink(o / ASIDE / SLUG) and (o / ASIDE / (SLUG + ".real") / f"{SID}.jsonl").is_file()


def test_renameat2_eperm_from_seccomp_falls_back_to_mkdir_and_merge(env, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_IPC_NOREPLACE", [(lambda *a: -1, 1)])
    monkeypatch.setattr(amdx, "_ipc_errno", lambda: errno.EPERM)
    monkeypatch.setattr(amdx.os, "rename", lambda *a, **k: pytest.fail("a plain rename"))
    o = _cell_first(env, (SID, SID2))
    up = _plain_session(env)
    _launch()
    assert sorted(os.listdir(up / SLUG)) == sorted([SID, f"{SID}.jsonl", f"{SID2}.jsonl"])
    assert os.path.islink(o / "projects") and "moved this cell's 2 saved conversations" in capsys.readouterr().err


def test_the_temp_copy_that_cant_be_removed_is_named_and_the_file_counts_as_moved(env, monkeypatch, capsys):
    o = _cell_first(env)
    up = _plain_session(env)
    _exdev(monkeypatch)
    real = os.unlink
    tried = []

    def unlink(path, *a, dir_fd=None, **k):
        if isinstance(path, str) and ".a4sx-move-" in path and f"{SID}.jsonl" in path:
            tried.append(path)
            raise OSError(errno.EIO, "Input/output error", path)
        return real(path, *a, dir_fd=dir_fd, **k)
    monkeypatch.setattr(amdx.os, "unlink", unlink)
    _launch()
    monkeypatch.setattr(amdx.os, "unlink", real)
    tmp = up / SLUG / tried[0]
    assert len(tried) >= 2                                           # retried once
    assert json.loads((up / SLUG / f"{SID}.jsonl").read_text())["sessionId"] == SID and tmp.is_file()
    assert os.path.islink(o / "projects") and not any(".a4sx-aside-" in p.name for p in o.iterdir())   # moved
    err = capsys.readouterr().err
    assert "moved this cell's 1 saved conversation" in err
    assert err.rstrip().endswith(
        f" a4sx couldn't remove its temporary copy {amdx._tilde(str(tmp))}; it is a copy of a file now in your "
        "projects folder under its own name, so you can delete it.")
    real(tmp)


def test_a_lock_held_by_another_launch_refuses_after_a_few_seconds(env, monkeypatch):
    import fcntl
    o = _cell_first(env)
    up = _plain_session(env)
    monkeypatch.setattr(amdx, "IPC_PROJECTS_LOCK_WAIT", 0.3)
    lk = o.parent / amdx.IPC_PROJECTS_LOCK
    held = os.open(lk, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(os.dup(held), fcntl.LOCK_EX)   # another open file description than the launch's own: it conflicts
    try:
        t0 = amdx.time.monotonic()
        with pytest.raises(amdx.ConfigError) as e:
            _launch()
        assert amdx.time.monotonic() - t0 < 5
    finally:
        os.close(held)
    assert str(e.value) == (
        "refusing to start «alice»: another a4sx launch of it (on another island) is moving its saved conversations "
        f"into your projects folder right now and still holds {amdx._tilde(str(lk))} after 0 s. Moving them from two "
        "launches at once could set the same files aside twice, so nothing was changed. Let that launch finish, then "
        f"launch again (the process that holds it: fuser -v {lk}).")
    assert (o / "projects" / SLUG / f"{SID}.jsonl").is_file() and not (up / SLUG).exists()


def test_an_error_outside_the_move_is_a_text_too(env, monkeypatch):
    _cell_first(env)
    _plain_session(env)
    monkeypatch.setattr(amdx, "_ipc_projects_aside_free",
                        lambda ov: (_ for _ in ()).throw(PermissionError(errno.EACCES, "Permission denied", "x")))
    with pytest.raises(amdx.ConfigError) as e:
        _launch()
    assert "[Errno" not in str(e.value) and "Permission denied), then launch again" in str(e.value)


def test_a_fifo_below_the_depth_limit_goes_aside_not_refused(env):
    o = _cell_first(env)
    _plain_session(env)
    deep = o / "projects" / SLUG
    for i in range(9):
        deep = deep / f"d{i}"
    deep.mkdir(parents=True)
    os.mkfifo(deep / "pipe")
    _launch()
    assert os.path.islink(o / "projects") and list((o / ASIDE).rglob("pipe"))


def test_a_hard_link_to_an_outside_file_moves_only_the_name(env, tmp_path):
    o = _cell_first(env)
    up = _plain_session(env)
    outside = tmp_path / "secret.txt"
    outside.write_text("S")
    os.link(outside, o / "projects" / SLUG / "hl.jsonl")
    _launch()
    assert outside.read_text() == "S" and (up / SLUG / "hl.jsonl").exists()


def test_the_count_leaves_out_nested_jsonl_and_the_line_is_said_once(env, capsys):
    o = _cell_first(env, (SID, SID2))
    _plain_session(env)
    _launch()
    assert "moved this cell's 2 saved conversations" in capsys.readouterr().err
    assert len(amdx._IPC_OVERLAY_SAID) == 1
    _launch()
    assert amdx._IPC_OVERLAY_SAID == []


# ---- no-replace folder moves, per OS ---------------------------------------------------------------------------------
def _dirs(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    (a / "x").mkdir(parents=True)
    (a / "x" / "f").write_text("cell")
    (b / "x").mkdir(parents=True)                                     # an existing EMPTY target folder
    return a, b, os.stat(b / "x").st_ino


def test_linux_renameat2_never_replaces_an_existing_empty_folder(tmp_path, monkeypatch):
    if not sys.platform.startswith("linux"):
        pytest.skip("Linux only")
    monkeypatch.setattr(amdx, "_IPC_NOREPLACE", [])
    a, b, ino = _dirs(tmp_path)
    fa, fb = os.open(a, os.O_RDONLY | os.O_DIRECTORY), os.open(b, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if amdx._ipc_noreplace_fn() is None:
            pytest.skip("no renameat2 in this libc")
        try:
            r = amdx._ipc_proj_renameat(fa, "x", fb, "x")
        except FileExistsError:
            r = "refused"
        assert r in ("refused", False)                                # never True over an existing folder
        assert os.stat(b / "x").st_ino == ino and (a / "x" / "f").read_text() == "cell"
        os.rmdir(b / "x")
        if r == "refused":
            assert amdx._ipc_proj_renameat(fa, "x", fb, "x") is True and (b / "x" / "f").read_text() == "cell"
    finally:
        os.close(fa)
        os.close(fb)


def test_linux_einval_falls_back_to_mkdir_and_merge_never_a_plain_rename(env, monkeypatch, capsys):
    calls = []

    def renameat2(sfd, s_, dfd, d_, flag):
        calls.append(flag)
        return -1
    monkeypatch.setattr(amdx, "_IPC_NOREPLACE", [(renameat2, 0x1)])
    monkeypatch.setattr(amdx, "_ipc_errno", lambda: errno.EINVAL)    # an old kernel or a filesystem without it
    monkeypatch.setattr(amdx.os, "rename", lambda *a, **k: pytest.fail("a plain rename"))
    o = _cell_first(env, (SID, SID2))
    up = _plain_session(env)
    (up / SLUG).mkdir()
    (up / SLUG / f"{SID}.jsonl").write_text("theirs\n")              # a leftover: the aside move falls back too
    ino = os.stat(up / SLUG).st_ino
    _launch()
    assert calls and set(calls) == {0x1}
    assert os.stat(up / SLUG).st_ino == ino                           # your folder: the same one, merged into
    assert (up / SLUG / f"{SID}.jsonl").read_text() == "theirs\n" and (up / SLUG / f"{SID2}.jsonl").is_file()
    assert (up / SLUG / SID / "subagents.jsonl").is_file()
    assert (o / ASIDE / SLUG / f"{SID}.jsonl").is_file() and os.path.islink(o / "projects")


def test_linux_a_whole_folder_move_with_renameat2_lands_in_place(env, monkeypatch):
    monkeypatch.setattr(amdx, "_IPC_NOREPLACE", [])
    o = _cell_first(env)
    up = _plain_session(env)
    seen = []
    real = amdx._ipc_proj_renameat
    monkeypatch.setattr(amdx, "_ipc_proj_renameat", lambda *a: seen.append(a[1]) or real(*a))
    monkeypatch.setattr(amdx.os, "rename", lambda *a, **k: pytest.fail("a plain rename"))
    _launch()
    assert SLUG in seen and (up / SLUG / f"{SID}.jsonl").is_file()


class _FakeLibc:
    """macOS's libc, faked on this host: renameatx_np with RENAME_EXCL refuses an existing target."""

    def __init__(self, have=True):
        self.calls, self.err = [], 0
        if have:
            self.renameatx_np = self._rx

    def _rx(self, sfd, s_, dfd, d_, flag):
        self.calls.append(flag)
        try:
            os.stat(d_, dir_fd=dfd, follow_symlinks=False)
            self.err = errno.EEXIST
            return -1
        except FileNotFoundError:
            pass
        os.rename(s_, d_, src_dir_fd=sfd, dst_dir_fd=dfd)
        return 0


def test_macos_renameatx_np_rename_excl_never_replaces_and_moves_when_free(tmp_path, monkeypatch):
    lib = _FakeLibc()
    monkeypatch.setattr(amdx, "_IPC_NOREPLACE", [])
    monkeypatch.setattr(amdx, "pf_mac", lambda: True)
    monkeypatch.setattr(amdx, "_ipc_libc", lambda: lib)
    monkeypatch.setattr(amdx, "_ipc_errno", lambda: lib.err)
    a, b, ino = _dirs(tmp_path)
    fa, fb = os.open(a, os.O_RDONLY | os.O_DIRECTORY), os.open(b, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(FileExistsError):
            amdx._ipc_proj_renameat(fa, "x", fb, "x")
        assert lib.calls == [0x4] and os.stat(b / "x").st_ino == ino and (a / "x" / "f").is_file()
        os.rmdir(b / "x")
        assert amdx._ipc_proj_renameat(fa, "x", fb, "x") is True and (b / "x" / "f").read_text() == "cell"
    finally:
        os.close(fa)
        os.close(fb)


def test_macos_without_renameatx_np_falls_back_to_mkdir_and_merge(env, monkeypatch):
    monkeypatch.setattr(amdx, "_IPC_NOREPLACE", [])
    monkeypatch.setattr(amdx, "pf_mac", lambda: True)
    monkeypatch.setattr(amdx, "_ipc_libc", lambda: _FakeLibc(have=False))
    monkeypatch.setattr(amdx.os, "rename", lambda *a, **k: pytest.fail("a plain rename"))
    assert amdx._ipc_noreplace_fn() is None
    o = _cell_first(env)
    up = _plain_session(env)
    (up / SLUG).mkdir()
    ino = os.stat(up / SLUG).st_ino
    _launch()
    assert os.stat(up / SLUG).st_ino == ino and (up / SLUG / f"{SID}.jsonl").is_file()
    assert (up / SLUG / SID / "subagents.jsonl").is_file() and os.path.islink(o / "projects")


def test_the_move_code_has_no_plain_rename_or_replace():
    src = (ROOT / "cli" / "amdx.py").read_text()
    block = src[src.index("# --- #2284:"):src.index("def _ipc_win_is_link(")]
    assert "os.replace(" not in block
    assert block.count("os.rename(") == 1   # only _ProjDirWin.rename_noreplace (MoveFileExW without REPLACE_EXISTING)
    assert "os.rename(self.at(name), other.at(oname))   # MoveFileExW(src, dst, 0)" in block


def test_the_move_holds_a_lock_next_to_the_overlay(env, monkeypatch):
    """The overlay is the agent name's, the launch lock (name, island)'s: the move takes its own lock."""
    held = []
    real = amdx.pf_lock
    monkeypatch.setattr(amdx, "pf_lock", lambda fd, blocking=True: held.append(os.readlink(f"/proc/self/fd/{fd}"))
                        or real(fd, blocking))
    o = _cell_first(env)
    _plain_session(env)
    _launch()
    assert held == [str(o.parent / amdx.IPC_PROJECTS_LOCK)]


def test_the_session_and_the_log_get_the_line(env):
    """The launch hands the line to its notices (the session's ipc-proxy notice, and launch-notices.log)."""
    src = (ROOT / "cli" / "amdx.py").read_text()
    body = src[src.index("def _ipc_launch_locked("):]
    body = body[:body.index("\ndef ", 1)]   # the whole function (a fixed window broke when it grew)
    assert 'for said in _IPC_OVERLAY_SAID:' in body and 'notices.say_session("overlay-projects", said)' in body
    log = env["tmp"] / "n.log"
    n = amdx._LaunchNotices(str(log))
    n.say_session("overlay-projects", "moved this cell's 1 saved conversation")
    assert log.read_text().rstrip().endswith(f"{amdx.PROG}: moved this cell's 1 saved conversation")


# ---- Windows (simulated: sys.platform win32, the ACL reads faked) ------------------------------------------------
ME = "S-1-5-21-1111-2222-3333-1001"
OTHER = "S-1-5-21-1111-2222-3333-1002"
FA = 0x1F01FF


@pytest.fixture
def win(monkeypatch, tmp_path):
    acls: dict = {}
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(amdx, "_pf_win_user_sid", lambda: ME)
    monkeypatch.setattr(amdx, "_pf_win_read_acl",
                        lambda p: acls.get(os.path.abspath(str(p)), (ME, [(0, 0, FA, ME), (0, 0, FA, "S-1-5-18")])))
    monkeypatch.setattr(amdx, "_ipc_win_sources_check", lambda *a, **k: None)   # #2108's source check: its own tests
    monkeypatch.setattr(amdx.time, "gmtime", lambda *a: amdx.time.struct_time((2026, 11, 21, 10, 15, 0, 5, 325, 0)))
    u, o = tmp_path / "u", tmp_path / "o"
    u.mkdir()
    o.mkdir()
    return {"u": u, "o": o, "acls": acls}


def _win_cell(o: pathlib.Path):
    (o / "projects" / SLUG).mkdir(parents=True)
    (o / "projects" / SLUG / f"{SID}.jsonl").write_text("{}\n")
    (o / "projects" / SLUG / f"{SID2}.jsonl").write_text("{}\n")


def test_windows_migrates_and_links_with_a_junction_without_developer_mode(win, monkeypatch, capsys):
    o, u = win["o"], win["u"]
    _win_cell(o)
    (u / "projects" / SLUG).mkdir(parents=True)
    (u / "projects" / SLUG / f"{SID2}.jsonl").write_text("theirs\n")
    monkeypatch.setattr(amdx.os, "symlink", lambda *a, **k: (_ for _ in ()).throw(OSError(1314, "no privilege")))
    made = []

    class W:   # _winapi.CreateJunction, recorded (a symlink stands in for the junction here)
        @staticmethod
        def CreateJunction(src, dst):
            made.append((src, dst))
            import posix
            posix.symlink(src, dst)
    monkeypatch.setitem(sys.modules, "_winapi", W)
    amdx._ipc_overlay_check_win(str(o), str(u))
    assert made == [(str(u / "projects"), str(o / "projects"))]
    assert (u / "projects" / SLUG / f"{SID}.jsonl").read_text() == "{}\n"
    assert (u / "projects" / SLUG / f"{SID2}.jsonl").read_text() == "theirs\n"
    assert (o / ASIDE / SLUG / f"{SID2}.jsonl").read_text() == "{}\n"
    err = capsys.readouterr().err
    assert "moved this cell's 1 saved conversation from" in err and "1 item was not moved" in err
    assert "1 saved conversation kept in" in err and "so compare the two before moving one." in err
    amdx._ipc_overlay_check_win(str(o), str(u))                     # linked now: accepted


def test_windows_a_foreign_entry_inside_refuses_with_rename_item(win):
    o, u = win["o"], win["u"]
    _win_cell(o)
    (u / "projects").mkdir()
    bad = o / "projects" / SLUG / f"{SID2}.jsonl"
    win["acls"][os.path.abspath(str(bad))] = (OTHER, [(0, 0, FA, OTHER)])
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(o), str(u))
    assert ("is not owned by you, or another account can change it, so nothing was changed and the cell's "
            f"conversations are all still in") in str(e.value)
    assert (f"Or move the whole folder aside: Rename-Item -LiteralPath '{o / 'projects'}' -NewName '{ASIDE}' — then "
            "launch again") in str(e.value)
    assert bad.is_file() and os.listdir(u / "projects") == []


def _win_rename(monkeypatch):
    """Windows' os.rename (MoveFileExW without MOVEFILE_REPLACE_EXISTING): an existing target is refused."""
    real = os.rename
    calls = []

    def rename(a, b, *k, **kw):
        calls.append((str(a), str(b)))
        if os.path.lexists(b):
            raise FileExistsError(errno.EEXIST, "Cannot create a file when that file already exists", str(b))
        return real(a, b, *k, **kw)
    monkeypatch.setattr(amdx.os, "rename", rename)
    monkeypatch.setattr(amdx.os, "replace", lambda *a, **k: pytest.fail("os.replace on Windows"))
    return calls


def test_windows_the_no_replace_rename_never_replaces_an_existing_empty_folder(win, monkeypatch, tmp_path):
    calls = _win_rename(monkeypatch)
    a, b, ino = _dirs(tmp_path)
    with pytest.raises(FileExistsError):
        amdx._ProjDirWin(None, str(a)).rename_noreplace("x", amdx._ProjDirWin(None, str(b)), "x")
    assert calls == [(str(a / "x"), str(b / "x"))] and os.stat(b / "x").st_ino == ino and (a / "x" / "f").is_file()


def test_windows_a_whole_slug_moves_with_the_no_replace_rename(win, monkeypatch, capsys):
    calls = _win_rename(monkeypatch)
    monkeypatch.setattr(amdx.os, "symlink", lambda s, d, **k: __import__("posix").symlink(s, d))
    o, u = win["o"], win["u"]
    _win_cell(o)
    (u / "projects").mkdir()
    amdx._ipc_overlay_check_win(str(o), str(u))
    assert (str(o / "projects" / SLUG), str(u / "projects" / SLUG)) in calls
    assert (u / "projects" / SLUG / f"{SID}.jsonl").is_file() and os.path.islink(o / "projects")
    assert "moved this cell's 2 saved conversations" in capsys.readouterr().err


def test_windows_a_reparse_point_inside_goes_aside(win, monkeypatch, capsys):
    o, u = win["o"], win["u"]
    _win_cell(o)
    (u / "projects" / SLUG).mkdir(parents=True)
    odd = o / "projects" / SLUG / "cloud.jsonl"
    odd.write_text("placeholder")
    real = os.lstat

    class St:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, k):
            return 0x400 if k == "st_file_attributes" else getattr(self._st, k)
    monkeypatch.setattr(amdx.os, "lstat", lambda p, *a, **k: St(real(p)) if str(p) == str(odd) else real(p, *a, **k))
    monkeypatch.setattr(amdx.os, "symlink", lambda s, d, **k: __import__("posix").symlink(s, d))
    amdx._ipc_overlay_check_win(str(o), str(u))
    assert not (u / "projects" / SLUG / "cloud.jsonl").exists()
    assert (o / ASIDE / SLUG / "cloud.jsonl").exists() and (u / "projects" / SLUG / f"{SID}.jsonl").is_file()
    assert "None of it is a saved conversation" in capsys.readouterr().err


def test_windows_a_real_settings_folder_still_refuses(win):
    o, u = win["o"], win["u"]
    (o / "settings.json").mkdir()
    (u / "settings.json").write_text("{}")
    with pytest.raises(amdx.ConfigError, match="real folder where a link to your own settings.json belongs"):
        amdx._ipc_overlay_check_win(str(o), str(u))
