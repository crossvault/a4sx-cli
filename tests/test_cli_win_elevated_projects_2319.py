"""CLI 0.59.9: on Windows a cell's overlay `projects` is a junction to the person's ~\\.claude\\projects. An
elevated (High integrity) process won't follow a junction made at Medium integrity (an untrusted mount point), so an
administrator terminal's Claude Code couldn't read the cell's conversations. Before Claude Code starts, a4sx lists
through the junction; when that fails while the person's folder lists fine, an elevated a4sx makes the junction again
(temp name, old aside, new in, verified, old removed). On any failure `projects` gets a link to the person's folder
back (the old one, else the new one, else a junction made there directly); every removal checks right before that it
removes a4sx's junction and nothing else. Anything else refuses with the command. Never a fallback to ~\\.claude.
Simulated: sys.platform win32, a symlink stands in for the junction, and the probe / elevation / owner / junction
primitives are faked through their seams. Everything lives under tmp_path."""
from __future__ import annotations

import errno
from tests._builders import load_python_module
import os
import pathlib
import sys

import pytest

if sys.platform != "win32":
    import posix

pytestmark = pytest.mark.skipif(
    sys.platform == "win32",
    reason="POSIX simulation of Windows elevated-projects repair uses posix.mkdir/symlink",
)

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_2319_elevated", cache=False)

ME = "S-1-5-21-1111-2222-3333-1001"
OTHER = "S-1-5-21-1111-2222-3333-1002"
ADMINS = "S-1-5-32-544"
FA = 0x1F01FF
MP = 0xA0000003
RESTORED = ("put the cell's projects link back from an earlier repair of it that was interrupted, so its "
            "conversations are found again")
RELINKED = ("recreated the cell's projects link from this administrator terminal, so Windows lets it be followed "
            "here and in normal terminals")
UNTRUSTED = "The path cannot be traversed because it contains an untrusted mount point"
DENIED = "Access is denied"
BUSY = "The process cannot access the file because it is being used by another process"


class WinErr(OSError):
    def __init__(self, code, text):
        super().__init__(errno.ENOENT if code in (2, 3) else errno.EACCES, text)
        self.winerror = code


def test_version():
    assert amdx.__version__ == "1.1.0"


@pytest.fixture
def win(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(amdx, "_pf_win_user_sid", lambda: ME)
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda p: (ME, [(0, 0, FA, ME), (0, 0, FA, "S-1-5-18")]))
    monkeypatch.setattr(amdx, "_ipc_win_sources_check", lambda *a, **k: None)
    monkeypatch.setattr(amdx.time, "gmtime", lambda *a: amdx.time.struct_time((2026, 11, 21, 10, 15, 0, 5, 325, 0)))
    u, o = tmp_path / "u", tmp_path / "state" / "a4sx" / "harness" / "cell01" / "claude"
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(u))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (u / "projects" / "-w-proj").mkdir(parents=True)
    (u / "projects" / "-w-proj" / "s.jsonl").write_text("conv\n")
    o.mkdir(parents=True)
    posix.symlink(str(u / "projects"), str(o / "projects"))   # the junction a normal terminal made
    monkeypatch.setattr(amdx.os, "mkdir", lambda *a, **k: pytest.fail("a plain os.mkdir on Windows"))
    p = str(o / "projects")
    # each link's identity and whether it was made at Medium (Windows won't follow it at High) live in a registry
    # keyed by path, moved along by the fake rename and dropped by the fake removal: never by inode (reused)
    st = {"links": {p: {"id": "orig", "medium": True}}, "next": [0], "elevated": True, "owner": ME, "aces": None, "tag": {},
          "plan": {}, "made": [], "renamed": [], "removed": [], "lists": [], "new_untrusted": False,
          "owned": [], "on_verify": None}
    real_list = amdx._ipc_win_list

    def fails(op):   # a plan entry: True (the step's usual error), False (works), or a winerror code
        plan = st["plan"].get(op)
        return plan.pop(0) if plan else False

    def fake_list(q):
        q = str(q)
        st["lists"].append(q)
        if q == p and st["on_verify"] and len(st["made"]) and st["renamed"][-1:] and \
                st["renamed"][-1][1] == "projects":
            st["on_verify"]()
            st["on_verify"] = None
        if os.path.islink(q) and st["links"].get(q, {}).get("medium"):
            return WinErr(448, UNTRUSTED)
        return real_list(q)

    def fake_mkjunction(src, dst):
        dst = str(dst)
        if fails("create" if dst.endswith(".new") else "mk_p"):
            raise WinErr(5, DENIED + ".")
        posix.symlink(src, dst)
        st["made"].append(dst)
        st["next"][0] += 1
        st["links"][dst] = {"id": f"made{st['next'][0]}",
                            "medium": bool(st["new_untrusted"] and dst.endswith(".new"))}

    def fake_rename(a, b):
        a, b = str(a), str(b)
        op = ("aside" if a == p and b.endswith(".old") else "in" if a.endswith(".new") and b == p
              else "back" if a.endswith(".old") and b == p else "out" if a == p and b.endswith(".new") else "?")
        if os.path.lexists(b):
            raise FileExistsError(errno.EEXIST, "Cannot create a file when that file already exists", b)
        f = fails(op)
        if f:
            code = f if f is not True else (32 if op == "in" else 5)
            raise WinErr(code, (BUSY if code == 32 else DENIED) + ".")
        os.rename(a, b)
        st["links"].pop(b, None)   # whatever was recorded for that path before is gone
        if a in st["links"]:
            st["links"][b] = st["links"].pop(a)
        st["renamed"].append((op, os.path.basename(b)))

    def fake_rmlink(q):
        assert os.path.islink(q), "only a link is ever removed"
        assert os.path.realpath(q) == str(u / "projects")
        if fails("rm"):
            raise WinErr(5, DENIED + ".")
        os.unlink(q)   # stands in for RemoveDirectoryW on the junction
        st["links"].pop(str(q), None)
        st["removed"].append(os.path.basename(q))

    def fake_tag(q):
        q = str(q)
        if q in st["tag"]:
            return st["tag"][q]
        return MP if os.path.islink(q) else 0

    monkeypatch.setattr(amdx, "_ipc_win_list", fake_list)
    monkeypatch.setattr(amdx, "_ipc_win_mkjunction", fake_mkjunction)
    monkeypatch.setattr(amdx, "_ipc_win_rename", fake_rename)
    monkeypatch.setattr(amdx, "_ipc_win_rmlink", fake_rmlink)
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: st["elevated"])
    monkeypatch.setattr(amdx, "_ipc_win_reparse_tag", fake_tag)
    monkeypatch.setattr(amdx, "_ipc_win_take_owner", lambda q: st["owned"].append(os.path.basename(q)) or True)
    monkeypatch.setattr(amdx, "_ipc_win_link_acl", lambda q: (st["owner"], st["aces"] or [
        (0, 0, FA, st["owner"]), (0, 0, FA, "S-1-5-18")]))
    import shutil
    monkeypatch.setattr(shutil, "rmtree", lambda *a, **k: pytest.fail("shutil.rmtree"))
    del amdx._IPC_OVERLAY_SAID[:]
    monkeypatch.setattr(amdx, "_IPC_PRELAUNCH_SAID", [])
    monkeypatch.setattr(amdx, "_IPC_RELINK_PUTBACK_FAILED", [])
    monkeypatch.delenv("A4SX_DEBUG", raising=False)
    return {"u": u, "o": o, "p": p, "st": st}


def _check(win):
    amdx._ipc_overlay_check_win(str(win["o"]), str(win["u"]))


def _ok_link(win):
    """`projects` holds a link to the person's folder, and their conversations are untouched."""
    o, u = win["o"], win["u"]
    assert os.readlink(o / "projects") == str(u / "projects")
    assert (u / "projects" / "-w-proj" / "s.jsonl").read_text() == "conv\n"


def _left(win, kind):
    return [o for o in os.listdir(win["o"]) if o.endswith(kind)]


def _intact(win, *, ident=None):
    _ok_link(win)
    assert sorted(os.listdir(win["o"])) == ["projects"]                  # nothing left over
    if ident is not None:
        assert _ident(win) == ident


def _ident(win, q=None):
    """Which link is at `q` (projects by default): "orig" (the one a normal terminal made), "made<n>", or None."""
    return win["st"]["links"].get(str(q or win["p"]), {}).get("id")


def _trust_all(win):
    """The links a4sx's tests made at Medium count as made at High from here on (Windows follows them)."""
    for v in win["st"]["links"].values():
        v["medium"] = False


def _mk(win, q, *, medium=False, ident=None):
    posix.symlink(str(win["u"] / "projects"), str(q))
    win["st"]["links"][str(q)] = {"id": ident or os.path.basename(str(q)), "medium": medium}


def _mv(win, a, b):
    os.rename(a, b)
    win["st"]["links"].pop(str(b), None)
    if str(a) in win["st"]["links"]:
        win["st"]["links"][str(b)] = win["st"]["links"].pop(str(a))


def _rm(win, q):
    os.unlink(q)
    win["st"]["links"].pop(str(q), None)


def _head(win):
    return ("refusing to start «cell01» from this terminal: it runs as administrator, and Windows won't follow the "
            f"cell's projects link ({win['p']}) that a normal terminal created (an untrusted mount point), so Claude "
            "Code couldn't read this cell's conversations. ")


def _tail(win):
    return ("Start the cell from a normal terminal, or remove the link in PowerShell: "
            f"[System.IO.Directory]::Delete('{win['p']}') — that removes only the link, never your conversations in "
            f"{win['u'] / 'projects'} — then launch again from this terminal: a4sx makes a new one here, which "
            "Windows follows here and in normal terminals.")


def _del(p) -> str:
    return f"[System.IO.Directory]::Delete('{p}')"


# ---- the repair ----------------------------------------------------------------------------------------------------
def test_elevated_and_our_link_is_recreated_verified_and_said_in_one_line(win, capsys):
    o, st = win["o"], win["st"]
    _check(win)
    _intact(win, ident="made1")                                          # a new junction at projects
    assert len(st["made"]) == 1 and st["made"][0].startswith(str(o / "projects.a4sx-relink-"))
    new = os.path.basename(st["made"][0])
    assert new.endswith(".new") and st["owned"] == [new]                  # its owner set to you
    assert st["renamed"] == [("aside", new[:-4] + ".old"), ("in", "projects")]
    assert st["removed"] == [new[:-4] + ".old"]                           # the old link, after the verify
    assert st["lists"].count(win["p"]) >= 2                              # probed, then verified through the new one
    assert amdx._IPC_OVERLAY_SAID == [RELINKED]
    assert capsys.readouterr().err == f"{amdx.PROG}: {RELINKED}\n"
    _check(win)                                                          # next launch: the probe passes, nothing done
    assert len(st["made"]) == 1 and amdx._IPC_OVERLAY_SAID == [RELINKED]


def test_the_old_link_is_removed_only_after_the_new_one_lists(win, monkeypatch):
    order = []
    real_rm, real_list = amdx._ipc_win_rmlink, amdx._ipc_win_list
    monkeypatch.setattr(amdx, "_ipc_win_list", lambda p: (order.append(("list", os.path.basename(p))),
                                                          real_list(p))[1])
    monkeypatch.setattr(amdx, "_ipc_win_rmlink", lambda p: (order.append(("rm", os.path.basename(p))),
                                                            real_rm(p))[1])
    _check(win)
    rm = [i for i, x in enumerate(order) if x[0] == "rm"]
    assert len(rm) == 1 and order[rm[0] - 1] == ("list", "projects")    # verified through the new link first


def test_never_falls_back_to_your_claude():
    body = _src_of("_ipc_win_projects_trust")
    assert "CLAUDE_CONFIG_DIR" not in body and "_user_claude_dir" not in body


# ---- failures: projects always holds a link to your folder again, unless every way fails -----------------------
def _state_in_place(win, which, how, old):
    return f"{which} is in place of it{how}; the old link is at {old}"


def _cant(win, step, err, state):
    return _head(win) + f"a4sx tried to recreate the link from here and couldn't ({step}: {err}). {state}. " + _tail(win)


def _cant_in_place(win, step, err, state):
    """A working link is in place: the text says just to launch again."""
    return (_head(win) + f"a4sx tried to recreate the link from here and couldn't ({step}: {err}). {state}. Launch "
            "again: a4sx checks the link now in place before Claude Code starts and removes the old one (or names it "
            "with the command if it can't).")


BACK = "The old link is back in place, and nothing else was changed"


@pytest.mark.parametrize("plan,step,err,verify", [
    ({"create": [True]}, "making the new link", DENIED, False),
    ({"aside": [True]}, "moving the old link aside", DENIED, False),
    ({"in": [True, True]}, "putting the new link in place", BUSY, False),   # the retry of the new one fails too
    ({}, "reading through the new link", UNTRUSTED, True),
])
def test_a_failure_at_each_step_puts_the_old_link_back_and_refuses(win, plan, step, err, verify, capsys):
    st = win["st"]
    st["plan"], st["new_untrusted"] = plan, verify
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    _intact(win, ident="orig")                                                # the very same old link, nothing left over
    assert str(e.value) == _cant(win, step, err, BACK)
    assert amdx._IPC_OVERLAY_SAID == [] and capsys.readouterr().err == ""
    assert amdx._ipc_overlay_refused(e.value)                            # shown as "a4sx: refusing …" (#2295)


def test_in_fails_once_and_the_new_link_goes_in_on_the_retry_before_the_old_one(win):
    st = win["st"]
    st["plan"] = {"in": [True, False]}
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    _ok_link(win)
    assert st["renamed"][-1] == ("in", "projects") and _left(win, ".new") == []
    (old,) = _left(win, ".old")
    old = win["o"] / old
    assert str(e.value) == _cant_in_place(win, "putting the new link in place", BUSY, _state_in_place(
        win, "The new link", "", old))
    assert [r[0] for r in st["renamed"]] == ["aside", "in"] and _ident(win) == "made1"   # never tried the old one
    _check(win)                                                          # the next launch removes the old one
    _intact(win)


def test_in_fails_twice_and_the_old_link_cant_go_back_so_a_junction_is_made_there(win):
    st = win["st"]
    st["plan"] = {"in": [True, True], "back": [True]}
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    _ok_link(win)
    assert st["made"][-1] == win["p"] and st["owned"][-1] == "projects"  # made there directly, owner you
    assert _left(win, ".new") == []                                       # dropped: projects holds a4sx's junction
    (old,) = _left(win, ".old")
    assert str(e.value) == _cant_in_place(win, "putting the new link in place", BUSY, _state_in_place(
        win, "A link a4sx made there directly", f" (putting the new link in failed: {BUSY}; putting the old link back "
        f"failed: {DENIED})", win["o"] / old))


def test_in_fails_and_every_way_back_fails_names_both_and_keeps_the_new_link(win):
    o, u, st = win["o"], win["u"], win["st"]
    st["plan"] = {"in": [True, True], "back": [True], "mk_p": [True]}
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    assert not os.path.lexists(o / "projects")
    (old,), (new,) = _left(win, ".old"), _left(win, ".new")             # neither removed
    assert os.readlink(o / new) == str(u / "projects") and os.readlink(o / old) == str(u / "projects")
    assert str(e.value) == (
        _head(win) + "a4sx tried to recreate the link from here and couldn't (putting the new link in place: "
        f"{BUSY}), and every way of putting a projects link back failed too (putting the new link in failed: {BUSY}; "
        f"putting the old link back failed: {DENIED}; making a link there directly failed: {DENIED}), so the cell has "
        f"no projects link now; a4sx's new link is at {o / new} and the old one at {o / old}. Launch again: a4sx makes "
        "the projects link again first (putting the new one back where it can), so the cell's conversations are found "
        "again.")
    # the next launch puts the new (elevated-made) link back into place itself, then removes the old one
    del amdx._IPC_OVERLAY_SAID[:]
    _check(win)
    _intact(win)
    assert amdx._IPC_OVERLAY_SAID == [RESTORED, _removed(old)] and st["renamed"][-1] == ("in", "projects")


def test_verify_fails_and_the_old_link_cant_go_back_so_the_new_one_goes_back_in(win):
    st = win["st"]
    st["new_untrusted"], st["plan"] = True, {"back": [True]}
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    _ok_link(win)
    assert [r[0] for r in st["renamed"]] == ["aside", "in", "out", "in"] and _left(win, ".new") == []
    (old,) = _left(win, ".old")
    assert str(e.value) == _cant_in_place(win, "reading through the new link", UNTRUSTED, _state_in_place(
        win, "The new link", f" (putting the old link back failed: {DENIED})", win["o"] / old))


def test_verify_fails_and_neither_link_goes_back_so_a_junction_is_made_there(win):
    st = win["st"]
    st["new_untrusted"], st["plan"] = True, {"back": [True], "in": [False, True]}
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    _ok_link(win)
    assert st["made"][-1] == win["p"] and _left(win, ".new") == []
    (old,) = _left(win, ".old")
    assert str(e.value) == _cant_in_place(win, "reading through the new link", UNTRUSTED, _state_in_place(
        win, "A link a4sx made there directly", f" (putting the old link back failed: {DENIED}; putting the new link "
        f"in failed: {BUSY})", win["o"] / old))


def test_verify_fails_and_every_way_back_fails(win):
    o, st = win["o"], win["st"]
    st["new_untrusted"], st["plan"] = True, {"back": [True], "in": [False, True], "mk_p": [True]}
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    assert not os.path.lexists(o / "projects") and len(_left(win, ".old")) == 1 and len(_left(win, ".new")) == 1
    assert "so the cell has no projects link now" in str(e.value)
    assert "Launch again: a4sx makes the projects link again first" in str(e.value)


def test_verify_fails_and_the_new_link_cant_move_out_stays_in_place(win):
    st = win["st"]
    st["new_untrusted"], st["plan"] = True, {"out": [True]}
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    _ok_link(win)
    (old,) = _left(win, ".old")                                          # named, not removed
    assert _left(win, ".new") == [] and st["removed"] == []
    assert str(e.value) == _cant_in_place(win, "reading through the new link", UNTRUSTED, _state_in_place(
        win, "The new link", f" (a4sx couldn't move it aside again: {DENIED})", win["o"] / old))
    assert "nothing else was changed" not in str(e.value)


def test_a_temp_link_that_cant_be_removed_is_named_and_nothing_else_is_not_claimed(win):
    st = win["st"]
    st["plan"] = {"aside": [True], "rm": [True]}
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    _ok_link(win)
    (new,) = _left(win, ".new")
    new = win["o"] / new
    assert str(e.value) == _cant(win, "moving the old link aside", DENIED, "The old link is back in place"
                                 f" (a4sx couldn't remove {new}, left over from this repair: {DENIED}; remove it in "
                                 f"PowerShell: {_del(new)})")


# ---- every removal checks right before that it removes a4sx's junction ------------------------------------------
def test_an_empty_folder_in_place_of_the_old_link_is_never_removed(win, capsys):
    o, st = win["o"], win["st"]
    holder = {}

    def swap_old_for_an_empty_folder():
        (old,) = _left(win, ".old")
        holder["old"] = o / old
        _rm(win, o / old)
        posix.mkdir(str(o / old))
    st["on_verify"] = swap_old_for_an_empty_folder
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    old = holder["old"]
    assert os.path.isdir(old) and not os.path.islink(old) and st["removed"] == []   # left, never removed
    _ok_link(win)
    assert str(e.value) == (
        f"refusing to start «cell01»: a4sx recreated the cell's projects link ({win['p']}) from this administrator "
        f"terminal, but couldn't remove the old link, now at {old}: it isn't a4sx's link to your projects folder any "
        f"more. Remove it in PowerShell: {_del(old)} — that removes only the link, never your conversations in "
        f"{win['u'] / 'projects'} — then launch again.")
    assert capsys.readouterr().err == f"{amdx.PROG}: {RELINKED}\n"


def test_the_removal_helper_leaves_an_empty_folder_and_a_foreign_link_alone(win, tmp_path):
    u = win["u"]
    d = tmp_path / "empty"
    posix.mkdir(str(d))
    assert amdx._ipc_win_rm_own_link(str(d), str(u / "projects")) == "it isn't a4sx's link to your projects folder any more"
    assert d.is_dir()
    posix.symlink(str(tmp_path), str(tmp_path / "foreign"))
    assert amdx._ipc_win_rm_own_link(str(tmp_path / "foreign"), str(u / "projects")) is not None
    assert os.path.islink(tmp_path / "foreign")
    assert amdx._ipc_win_rm_own_link(str(tmp_path / "gone"), str(u / "projects")) is None


def test_the_old_link_that_cant_be_removed_refuses_after_the_line(win, capsys):
    o, u, st = win["o"], win["u"], win["st"]
    st["plan"] = {"rm": [True]}
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    _ok_link(win)
    (old,) = _left(win, ".old")
    old = o / old
    assert str(e.value) == (
        f"refusing to start «cell01»: a4sx recreated the cell's projects link ({o / 'projects'}) from this "
        f"administrator terminal, but couldn't remove the old link, now at {old}: {DENIED}. Remove it in PowerShell: "
        f"{_del(old)} — that removes only the link, never your conversations in {u / 'projects'} — then launch "
        "again.")
    assert capsys.readouterr().err == f"{amdx.PROG}: {RELINKED}\n"
    _check(win)                                                          # the next launch removes it
    _intact(win)


# ---- leftovers of an interrupted repair -----------------------------------------------------------------------
LEFT = "projects.a4sx-relink-4242-0123abcd.old"


def test_our_own_leftover_junction_is_removed_at_launch(win):
    o, u, st = win["o"], win["u"], win["st"]
    _trust_all(win)
    posix.symlink(str(u / "projects"), str(o / LEFT))
    _check(win)
    _intact(win)
    assert st["removed"] == [LEFT]


def test_a_leftover_owned_by_administrators_is_ours_too(win):
    o, u, st = win["o"], win["u"], win["st"]
    _trust_all(win)
    st["owner"] = ADMINS
    posix.symlink(str(u / "projects"), str(o / LEFT.replace(".old", ".new")))
    _check(win)
    _intact(win)


@pytest.mark.parametrize("what", ["empty folder", "other owner", "elsewhere"])
def test_a_leftover_that_isnt_ours_refuses_with_the_non_recursive_command(win, what, tmp_path):
    o, u, st = win["o"], win["u"], win["st"]
    _trust_all(win)
    q = o / LEFT
    if what == "empty folder":
        posix.mkdir(str(q))
        why = "it is not a junction"
    elif what == "other owner":
        posix.symlink(str(u / "projects"), str(q))
        st["owner"] = OTHER
        why = "it is not owned by you"
    else:
        posix.symlink(str(tmp_path), str(q))
        why = "it points somewhere other than your own projects folder"
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    assert os.path.lexists(q) and st["removed"] == []
    assert str(e.value) == (
        f"refusing to start «cell01»: {q} is left over from an interrupted repair of the cell's projects link, and "
        f"a4sx doesn't remove it by itself: {why}. Remove it in PowerShell: {_del(q)} — that removes only that "
        "entry, never what a link points to — then launch again.")


def test_a_leftover_folder_with_content_is_moved_aside_never_deleted(win):
    o, st = win["o"], win["st"]
    _trust_all(win)
    q = o / LEFT
    posix.mkdir(str(q))
    (q / "keep").write_text("x")
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    assert (q / "keep").read_text() == "x"
    assert str(e.value) == (
        f"refusing to start «cell01»: {q} is left over from an interrupted repair of the cell's projects link, and "
        "a4sx doesn't remove it by itself: it is not a junction. Move it aside in PowerShell: Rename-Item "
        f"-LiteralPath '{q}' -NewName '{LEFT}.moved' — that moves it aside and deletes nothing — then launch again.")


def test_a_leftover_of_ours_that_cant_be_removed_says_so(win):
    o, u, st = win["o"], win["u"], win["st"]
    _trust_all(win)
    st["plan"] = {"rm": [True]}
    posix.symlink(str(u / "projects"), str(o / LEFT))
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    assert os.path.islink(o / LEFT)
    assert str(e.value) == (
        f"refusing to start «cell01»: {o / LEFT} is left over from an interrupted repair of the cell's projects link, "
        f"and a4sx couldn't remove it: {DENIED}. Remove it in PowerShell, from an administrator terminal if a normal "
        "one is refused too (a link made there can be out of a normal terminal's reach): "
        f"{_del(o / LEFT)} — that removes only that entry, never what a link points to — then launch again.")


# ---- the next launch after a crash, the "none" state, or a refusal's own instruction resumes the SAME session ----
SID = "0b6f9c1e-4d2a-4c8e-9f00-123456789abc"


def _resume(win, monkeypatch, tmp_path):
    import types
    here = tmp_path / "work"
    posix.mkdir(str(here))
    monkeypatch.chdir(here)
    here = os.path.realpath(str(here))
    proj = win["u"] / "projects" / amdx._project_dir_name(here)
    posix.mkdir(str(proj))
    (proj / f"{SID}.jsonl").write_text('{"sessionId": "%s"}\n' % SID)
    monkeypatch.setattr(amdx, "_cell_last_get", lambda name, iid: {"sid": SID, "cwd": here})
    a = types.SimpleNamespace(mesh_cell={"name": "cell01", "instance_id": "ci_1"}, new_session=False, session=None,
                              passthrough=[], harness=None)
    amdx._cell_resume_decide(a, "cell01", False)
    return a._cell_resume


@pytest.mark.parametrize("kept", [".new", ".old", ".old+.new"])
def test_a_crash_between_old_aside_and_new_in_resumes_the_same_session(win, monkeypatch, tmp_path, capsys, kept):
    o, u, st = win["o"], win["u"], win["st"]
    _mv(win, o / "projects", o / "projects.a4sx-relink-77-00ff00ff.old")   # the old link: made at Medium
    if kept == ".new":
        _rm(win, o / "projects.a4sx-relink-77-00ff00ff.old")
    if "new" in kept:
        _mk(win, o / "projects.a4sx-relink-77-00ff00ff.new", ident="crash-new")   # made at High
    r = _resume(win, monkeypatch, tmp_path)
    assert r is not None and r["sid"] == SID                             # resumed, not "starting a new session"
    _intact(win)
    err = capsys.readouterr().err
    assert RESTORED in err and "starting a new session" not in err
    if kept == ".old":
        assert RELINKED in err                                           # the Medium one went back, then repaired
    else:
        assert RELINKED not in err and _ident(win) == "crash-new"     # the High-made one, preferred


def test_after_the_none_state_the_next_launch_resumes(win, monkeypatch, tmp_path, capsys):
    st = win["st"]
    st["plan"] = {"in": [True, True], "back": [True], "mk_p": [True]}
    with pytest.raises(amdx.IpcOverlayRefusal):
        _check(win)
    assert not os.path.lexists(win["o"] / "projects")
    capsys.readouterr()
    r = _resume(win, monkeypatch, tmp_path)
    assert r is not None and r["sid"] == SID
    _intact(win)


@pytest.mark.parametrize("elevated", [False, None])
def test_following_the_refusals_own_instruction_resumes(win, monkeypatch, tmp_path, capsys, elevated):
    st = win["st"]
    st["elevated"] = elevated
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    assert f"Remove the link in PowerShell: {_del(win['p'])}" in str(e.value)
    _rm(win, win["o"] / "projects")                                      # what the command does: only the link
    capsys.readouterr()
    r = _resume(win, monkeypatch, tmp_path)                             # before the launch links projects again
    assert r is not None and r["sid"] == SID
    assert "starting a new session" not in capsys.readouterr().err


def test_without_a_projects_link_the_windows_lookup_reads_your_projects_folder(win, tmp_path):
    _rm(win, win["o"] / "projects")
    proj = win["u"] / "projects" / "-w-x"
    posix.mkdir(str(proj))
    (proj / f"{SID}.jsonl").write_text("{}\n")
    assert amdx._cell_transcript(str(win["o"]), SID, "/w/x") == str(proj / f"{SID}.jsonl")


def test_a_foreign_entry_appearing_mid_swap_is_never_touched_and_named(win, monkeypatch):
    o, u, st = win["o"], win["u"], win["st"]
    real = amdx._ipc_win_rename

    def rename(a, b):
        if str(a).endswith(".new") and str(b) == win["p"]:
            posix.mkdir(win["p"])                                       # something else takes projects
            (o / "projects" / "theirs").write_text("x")
        return real(a, b)
    monkeypatch.setattr(amdx, "_ipc_win_rename", rename)
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    assert (o / "projects" / "theirs").read_text() == "x"                # never touched
    (old,), (new,) = _left(win, ".old"), _left(win, ".new")
    assert str(e.value).startswith(_head(win) + "a4sx tried to recreate the link from here and couldn't (putting "
                                   "the new link in place: Cannot create a file when that file already exists), and "
                                   f"meanwhile a folder appeared at {win['p']}, which a4sx didn't make, so it was "
                                   f"left as it is; a4sx's own link is at {o / old}")
    assert "Rename-Item -LiteralPath" in str(e.value) and "deletes nothing" in str(e.value)


def test_a_foreign_link_appearing_mid_swap_gets_the_foreign_link_text(win, monkeypatch, tmp_path):
    o, st = win["o"], win["st"]
    real = amdx._ipc_win_rename
    posix.mkdir(str(tmp_path / "elsewhere"))

    def rename(a, b):
        if str(a).endswith(".new") and str(b) == win["p"]:
            posix.symlink(str(tmp_path / "elsewhere"), win["p"])
        return real(a, b)
    monkeypatch.setattr(amdx, "_ipc_win_rename", rename)
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    assert os.readlink(win["p"]) == str(tmp_path / "elsewhere")
    assert "is a link a4sx did not make" in str(e.value)


def test_a_leftover_file_gets_the_file_delete_command(win):
    o, st = win["o"], win["st"]
    _trust_all(win)
    (o / LEFT).write_text("x")
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    assert f"[System.IO.File]::Delete('{o / LEFT}')" in str(e.value) and (o / LEFT).read_text() == "x"


# ---- owner ----------------------------------------------------------------------------------------------------
def test_a_link_owned_by_administrators_with_our_target_and_a_private_acl_is_ours(win):
    st = win["st"]
    st["owner"] = ADMINS
    _check(win)
    _intact(win)
    assert amdx._IPC_OVERLAY_SAID == [RELINKED]


def test_a_link_owned_by_administrators_that_others_can_change_is_not_ours(win):
    st = win["st"]
    st["owner"], st["aces"] = ADMINS, [(0, 0, FA, ADMINS), (0, 0, FA, OTHER)]
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    assert "a4sx recreates only its own link, and this one can be changed by another account" in str(e.value)
    assert st["made"] == []


def test_the_owner_is_set_to_you_and_a_failure_is_still_accepted(win, monkeypatch):
    st = win["st"]
    monkeypatch.setattr(amdx, "_ipc_win_take_owner", lambda q: st["owned"].append(os.path.basename(q)) and False)
    _check(win)
    _intact(win)
    assert len(st["owned"]) == 1 and amdx._IPC_OVERLAY_SAID == [RELINKED]


def test_take_owner_never_raises(monkeypatch):
    def boom():
        raise OSError(errno.EACCES, "no")
    monkeypatch.setattr(amdx, "_pf_w32", boom)
    assert amdx._ipc_win_take_owner("x") is False


# ---- the other cases ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("owner,aces,why", [
    (OTHER, None, "is not owned by you"),
    (ME, [(0, 0, FA, ME), (0, 0, FA, OTHER)], "can be changed by another account"),
])
def test_not_our_link_refuses_and_changes_nothing(win, owner, aces, why):
    st = win["st"]
    st["owner"], st["aces"] = owner, aces
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    _intact(win, ident="orig")
    assert st["made"] == [] and st["renamed"] == [] and st["removed"] == []
    assert str(e.value) == (_head(win) + f"a4sx recreates only its own link, and this one {why}, so nothing was "
                            "changed. " + _tail(win))


def _not_admin(win, admin):
    o, u = win["o"], win["u"]
    return (f"refusing to start «cell01»: Windows won't follow the cell's projects link ({o / 'projects'}) from this "
            f"terminal (an untrusted mount point), although your projects folder ({u / 'projects'}) itself reads "
            f"fine, so Claude Code couldn't read this cell's conversations. {admin}, and a4sx recreates that link by "
            "itself only from an administrator terminal (where Windows refuses a link a normal terminal made), so "
            f"nothing was changed. Remove the link in PowerShell: {_del(o / 'projects')} — that removes only the "
            "link, never your conversations — then launch again from this terminal: a4sx makes a new one here.")


@pytest.mark.parametrize("elevated,admin", [
    (False, "This terminal doesn't run as administrator"),
    (None, "a4sx couldn't tell whether this terminal runs as administrator"),
])
def test_not_elevated_or_unknown_refuses_with_its_own_text_and_changes_nothing(win, elevated, admin):
    st = win["st"]
    st["elevated"] = elevated
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    _intact(win)
    assert st["made"] == [] and st["renamed"] == [] and st["removed"] == []
    assert str(e.value) == _not_admin(win, admin)


def test_the_probe_passing_does_nothing(win, monkeypatch, capsys):
    st = win["st"]
    _trust_all(win)
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: pytest.fail("elevation asked although the link works"))
    _check(win)
    _intact(win)
    assert st["made"] == [] and st["renamed"] == [] and amdx._IPC_OVERLAY_SAID == []
    assert capsys.readouterr().err == ""


def test_a_symlink_is_never_probed_or_given_junction_wording(win, monkeypatch):
    st = win["st"]
    st["tag"][win["p"]] = 0xA000000C   # IO_REPARSE_TAG_SYMLINK (Developer Mode)
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: pytest.fail("not this case"))
    _check(win)                                                          # the checks below: a fine symlink
    assert win["p"] not in st["lists"] and st["made"] == []


def test_your_projects_folder_unreadable_falls_through_to_the_dangling_handling(win, monkeypatch):
    u, st = win["u"], win["st"]
    os.rename(u / "projects", u / "projects.old")                        # the target is gone
    made = []

    def create_dir(p):
        made.append(str(p))
        posix.mkdir(str(p), 0o700)
    monkeypatch.setattr(amdx, "_pf_win_create_dir", create_dir)
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: pytest.fail("not this case"))
    _check(win)
    assert made == [str(u / "projects")] and st["made"] == [] and st["renamed"] == []
    assert amdx._IPC_OVERLAY_SAID and "was missing (renamed or deleted)" in amdx._IPC_OVERLAY_SAID[0]


def test_another_error_than_not_found_or_untrusted_is_left_to_the_checks(win, monkeypatch):
    st = win["st"]
    monkeypatch.setattr(amdx, "_ipc_win_list", lambda p: WinErr(5, "Access is denied.") if p == win["p"] else None)
    amdx._ipc_win_projects_trust(str(win["o"]), str(win["u"]))
    assert st["made"] == [] and amdx._IPC_OVERLAY_SAID == []


def test_a_link_to_somewhere_else_keeps_the_foreign_link_refusal(win, tmp_path):
    o, st = win["o"], win["st"]
    posix.mkdir(str(tmp_path / "elsewhere"))
    _rm(win, o / "projects")
    posix.symlink(str(tmp_path / "elsewhere"), str(o / "projects"))
    st["links"][win["p"]] = {"id": "elsewhere", "medium": True}
    with pytest.raises(amdx.ConfigError) as e:
        _check(win)
    assert "is a link a4sx did not make" in str(e.value) and st["made"] == []


def test_the_untrusted_error_mapping():
    assert amdx._ipc_win_untrusted_err(WinErr(448, "untrusted mount point"))
    assert amdx._ipc_win_untrusted_err(WinErr(2, "The system cannot find the file specified"))
    assert amdx._ipc_win_untrusted_err(WinErr(3, "The system cannot find the path specified"))
    assert amdx._ipc_win_untrusted_err(FileNotFoundError(errno.ENOENT, "x"))
    assert not amdx._ipc_win_untrusted_err(WinErr(5, "Access is denied."))
    assert not amdx._ipc_win_untrusted_err(PermissionError(errno.EACCES, "x"))


def test_elevation_is_three_valued(monkeypatch):
    def boom():
        raise OSError(errno.EACCES, "no token")
    monkeypatch.setattr(amdx, "_pf_win_elevated", boom)
    assert amdx._ipc_win_elevated() is None
    for v in (None, True, False):
        monkeypatch.setattr(amdx, "_pf_win_elevated", lambda v=v: v)
        assert amdx._ipc_win_elevated() is v


# ---- the resume step sees the repaired link too ---------------------------------------------------------------
def test_the_resume_step_repairs_before_it_looks_for_the_transcript():
    body = _src_of("_cell_resume_decide")
    i, j = body.index("_ipc_win_projects_trust(overlay"), body.index("_cell_transcript(overlay")
    assert i < j and "if pf_win():" in body[i - 400:i] and 'sys.exit(f"{PROG}: {e}")' in body[i:j]


def test_the_overlay_check_repairs_before_the_dangling_handling():
    body = _src_of("_ipc_overlay_check_win")
    assert body.index("_ipc_win_projects_trust(overlay, src_dir)") < body.index("_ipc_overlay_dangling(overlay")


# ---- guards ---------------------------------------------------------------------------------------------------
def _src_of(name: str) -> str:
    src = (ROOT / "cli" / "amdx.py").read_text()
    i = src.index(f"\ndef {name}(")
    j = src.index("\ndef ", i + 1)
    return src[i:j]


def _code_only(src: str) -> str:
    """`src` without comments and string literals (docstrings and texts may name what the code never calls),
    whitespace removed."""
    import io
    import textwrap
    import tokenize
    drop = {tokenize.COMMENT, tokenize.STRING} | {getattr(tokenize, n) for n in ("FSTRING_MIDDLE",)
                                                  if hasattr(tokenize, n)}
    toks = tokenize.generate_tokens(io.StringIO(textwrap.dedent(src)).readline)
    return "".join(t.string for t in toks if t.type not in drop and t.type not in (
        tokenize.NEWLINE, tokenize.NL, tokenize.INDENT, tokenize.DEDENT))


def test_a_junction_is_removed_with_rmdir_only_never_recursively():
    src = (ROOT / "cli" / "amdx.py").read_text()
    block = _code_only(src[src.index("# --- #2319:"):src.index("\ndef _ipc_overlay_check(")])
    for bad in ("rmtree", "shutil", "os.remove(", "os.unlink(", "removedirs", "os.walk", "os.replace(",
                "subprocess", "os.system("):
        assert bad not in block, bad
    assert block.count("os.rmdir(") == 1 and _code_only(_src_of("_ipc_win_rmlink")).endswith(":os.rmdir(p)")
    # the one seam is called only from the checked removal, right after its junction check
    assert block.count("_ipc_win_rmlink(") == 2                                     # its def + one call
    rm = _code_only(_src_of("_ipc_win_rm_own_link"))
    assert rm.index("_ipc_win_junction_to(p,src)") < rm.index("_ipc_win_rmlink(p)")
    jt = _code_only(_src_of("_ipc_win_junction_to"))
    assert "_ipc_win_reparse_tag(p)==_IPC_MOUNT_POINT" in jt and "_ipc_win_same(_ipc_win_target(p),src)" in jt
    assert block.count("os.rename(") == 1 and _code_only(_src_of("_ipc_win_rename")).endswith(":os.rename(a,b)")
    for f in ("_ipc_win_rmlink_cmd", "_ipc_win_delete_cmd"):
        body = _src_of(f)
        assert "Delete('" in body and "$true" not in body and "Remove-Item" not in body and "Recurse" not in body


def test_the_real_rmlink_never_empties_a_folder(tmp_path):
    t = tmp_path / "target"
    (t / "a").mkdir(parents=True)
    (t / "a" / "f").write_text("keep")
    with pytest.raises(OSError):
        amdx._ipc_win_rmlink(str(t))                                     # a real folder with content: never emptied
    assert (t / "a" / "f").read_text() == "keep"


# ---- POSIX unaffected -----------------------------------------------------------------------------------------
_WIN_SEAMS = ("_ipc_win_list", "_ipc_win_elevated", "_ipc_win_mkjunction", "_ipc_win_rename", "_ipc_win_rmlink",
              "_ipc_win_link_acl", "_pf_win_elevated", "_ipc_win_take_owner", "_ipc_win_reparse_tag",
              "_ipc_win_relink_leftovers")


def test_posix_never_probes_or_relinks(monkeypatch, tmp_path):
    assert not amdx.pf_win()
    for f in _WIN_SEAMS:
        monkeypatch.setattr(amdx, f, lambda *a, _f=f, **k: pytest.fail(f"{_f} on POSIX"))
    o = tmp_path / "o"
    o.mkdir()
    amdx._ipc_win_projects_trust(str(o), str(tmp_path / "u"))           # a no-op


def test_posix_launch_unchanged(monkeypatch, tmp_path, short_tmp_dir):
    for f in _WIN_SEAMS:
        monkeypatch.setattr(amdx, f, lambda *a, _f=f, **k: pytest.fail(f"{_f} on POSIX"))
    state, user = tmp_path / "state", tmp_path / "user-claude"
    state.mkdir()
    (user / "projects").mkdir(parents=True)
    # short (unix socket paths cap at 107 bytes, tmp_path is too long), and removed again when the test ends
    run = short_tmp_dir
    run.chmod(0o700)
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: str(run))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(user))
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setattr(amdx, "_IPC_PRELAUNCH_SAID", [])
    del amdx._IPC_OVERLAY_SAID[:]
    o = pathlib.Path(amdx._ipc_overlay("alice", "I" + "A" * 43, "AAAAAAAA", "/w/proj")[0])
    assert os.readlink(o / "projects") == str(user / "projects") and amdx._IPC_OVERLAY_SAID == []


# ---- round 3: the leftovers' put-back, a foreign projects with leftovers, the said-list --------------------------
CRASH_NEW = "projects.a4sx-relink-77-00ff00ff.new"
CRASH_OLD = "projects.a4sx-relink-77-00ff00ff.old"


def _crashed(win):
    """A crash between moving the old link aside and the new one in: projects is missing, .old and .new are there."""
    o = win["o"]
    _mv(win, o / "projects", o / CRASH_OLD)
    _mk(win, o / CRASH_NEW, ident="crash-new")


def test_the_restored_line_is_kept_for_the_launchs_notices(win, monkeypatch, tmp_path, capsys):
    _crashed(win)
    assert _resume(win, monkeypatch, tmp_path)["sid"] == SID
    assert amdx._IPC_PRELAUNCH_SAID == [RESTORED, _removed(CRASH_OLD)]
    amdx._IPC_OVERLAY_SAID[:] = ["from an earlier launch"]
    amdx._ipc_overlay_said_reset()                                       # what _ipc_overlay does first
    assert amdx._IPC_OVERLAY_SAID == [RESTORED, _removed(CRASH_OLD)] and amdx._IPC_PRELAUNCH_SAID == []
    amdx._ipc_overlay_said_reset()                                       # handed on once, never twice
    assert amdx._IPC_OVERLAY_SAID == []
    assert "_ipc_overlay_said_reset()" in _src_of("_ipc_overlay")


@pytest.mark.parametrize("bad,why", [
    ("folder", "it is not a junction"),
    ("owner", "it is not owned by you"),
    ("elsewhere", "it points somewhere other than your own projects folder"),
])
def test_a_leftover_failing_the_checks_is_never_put_back(win, bad, why, tmp_path):
    o, u, st = win["o"], win["u"], win["st"]
    _rm(win, o / "projects")
    q = o / CRASH_NEW
    if bad == "folder":
        posix.mkdir(str(q))
    elif bad == "owner":
        _mk(win, q)
        st["owner"] = OTHER
    else:
        posix.mkdir(str(tmp_path / "elsewhere"))
        posix.symlink(str(tmp_path / "elsewhere"), str(q))
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    assert not os.path.lexists(o / "projects") and os.path.lexists(q) and st["renamed"] == []
    assert f"{q} is left over from an interrupted repair of the cell's projects link, and a4sx doesn't remove it by " \
           f"itself: {why}." in str(e.value)


def test_a_foreign_folder_at_projects_keeps_our_leftover_and_names_both(win):
    o, st = win["o"], win["st"]
    _crashed(win)
    posix.mkdir(win["p"])
    (o / "projects" / "theirs").write_text("x")
    for _ in range(2):                                                  # every next launch: the same, nothing touched
        with pytest.raises(amdx.IpcOverlayRefusal) as e:
            _check(win)
        assert (o / "projects" / "theirs").read_text() == "x"
        assert os.path.islink(o / CRASH_NEW) and os.path.islink(o / CRASH_OLD) and st["removed"] == []
    assert str(e.value) == (
        f"refusing to start «cell01»: a4sx's own link left from an interrupted repair is at {o / CRASH_NEW}, but a "
        f"folder that a4sx didn't make is at {win['p']}, so a4sx leaves both as they are. Move it aside in "
        f"PowerShell: Rename-Item -LiteralPath '{win['p']}' -NewName 'projects.a4sx-aside-20261121T101500Z' — that "
        "moves it aside and deletes nothing — and once it is moved, launch again: a4sx puts its own link back.")
    os.rename(win["p"], o / "projects.a4sx-aside-20261121T101500Z")      # as the command says
    _check(win)                                                          # then a4sx puts its own link back
    assert _ident(win) == "crash-new" and not os.path.lexists(o / CRASH_OLD)


def test_a_foreign_link_at_projects_with_our_leftover_gets_the_foreign_link_text(win, tmp_path):
    o, st = win["o"], win["st"]
    _crashed(win)
    posix.mkdir(str(tmp_path / "elsewhere"))
    posix.symlink(str(tmp_path / "elsewhere"), win["p"])
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _check(win)
    assert "is a link a4sx did not make" in str(e.value)
    assert os.path.islink(o / CRASH_NEW) and os.path.islink(o / CRASH_OLD) and st["removed"] == []


def test_a_failed_rename_back_still_resumes_the_same_session(win, monkeypatch, tmp_path, capsys):
    st = win["st"]
    _crashed(win)
    st["plan"] = {"in": [True], "back": [True]}                          # neither leftover can be renamed back
    r = _resume(win, monkeypatch, tmp_path)
    assert r is not None and r["sid"] == SID                             # read from your own projects folder
    err = capsys.readouterr().err
    assert "starting a new session" not in err and RESTORED not in err
    o = win["o"]
    assert os.path.islink(o / CRASH_NEW) and os.path.islink(o / CRASH_OLD) and st["removed"] == []   # kept
    _mk(win, o / "projects", ident="link-step")                          # the launch's link step makes a new one
    _check(win)                                                          # and its check removes the stale leftovers
    _intact(win, ident="link-step")
    assert amdx._IPC_OVERLAY_SAID == [PUTBACK_FAILED.format(err=DENIED), _removed(CRASH_NEW),
                                      _removed(CRASH_OLD)]   # never silent, said once
    assert capsys.readouterr().err.count(PUTBACK_FAILED.format(err=DENIED)) == 1
    _check(win)
    assert amdx._IPC_OVERLAY_SAID[0] == PUTBACK_FAILED.format(err=DENIED) and len(amdx._IPC_OVERLAY_SAID) == 3


PUTBACK_FAILED = ("a4sx couldn't put back the cell's projects link from an earlier repair ({err}), so it made a new "
                  "one; an administrator terminal checks it again the next time it starts the cell and repairs it if "
                  "Windows won't follow it there")


def _removed(name):
    return (f"removed {name}, a4sx's own link left in the cell's Claude config from an earlier repair of its projects "
            "link (only that link; your conversations are untouched)")


def _links_step(win):
    """The launch's own link step (_ipc_overlay_links), which makes a missing projects link and then runs the check."""
    amdx._ipc_overlay_links(str(win["o"]), str(win["u"]))


def test_a_normal_terminal_with_a_high_made_leftover_and_its_own_resume_flag(win, capsys):
    """An elevated `projects` renamed to .new, then a normal terminal launched with Claude
    Code's own --resume (no resume step): the link step's own leftover pass puts .new back, never silently a new one."""
    o = win["o"]
    _rm(win, o / "projects")
    _mk(win, o / "projects.a4sx-relink-1-deadbeef.new", ident="high")
    _links_step(win)
    _intact(win, ident="high")
    assert amdx._IPC_OVERLAY_SAID == [RESTORED]


def test_a_rename_back_denied_at_medium_says_why_once_the_new_link_is_made_and_resumes(win, monkeypatch, tmp_path,
                                                                                        capsys):
    """A link made elevated carries a High label: a normal terminal's rename of it is denied (winerror 5). The link
    step then makes a new link, a line says why, the stale leftover goes once projects is ours, and the session
    resumes."""
    o, st = win["o"], win["st"]
    _rm(win, o / "projects")
    _mk(win, o / "projects.a4sx-relink-1-deadbeef.new", ident="high")
    st["plan"] = {"in": [5, 5]}                                         # the resume step's try and the link step's
    r = _resume(win, monkeypatch, tmp_path)
    assert r is not None and r["sid"] == SID
    _links_step(win)
    assert os.readlink(o / "projects") == str(win["u"] / "projects") and _ident(win) is None   # made by the step
    assert sorted(os.listdir(o)) == ["projects"]                         # the leftover went once projects was ours
    text = PUTBACK_FAILED.format(err=DENIED)
    assert amdx._IPC_OVERLAY_SAID == [text, _removed("projects.a4sx-relink-1-deadbeef.new")]
    err = capsys.readouterr().err
    assert err.count(text) == 1 and "starting a new session" not in err


def test_a_leftover_a_normal_terminal_cant_remove_either_is_named_with_the_administrator_hint(win):
    o, st = win["o"], win["st"]
    _rm(win, o / "projects")
    q = o / "projects.a4sx-relink-1-deadbeef.new"
    _mk(win, q, ident="high")
    st["plan"] = {"in": [5], "rm": [True]}
    with pytest.raises(amdx.IpcOverlayRefusal) as e:
        _links_step(win)
    assert os.path.islink(q)                                             # kept, and named
    assert str(e.value) == (
        f"refusing to start «cell01»: {q} is left over from an interrupted repair of the cell's projects link, and "
        f"a4sx couldn't remove it: {DENIED}. Remove it in PowerShell, from an administrator terminal if a normal one "
        "is refused too (a link made there can be out of a normal terminal's reach): "
        f"{_del(q)} — that removes only that entry, never what a link points to — then launch again.")
    assert amdx._IPC_OVERLAY_SAID == [PUTBACK_FAILED.format(err=DENIED)]   # said before the refusal


def test_the_monkeypatch_fixture_survives_inode_reuse(win):
    """The fake marks a link made at Medium by path, never by inode: a new link where an old one was removed is the
    new one (#2319 round 3: the filesystem reused the inode and the fake took a High-made link for a Medium one)."""
    o = win["o"]
    for _ in range(5):
        _mk(win, o / "x.old", medium=True)
        _rm(win, o / "x.old")
        _mk(win, o / "x.new")
        assert amdx._ipc_win_list(str(o / "x.new")) is None
        _rm(win, o / "x.new")



# ---- A4SX_DEBUG: one line per decision about the projects link -------------------------------------------------
def _dbg(err: str) -> list:
    return [l for l in err.splitlines() if l.startswith(f"{amdx.PROG} debug: projects link: ")]


def test_debug_lines_name_every_decision(win, monkeypatch, tmp_path, capsys):
    o, p = win["o"], win["p"]
    monkeypatch.setenv("A4SX_DEBUG", "1")
    _check(win)                                                          # Medium-made, read at High: repaired
    d = _dbg(capsys.readouterr().err)
    assert d == [f"a4sx debug: projects link: {p}: no leftovers",
                 f"a4sx debug: projects link: {p}: untrusted (elevated)",
                 f"a4sx debug: projects link: {p}: untrusted-repair"]
    _check(win)
    assert _dbg(capsys.readouterr().err) == [f"a4sx debug: projects link: {p}: no leftovers",
                                             f"a4sx debug: projects link: {p}: probe-ok"]
    _crashed(win)                                                        # a crash leftover, then the link step
    _links_step(win)
    d = _dbg(capsys.readouterr().err)
    assert d[0] == f"a4sx debug: projects link: {p}: restore-rename ({CRASH_NEW})"
    assert f"a4sx debug: projects link: {p}: leftover-removed ({CRASH_OLD})" in d
    _rm(win, o / "projects")                                             # no link at all: the step makes one
    _links_step(win)
    d = _dbg(capsys.readouterr().err)
    assert f"a4sx debug: projects link: {p}: fresh-link-made" in d and d[-1].endswith(": probe-ok")
    _links_step(win)
    assert f"a4sx debug: projects link: {p}: link already in place" in _dbg(capsys.readouterr().err)
    win["st"]["tag"][p] = 0xA000000C
    _check(win)
    assert _dbg(capsys.readouterr().err) == [f"a4sx debug: projects link: {p}: no leftovers",
                                             f"a4sx debug: projects link: {p}: not-a-junction"]


def test_debug_lines_at_the_refusals(win, monkeypatch, capsys):
    o, p = win["o"], win["p"]
    monkeypatch.setenv("A4SX_DEBUG", "1")
    _trust_all(win)
    posix.mkdir(str(o / LEFT))                                           # not ours
    with pytest.raises(amdx.IpcOverlayRefusal):
        _check(win)
    assert f"a4sx debug: projects link: {p}: refused ({LEFT}: it is not a junction)" in _dbg(capsys.readouterr().err)
    os.rmdir(o / LEFT)
    _crashed(win)                                                        # ours, but a folder holds projects
    posix.mkdir(p)
    with pytest.raises(amdx.IpcOverlayRefusal):
        _check(win)
    assert (f"a4sx debug: projects link: {p}: refused (something a4sx didn't make holds it; {CRASH_NEW} kept)"
            in _dbg(capsys.readouterr().err))


def test_a_failed_resume_step_put_back_then_a_working_link_step_retry_says_only_restored(win, monkeypatch, tmp_path,
                                                                                         capsys):
    o, st = win["o"], win["st"]
    _rm(win, o / "projects")
    _mk(win, o / "projects.a4sx-relink-1-deadbeef.new", ident="high")
    st["plan"] = {"in": [32, False]}                                     # busy once, then it works
    assert _resume(win, monkeypatch, tmp_path)["sid"] == SID
    _links_step(win)
    _intact(win, ident="high")
    err = capsys.readouterr().err
    assert RESTORED in err and "couldn't put back" not in err
    assert amdx._IPC_OVERLAY_SAID == [RESTORED] and amdx._IPC_RELINK_PUTBACK_FAILED == []


def test_a_put_back_failure_is_dropped_when_your_projects_folder_is_gone_too(win, monkeypatch, capsys):
    o, u, st = win["o"], win["u"], win["st"]
    _rm(win, o / "projects")
    _mk(win, o / "projects.a4sx-relink-1-deadbeef.new", ident="high")
    st["plan"] = {"in": [5]}
    amdx._ipc_win_relink_leftovers(str(o), str(u / "projects"), "«cell01»")
    assert amdx._IPC_RELINK_PUTBACK_FAILED == [DENIED]
    os.rename(u / "projects", u / "projects.away")
    amdx._ipc_win_relink_leftovers(str(o), str(u / "projects"), "«cell01»")
    assert amdx._IPC_RELINK_PUTBACK_FAILED == [] and "couldn't put back" not in capsys.readouterr().err


def test_debug_lines_for_a_failed_put_back_and_the_resume_steps_skip(win, monkeypatch, tmp_path, capsys):
    import types
    o, p, st = win["o"], win["p"], win["st"]
    monkeypatch.setenv("A4SX_DEBUG", "yes")
    _crashed(win)
    st["plan"] = {"in": [5], "back": [5]}
    amdx._ipc_win_relink_leftovers(str(o), str(win["u"] / "projects"), "«cell01»")
    d = _dbg(capsys.readouterr().err)
    assert d == [f"a4sx debug: projects link: {p}: restore-failed ({CRASH_NEW}: {DENIED})",
                 f"a4sx debug: projects link: {p}: restore-failed ({CRASH_OLD}: {DENIED})",
                 f"a4sx debug: projects link: {p}: skipped ({CRASH_NEW} kept: projects is missing)",
                 f"a4sx debug: projects link: {p}: skipped ({CRASH_OLD} kept: projects is missing)"]
    a = types.SimpleNamespace(mesh_cell={"name": "cell01", "instance_id": "ci_1"}, new_session=False, session=None,
                              passthrough=["--resume", SID], harness=None)
    monkeypatch.setattr(amdx, "_cell_own_resume_check", lambda *a, **k: None)
    amdx._cell_resume_decide(a, "cell01", False)
    assert _dbg(capsys.readouterr().err) == [
        f"a4sx debug: projects link: {p}: skipped (resume step: Claude Code's own session flags)"]


def test_without_a4sx_debug_nothing_debug_is_printed(win, capsys):
    _crashed(win)
    _links_step(win)
    assert "debug" not in capsys.readouterr().err
