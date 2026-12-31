"""#2309 (u): `a4sx uninstall` lists what a4sx put on this computer, asks, stops the host and the cells first, and
removes only that: never Claude Code's ~/.claude, never through a link, never another VS Code setting or PATH entry.

Every test runs in a tmp home (HOME, XDG_*, LOCALAPPDATA, APPDATA monkeypatched), the machine-wide places (/run,
/tmp, /usr/local/bin) are replaced by tmp ones, and every removal is checked to stay inside the tmp dir."""
from __future__ import annotations

import argparse
from tests._builders import load_python_module
import json
import os
import pathlib
import re
import sys

import pytest

CLI_FILE = pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py"
amdx = load_python_module(CLI_FILE, "amdx_cli_uninstall_2309u", cache=False)

SH_LAUNCHER = '#!/usr/bin/env bash\nexec python3 "{d}/{n}.py" "$@"\n'
CMD_LAUNCHER = '@"C:\\Py\\python.exe" "C:\\Users\\me\\.agent-mdx\\cli\\a4sx.py" %*\r\n'
_REAL_RUNTIME_DIRS = amdx._uninstall_runtime_dirs
LOGOUTS: list = []   # the sign-outs a test asked for (cmd_logout is never the real one here)
GITBASH_LAUNCHER = "#!/bin/sh\nexec 'C:/Py/python.exe' 'C:/Users/me/.agent-mdx/cli/a4sx.py' \"$@\"\n"


def _all_paths(root: pathlib.Path) -> set:
    out = set()
    for cur, dirs, files in os.walk(root, followlinks=False):
        for n in dirs + files:
            out.add(os.path.join(cur, n))
    return out


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    for p in amdx.ENV_PREFIXES:
        for k in ("BIN_DIR", "CLI_DIR", "SESSION"):
            monkeypatch.delenv(p + k, raising=False)
    for k in ("LOCALAPPDATA", "APPDATA", "CLAUDE_CONFIG_DIR", "A4SX_HARNESS", amdx.MESH_SESSION_ENV):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("XDG_STATE_HOME", str(h / ".local" / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(h / ".config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(h / ".cache"))
    amdx._set_cfg_dir(str(h / ".config" / "a4sx"))
    monkeypatch.setattr(amdx, "NEW_CFG_DIR", str(h / ".config" / "a4sx"))
    monkeypatch.setattr(amdx, "OLD_CFG_DIR", str(h / ".config" / "agent-mdx"))
    monkeypatch.setattr(amdx, "_in_a4sx_harness", lambda: False)
    monkeypatch.setattr(amdx, "_uninstall_runtime_dirs", lambda: [str(tmp_path / "run" / "a4sx-mesh")])
    monkeypatch.setattr(amdx, "_uninstall_bin_dirs", lambda: [str(h / ".local" / "bin")])
    monkeypatch.setattr(amdx, "_uninstall_running", lambda: (None, []))
    monkeypatch.setattr(amdx, "UNINSTALL_LOCK_RECHECK_S", 0)
    del LOGOUTS[:]
    monkeypatch.setattr(amdx, "cmd_logout", lambda a: LOGOUTS.append(a) or 0)
    real_remove = amdx._uninstall_remove

    def guarded(t):   # never anything outside the tmp dir
        assert os.path.abspath(t["path"]).startswith(str(tmp_path) + os.sep), t
        return real_remove(t)
    monkeypatch.setattr(amdx, "_uninstall_remove", guarded)
    yield h
    amdx._set_cfg_dir(amdx._pick_cfg_dir(*amdx._cfg_dirs()))


def _posix_install(h: pathlib.Path) -> dict:
    """What install.sh and a few runs leave, plus a fake ~/.claude the overlay links into."""
    claude = h / ".claude"
    (claude / "projects").mkdir(parents=True)
    (claude / "settings.json").write_text("{\"mine\": 1}")
    (claude / "projects" / "conv.jsonl").write_text("talk")
    cfg = h / ".config" / "a4sx"
    (cfg / "mesh").mkdir(parents=True)
    (cfg / "session").write_text("tok")
    (cfg / "mesh" / "default-island").write_text("isl-abc")
    st = h / ".local" / "state" / "a4sx"
    ov = st / "harness" / "cell1" / "claude"
    ov.mkdir(parents=True)
    os.symlink(claude / "settings.json", ov / "settings.json")
    os.symlink(claude / "projects", ov / "projects")
    os.link(claude / "projects" / "conv.jsonl", ov / "hard.jsonl")
    (st / "agent-host").mkdir()
    (st / "agent-host" / "status.json").write_text("{}")
    cli = h / ".agent-mdx" / "cli"
    cli.mkdir(parents=True)
    (cli / "a4sx.py").write_text("print(1)\n")
    os.symlink("a4sx.py", cli / "amdx.py")
    b = h / ".local" / "bin"
    b.mkdir(parents=True)
    for n in ("a4sx", "amdx"):
        (b / n).write_text(SH_LAUNCHER.format(d=cli, n=n))
    (b / "other-tool").write_text("#!/bin/sh\necho mine\n")
    (b / "fake-a4sx").write_text("#!/bin/sh\necho not a launcher\n")
    comp = h / ".local" / "share" / "bash-completion" / "completions"
    comp.mkdir(parents=True)
    (comp / "a4sx").write_text("# a4sx bash completion (also completes the `amdx` alias).\n")
    (comp / "git").write_text("# git completion\n")
    (h / ".cache" / "a4sx").mkdir(parents=True)
    (h / ".cache" / "a4sx" / "ipc_proxy-x.py").write_text("x")
    (h / "project").mkdir()
    (h / "project" / "code.py").write_text("x")
    return {"cfg": cfg, "state": st, "cli": h / ".agent-mdx", "bin": b, "claude": claude}


def _run(argv, capsys):
    p = argparse.ArgumentParser()
    p.add_argument("--dry-run", dest="dry_run", action="store_true")
    p.add_argument("--yes", action="store_true")
    rc = amdx.cmd_uninstall(p.parse_args(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


# --- the list ---------------------------------------------------------------------------------------------------

def test_dry_run_lists_every_posix_target_and_removes_nothing(home, tmp_path, capsys):
    _posix_install(home)
    before = _all_paths(tmp_path)
    rc, out, _ = _run(["--dry-run"], capsys)
    assert rc == 0
    for p in ("~/.config/a4sx", "~/.local/state/a4sx", "~/.agent-mdx", "~/.local/bin/a4sx", "~/.local/bin/amdx",
              "~/.local/share/bash-completion/completions/a4sx", "~/.cache/a4sx"):
        assert f"\n  {p}\n" in out, p
    assert "your a4sx settings and sign-in" in out and "the a4sx program" in out
    listed = re.findall(r"^  (\S[^\n]*)$", out, re.M)
    assert len(listed) == 7, listed
    for p in ("other-tool", "fake-a4sx", "completions/git", ".claude", "project"):
        assert not any(x.endswith(p) for x in listed), p
    assert amdx.UNINSTALL_TEXT_KEEPS in out and amdx.UNINSTALL_TEXT_DRY in out
    assert _all_paths(tmp_path) == before


def test_nothing_installed_says_so(home, capsys):
    rc, out, _ = _run(["--dry-run"], capsys)
    assert rc == 0 and out.strip() == amdx.UNINSTALL_TEXT_NOTHING


@pytest.fixture
def winhome(home, tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    lad = tmp_path / "lad"
    lad.mkdir()
    monkeypatch.setenv("LOCALAPPDATA", str(lad))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: None)
    monkeypatch.setattr(amdx, "_vscode_found", lambda: [])
    state = {"path": None, "writes": [], "broadcasts": 0}
    monkeypatch.setattr(amdx, "_uninstall_win_path_read", lambda: state["path"])
    monkeypatch.setattr(amdx, "_uninstall_win_mine", lambda p: True)   # the Win32 owner check, faked
    monkeypatch.setattr(amdx, "_uninstall_win_path_write", lambda v, t: state["writes"].append((v, t)))

    def bc():
        state["broadcasts"] += 1
    monkeypatch.setattr(amdx, "_uninstall_win_broadcast", bc)
    (lad / "a4sx" / "harness").mkdir(parents=True)
    (lad / "a4sx-run").mkdir()
    store = lad / "Packages" / "PythonSoftwareFoundation.Python.3.12_qbz5n2kfra8p0" / "LocalCache" / "Local" / "a4sx"
    store.mkdir(parents=True)
    b = lad / "Programs" / "a4sx"
    b.mkdir(parents=True)
    (b / "a4sx.cmd").write_text(CMD_LAUNCHER)
    (b / "amdx.cmd").write_text(CMD_LAUNCHER)
    (b / "a4sx").write_text(GITBASH_LAUNCHER)
    (home / ".agent-mdx" / "cli").mkdir(parents=True)
    (home / ".agent-mdx" / "cli" / "a4sx.py").write_text("x")
    (home / ".config" / "a4sx").mkdir(parents=True)
    (home / ".claude").mkdir()
    (home / ".claude" / "keep").write_text("k")
    state["path"] = (f"C:\\Windows;%LOCALAPPDATA%\\Programs\\a4sx;C:\\Tools", 2)   # REG_EXPAND_SZ
    state.update(lad=lad, bin=b, store=store)
    return state


def test_dry_run_lists_the_windows_targets_and_the_path_entry(winhome, home, capsys):
    before = _all_paths(home.parent)
    rc, out, _ = _run(["--dry-run"], capsys)
    assert rc == 0
    lad = winhome["lad"]
    for p in (lad / "a4sx", lad / "a4sx-run", winhome["store"], winhome["bin"] / "a4sx.cmd",
              winhome["bin"] / "amdx.cmd", winhome["bin"] / "a4sx", winhome["bin"]):
        assert f"\n  {p}" in out, p
    assert "\n  ~/.agent-mdx\n" in out and "\n  ~/.config/a4sx\n" in out
    assert f"  {winhome['bin']} in your user PATH" in out
    assert "Microsoft Store Python" in out
    assert winhome["writes"] == [] and _all_paths(home.parent) == before


def test_windows_yes_removes_all_but_the_running_launchers_and_prints_the_finish(winhome, home, capsys):
    rc, out, err = _run(["--yes"], capsys)
    assert rc == 0, err
    lad, b = winhome["lad"], winhome["bin"]
    for gone in (lad / "a4sx", lad / "a4sx-run", winhome["store"], home / ".agent-mdx", home / ".config" / "a4sx",
                 b / "a4sx"):
        assert not os.path.lexists(gone), gone
    assert (b / "a4sx.cmd").is_file() and (b / "amdx.cmd").is_file()   # running: finished by hand
    assert (home / ".claude" / "keep").read_text() == "k"
    assert winhome["writes"] == [("C:\\Windows;C:\\Tools", 2)] and winhome["broadcasts"] == 1
    finish = out.split("run this in PowerShell:\n  ", 1)[1].splitlines()[0]
    assert finish == (f"Remove-Item -LiteralPath '{b / 'a4sx.cmd'}', '{b / 'amdx.cmd'}'; "
                      f"Remove-Item -LiteralPath '{b}'")
    assert "Your account, library and meshes stay on the server" in out


def test_windows_bin_dir_of_your_own_choice_keeps_the_folder(winhome, home, monkeypatch, capsys):
    monkeypatch.setenv("A4SX_BIN_DIR", str(winhome["bin"]))
    (winhome["bin"] / "yours.exe").write_text("y")
    rc, out, _ = _run(["--yes"], capsys)
    assert rc == 0
    assert (winhome["bin"] / "yours.exe").read_text() == "y"
    finish = out.split("run this in PowerShell:\n  ", 1)[1].splitlines()[0]
    assert finish.count("Remove-Item") == 1 and "yours.exe" not in finish
    assert winhome["writes"] == [] and winhome["broadcasts"] == 0   # #2392 review: a folder you chose keeps PATH
    assert amdx.UNINSTALL_TEXT_PATH_KEPT.format(bin=winhome["bin"]) in out
    assert "in your user PATH\n      so new terminals" not in out


def test_windows_junction_inside_a_tree_is_removed_itself_never_walked(winhome, home, tmp_path, monkeypatch):
    """The reparse attribute (FILE_ATTRIBUTE_REPARSE_POINT 0x400) on lstat: the junction goes as a link (rmdir of
    the link), what it points at is never walked; a junction at a target's top is refused."""
    import types
    state = winhome["lad"] / "a4sx"
    junc = state / "harness" / "junc"
    junc.mkdir(parents=True)
    (junc / "users-file").write_text("u")
    (state / "harness" / "plain.txt").write_text("p")
    real_lstat = os.lstat

    def fake_lstat(p, *a, **k):
        st = real_lstat(p, *a, **k)
        if os.path.abspath(str(p)) == str(junc):
            return types.SimpleNamespace(**{f: getattr(st, f) for f in dir(st) if f.startswith("st_")},
                                         st_file_attributes=0x410)   # DIRECTORY | REPARSE_POINT
        return st
    monkeypatch.setattr(amdx.os, "lstat", fake_lstat)
    unlinked = []

    def unlink_link(p):   # the real one: os.rmdir on the junction itself; here the "target" goes out of the tree
        unlinked.append(p)
        os.rename(p, tmp_path / "junction-target")
    monkeypatch.setattr(amdx, "_ipc_unlink_link", unlink_link)
    assert amdx._uninstall_kind(str(junc)) == "link"
    top = amdx._uninstall_remove({"path": str(junc), "kind": "dir", "last": False})
    assert top and "didn't follow it" in top[0][1] and "[System.IO.Directory]::Delete(" in top[0][1]
    assert unlinked == []
    fails = amdx._uninstall_remove({"path": str(state), "kind": "dir", "last": False, "keep": True})
    assert fails == [] and unlinked == [str(junc)] and not state.exists()
    assert (tmp_path / "junction-target" / "users-file").read_text() == "u"


def test_a_folder_you_chose_for_the_program_loses_only_the_installers_files(home, monkeypatch, capsys):
    t = _posix_install(home)
    mine = home / "bin"
    mine.mkdir()
    (mine / "a4sx.py").write_text("print(1)\n")
    os.symlink("a4sx.py", mine / "amdx.py")
    (mine / "ipc_proxy.py").write_text("x")
    (mine / "a4sx.bash").write_text("x")
    (mine / "mytool").write_text("mine")
    os.symlink("mytool", mine / "my-alias.py")
    monkeypatch.setenv("A4SX_CLI_DIR", str(mine))
    rc, out, err = _run(["--yes"], capsys)
    assert rc == 0, err
    assert sorted(os.listdir(mine)) == ["my-alias.py", "mytool"]
    assert amdx.UNINSTALL_TEXT_KEPT_DIR.format(path="~/bin") in out
    assert not t["cli"].exists()   # the default ~/.agent-mdx goes too: it is the installers' own


def test_a_folder_you_chose_for_the_program_goes_when_only_a4sx_was_in_it(home, monkeypatch, capsys):
    mine = home / "tools" / "a4sx"
    mine.mkdir(parents=True)
    (mine / "a4sx.py").write_text("x")
    (mine / "a4sx.py.part").write_text("x")
    monkeypatch.setenv("A4SX_CLI_DIR", str(mine))
    rc, out, _ = _run(["--yes"], capsys)
    assert rc == 0 and not mine.exists() and (home / "tools").is_dir()


def test_the_cells_own_conversations_are_kept_and_named(home, tmp_path, capsys):
    _posix_install(home)
    ov = home / ".local" / "state" / "a4sx" / "harness" / "cell2" / "claude"
    (ov / "projects" / "-home-me-site").mkdir(parents=True)
    (ov / "projects" / "-home-me-site" / "a.jsonl").write_text("one")
    (ov / "projects" / "-home-me-site" / "b.jsonl").write_text("two")
    (ov / "CLAUDE.md.a4sx-aside-20261101T000000Z").write_text("my old notes")
    (ov / ".credentials.json").write_text("{}")
    (ov / "todos").mkdir()
    rc, out, _ = _run(["--dry-run"], capsys)
    assert "      keeps ~/.local/state/a4sx/harness/cell2/claude/projects: 2 Claude Code conversations of the cell " \
           "«cell2»" in out
    assert "      keeps ~/.local/state/a4sx/harness/cell2/claude/CLAUDE.md.a4sx-aside-20261101T000000Z: 0 Claude " \
           "Code conversations of the cell «cell2»" in out
    assert "harness/cell1/claude/projects" not in out   # a link to your ~/.claude/projects: not a cell's own
    rc, out, err = _run(["--yes"], capsys)
    assert rc == 0, err
    assert (ov / "projects" / "-home-me-site" / "a.jsonl").read_text() == "one"
    assert (ov / "CLAUDE.md.a4sx-aside-20261101T000000Z").read_text() == "my old notes"
    assert sorted(os.listdir(ov)) == ["CLAUDE.md.a4sx-aside-20261101T000000Z", "projects"]
    assert sorted(os.listdir(home / ".local" / "state" / "a4sx")) == ["harness"]
    assert "Kept the cells' own Claude Code conversations (2 in all)" in out
    cell2 = home / ".local" / "state" / "a4sx" / "harness" / "cell2" / "claude"
    hint = out.split("If you install a4sx again", 1)[1].splitlines()[1]
    assert re.fullmatch(rf"  mv -n -T -- {re.escape(str(cell2))} {re.escape(str(home))}/a4sx-kept-cell2-\d{{8}}T\d{{6}}Z",
                        hint), hint
    assert (home / ".claude" / "projects" / "conv.jsonl").read_text() == "talk"


def test_the_walk_never_goes_into_another_mount(home, tmp_path):
    top = home / ".local" / "state" / "a4sx"
    (top / "mnt" / "inside").mkdir(parents=True)
    (top / "mnt" / "inside" / "f").write_text("on the other drive")
    (top / "here.txt").write_text("x")
    d = amdx._ProjDir.open(str(top))
    fails = []
    real = d.lstat

    def lstat(name):   # "mnt" reports another st_dev, as a bind or FUSE mount does
        st = real(name)
        if name == "mnt":
            import types
            return types.SimpleNamespace(**{**{f: getattr(st, f) for f in dir(st) if f.startswith("st_")},
                                            "st_dev": st.st_dev + 1})
        return st
    d.lstat = lstat
    try:
        kept = amdx._uninstall_rm_in(d, fails, 0, os.lstat(top).st_dev)
    finally:
        d.close()
    assert kept and not (top / "here.txt").exists()
    assert (top / "mnt" / "inside" / "f").read_text() == "on the other drive"
    assert fails == [(str(top / "mnt"), amdx.UNINSTALL_TEXT_LEFT_MOUNT.format(prog="a4sx"), False)]


@pytest.mark.skipif(not hasattr(os, "getuid") or os.getuid() != 0, reason="needs root to give a folder away")
def test_a_target_of_another_account_is_left_alone(home, tmp_path, monkeypatch, capsys):
    squat = tmp_path / "run" / "a4sx-mesh"
    squat.mkdir(parents=True)
    (squat / "theirs").write_text("t")
    os.chown(squat, 4242, 4242)
    rc, out, err = _run(["--yes"], capsys)
    assert f"  {squat} (another account's: left alone)" in out
    assert rc == 1 and amdx.UNINSTALL_TEXT_LEFT_FOREIGN in err
    assert (squat / "theirs").read_text() == "t"


def test_dry_run_never_copies_the_old_config_over(home, monkeypatch, capsys):
    old = home / ".config" / "agent-mdx"
    old.mkdir(parents=True)
    (old / "session").write_text("tok")
    monkeypatch.setattr(sys, "argv", ["a4sx", "uninstall", "--dry-run"])
    assert amdx.main() == 0
    out = capsys.readouterr().out
    assert "~/.config/agent-mdx" in out
    assert not (home / ".config" / "a4sx").exists()
    assert not any(n.startswith("a4sx.migrating-") for n in os.listdir(home / ".config"))


def test_a_left_over_settings_copy_and_the_runtime_folders_are_found(home, monkeypatch, capsys):
    (home / ".config" / "a4sx.migrating-4242").mkdir(parents=True)
    rc, out, _ = _run(["--dry-run"], capsys)
    assert "  ~/.config/a4sx.migrating-4242\n      an unfinished copy of your a4sx settings" in out
    monkeypatch.setattr(amdx, "_uninstall_runtime_dirs", _REAL_RUNTIME_DIRS)
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/4242")
    got = amdx._uninstall_runtime_dirs()
    for want in ("/run/user/4242/a4sx", "/run/user/4242/a4sx-mesh", f"/tmp/a4sx-h-{os.getuid()}",
                 f"/tmp/a4sx-mesh-{os.getuid()}"):
        assert want in got


def test_stored_cells_are_said_to_lose_their_identity(home, monkeypatch, capsys):
    _posix_install(home)
    monkeypatch.setattr(amdx, "_uninstall_cell_names", lambda: ["reviewer"])
    rc, out, _ = _run(["--dry-run"], capsys)
    assert amdx.UNINSTALL_TEXT_CELL_IDENTITY.format(names="«reviewer»", prog="a4sx") in out


def test_vscode_settings_made_private_on_windows_is_said(home, monkeypatch):
    user = home / ".config" / "Code" / "User"
    user.mkdir(parents=True)
    (user / "settings.json").write_text(SETTINGS)
    monkeypatch.setattr(amdx, "_vscode_write", lambda *a, **k: ["BUILTIN\\Users"])
    got = amdx._uninstall_vscode(dry=False)
    assert got[0][3] == 1 and got[0][4] == amdx.UNINSTALL_TEXT_VSCODE_PRIVATE.format(
        editor="VS Code", path="~/.config/Code/User/settings.json", who="BUILTIN\\Users")


# --- the question -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("answer", ["", "n", "no", "maybe", EOFError])
def test_no_or_empty_answer_removes_nothing(home, tmp_path, monkeypatch, capsys, answer):
    _posix_install(home)
    before = _all_paths(tmp_path)
    monkeypatch.setattr(amdx, "_uninstall_can_ask", lambda: True)
    asked = []

    def fake_input(prompt):
        asked.append(prompt)
        if answer is EOFError:
            raise EOFError
        return answer
    monkeypatch.setattr("builtins.input", fake_input)
    rc, out, _ = _run([], capsys)
    assert rc == 0 and asked == [amdx.UNINSTALL_ASK]   # declining isn't an error
    assert out.rstrip().endswith(amdx.UNINSTALL_TEXT_DECLINED)
    assert _all_paths(tmp_path) == before and LOGOUTS == []


def test_without_a_terminal_and_without_yes_it_refuses(home, tmp_path, monkeypatch, capsys):
    _posix_install(home)
    before = _all_paths(tmp_path)
    monkeypatch.setattr(amdx, "_uninstall_can_ask", lambda: False)
    rc, _, err = _run([], capsys)
    assert rc == 1 and "add --yes" in err and "Nothing was removed." in err
    assert _all_paths(tmp_path) == before


def test_yes_answer_asks_to_sign_out_default_yes(home, monkeypatch, capsys):
    _posix_install(home)
    monkeypatch.setattr(amdx, "_uninstall_can_ask", lambda: True)
    answers = iter(["y", ""])
    monkeypatch.setattr("builtins.input", lambda p: next(answers))
    rc, _, _ = _run([], capsys)
    assert rc == 0 and len(LOGOUTS) == 1 and LOGOUTS[0].all is True
    assert not (home / ".config" / "a4sx").exists()


def test_declined_sign_out_still_removes_and_says_the_sign_in_stays(home, monkeypatch, capsys):
    _posix_install(home)
    monkeypatch.setattr(amdx, "_uninstall_can_ask", lambda: True)
    answers = iter(["yes", "n"])
    monkeypatch.setattr("builtins.input", lambda p: next(answers))
    rc, out, _ = _run([], capsys)
    assert rc == 0 and LOGOUTS == [] and amdx.UNINSTALL_TEXT_SIGNOUT_SKIPPED.format(domain=amdx.PUBLIC_DOMAIN) in out


def test_a_failed_sign_out_says_so_and_goes_on(home, monkeypatch, capsys):
    _posix_install(home)
    monkeypatch.setattr(amdx, "cmd_logout", lambda a: (_ for _ in ()).throw(OSError("network is down")))
    rc, _, err = _run(["--yes"], capsys)
    assert rc == 0 and "couldn't sign out (network is down)" in err and "Going on." in err
    assert not (home / ".config" / "a4sx").exists()


# --- what goes, and what stays ----------------------------------------------------------------------------------

def test_yes_removes_exactly_the_listed_targets_and_never_claude(home, tmp_path, capsys):
    t = _posix_install(home)
    listed = [x["path"] for x in amdx._uninstall_targets()]
    before = _all_paths(tmp_path)
    rc, out, err = _run(["--yes"], capsys)
    assert rc == 0, err
    expect = {p for p in before if not any(p == x or p.startswith(x + os.sep) for x in listed)}
    assert _all_paths(tmp_path) == expect
    assert (t["claude"] / "settings.json").read_text() == "{\"mine\": 1}"
    assert (t["claude"] / "projects" / "conv.jsonl").read_text() == "talk"   # the hard link lost only a4sx's name
    assert os.stat(t["claude"] / "projects" / "conv.jsonl").st_nlink == 1
    assert (t["bin"] / "other-tool").exists() and (t["bin"] / "fake-a4sx").exists()
    assert (home / "project" / "code.py").exists()
    assert len(LOGOUTS) == 1   # --yes signs out first


def test_a_linked_target_is_left_alone_and_never_followed(home, tmp_path, capsys):
    _posix_install(home)
    elsewhere = tmp_path / "dotfiles" / "a4sx-config"
    elsewhere.mkdir(parents=True)
    (elsewhere / "precious").write_text("p")
    cfg = home / ".config" / "a4sx"
    for n in ("session", "mesh/default-island"):
        os.unlink(cfg / n)
    os.rmdir(cfg / "mesh")
    os.rmdir(cfg)
    os.symlink(elsewhere, cfg)
    rc, out, err = _run(["--yes"], capsys)
    assert "~/.config/a4sx (a link: left alone)" in out
    assert rc == 1 and amdx.UNINSTALL_TEXT_LEFT_LINK.format(cmd="rm -- " + str(cfg)) in err
    assert amdx.UNINSTALL_TEXT_FAILED_FIX.format(prog="a4sx") not in err   # a retry can't help: the fix is given
    assert os.path.islink(cfg) and (elsewhere / "precious").read_text() == "p"
    assert not (home / ".local" / "state" / "a4sx").exists()   # the rest still went


def test_a_link_inside_a_tree_is_unlinked_not_followed(home, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "f").write_text("o")
    d = home / ".local" / "state" / "a4sx" / "deep"
    d.mkdir(parents=True)
    os.symlink(outside, d / "dirlink")
    os.symlink(outside / "f", d / "filelink")
    fails = amdx._uninstall_remove({"path": str(home / ".local" / "state" / "a4sx"), "kind": "dir", "last": False})
    assert fails == [] and not (home / ".local" / "state" / "a4sx").exists()
    assert (outside / "f").read_text() == "o"


def test_claude_folder_itself_is_never_removed(home):
    (home / ".claude").mkdir()
    for p in (home / ".claude", home, home / ".claude" / "x", home.parent):
        assert amdx._uninstall_forbidden(str(p)), p
    assert not amdx._uninstall_forbidden(str(home / ".config" / "a4sx"))
    fails = amdx._uninstall_remove({"path": str(home / ".claude"), "kind": "dir", "last": False})
    assert fails == [(str(home / ".claude"), amdx.UNINSTALL_TEXT_LEFT_CLAUDE.format(prog="a4sx"), False)]
    assert (home / ".claude").is_dir() and "unset it" in fails[0][1]


def test_launchers_are_recognised_by_content_only(tmp_path):
    for body, ok in ((SH_LAUNCHER.format(d="/h/.agent-mdx/cli", n="a4sx"), True), (CMD_LAUNCHER, True),
                     (GITBASH_LAUNCHER, True), ("#!/bin/sh\nexec something-else\n", False), ("", False)):
        p = tmp_path / "l"
        p.write_text(body)
        assert amdx._uninstall_is_launcher(str(p)) is ok, body


# --- VS Code ----------------------------------------------------------------------------------------------------

SETTINGS = """{
  // my settings
  "editor.fontSize": 14,
  "chat.remoteAgentHostsEnabled": false,
  "chat.remoteAgentHosts": [
    { "address": "ws://10.0.0.5:9000", "name": "team box" },
    { "address": "ws://127.0.0.1:8765", "name": "a4sx cells", "connectionToken": "secret" },
    { "address": "ws://127.0.0.1:7000", "name": "my own local host" }
  ],
  "files.autoSave": "on"
}
"""


def test_vscode_keeps_every_foreign_entry_and_setting(home, monkeypatch, capsys):
    _posix_install(home)
    user = home / ".config" / "Code" / "User"
    user.mkdir(parents=True)
    (user / "settings.json").write_text(SETTINGS)
    rc, out, err = _run(["--yes"], capsys)
    assert rc == 0, err
    text = (user / "settings.json").read_text()
    root = amdx._jsonc_parse(text).v
    assert root["chat.remoteAgentHosts"] == [{"address": "ws://10.0.0.5:9000", "name": "team box"},
                                             {"address": "ws://127.0.0.1:7000", "name": "my own local host"}]
    assert root["chat.remoteAgentHostsEnabled"] is False and root["editor.fontSize"] == 14
    assert root["files.autoSave"] == "on" and "// my settings" in text and "secret" not in text
    assert "VS Code: removed the \"a4sx cells\" entry" in out


@pytest.mark.parametrize("hosts,left", [
    ('[{"address": "ws://127.0.0.1:8765", "name": "a4sx cells"}]', []),
    ('[{"address": "ws://localhost:8765", "name": "a4sx cells"}, {"address": "ws://x:1", "name": "x"}]',
     [{"address": "ws://x:1", "name": "x"}]),
    ('[{"address": "ws://x:1", "name": "x"}, {"address": "ws://127.0.0.1:1", "name": "a4sx cells"},\n'
     ' {"address": "ws://127.0.0.1:2", "name": "a4sx cells"},]', [{"address": "ws://x:1", "name": "x"}]),
    ('[{"address": "ws://remote:8765", "name": "a4sx cells"}]', [{"address": "ws://remote:8765", "name": "a4sx cells"}]),
])
def test_vscode_plan_remove_takes_out_only_a4sx_loopback_entries(hosts, left):
    text = '{"a": 1, "chat.remoteAgentHosts": ' + hosts + '}'
    new, n, _flag, _hg = amdx._vscode_plan_remove(text)
    got = amdx._jsonc_parse(new).v
    assert got["chat.remoteAgentHosts"] == left and got["a"] == 1
    assert n == len(amdx._jsonc_parse(text).v["chat.remoteAgentHosts"]) - len(left)


def test_vscode_settings_through_a_link_are_left_alone(home, tmp_path, capsys):
    _posix_install(home)
    real = tmp_path / "dot" / "User"
    real.mkdir(parents=True)
    (real / "settings.json").write_text(SETTINGS)
    (home / ".config" / "Code").mkdir(parents=True)
    os.symlink(real, home / ".config" / "Code" / "User")
    rc, _, err = _run(["--yes"], capsys)
    assert rc == 0 and "couldn't check" in err and "by hand" in err   # a note, never a failure
    assert (real / "settings.json").read_text() == SETTINGS


# --- the Windows PATH -------------------------------------------------------------------------------------------

def test_path_edit_removes_only_the_exact_entry(monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", "C:\\Users\\me\\AppData\\Local")
    b = "C:\\Users\\me\\AppData\\Local\\Programs\\a4sx"
    raw = ("C:\\Windows;%LOCALAPPDATA%\\Programs\\a4sx;C:\\Users\\me\\AppData\\Local\\Programs\\a4sx-old;"
           "c:\\users\\me\\appdata\\local\\programs\\A4SX\\;%USERPROFILE%\\bin;")
    assert amdx._uninstall_path_without(raw, b) == ("C:\\Windows;C:\\Users\\me\\AppData\\Local\\Programs\\a4sx-old;"
                                                    "%USERPROFILE%\\bin;")
    assert amdx._uninstall_path_without("C:\\Windows;C:\\Tools", b) is None


def test_path_is_read_again_right_before_the_write(winhome, home, capsys, monkeypatch):
    reads = iter([("A;%LOCALAPPDATA%\\Programs\\a4sx", 2), ("A;B-added-meanwhile;%LOCALAPPDATA%\\Programs\\a4sx", 2)])
    monkeypatch.setattr(amdx, "_uninstall_win_path_read", lambda: next(reads))
    rc, _, err = _run(["--yes"], capsys)
    assert rc == 0, err
    assert winhome["writes"] == [("A;B-added-meanwhile", 2)]


# --- what runs first --------------------------------------------------------------------------------------------

def test_a_cell_that_cannot_be_stopped_blocks_all_removal(home, tmp_path, monkeypatch, capsys):
    _posix_install(home)
    row = {"instance_id": "ins_" + "a" * 26, "name": "reviewer", "proxy_pid": 42, "launcher_pid": None,
           "launcher_start": None, "harness_pid": None, "why": "it runs as another user"}
    monkeypatch.setattr(amdx, "_uninstall_running", lambda: (None, [row]))
    before = _all_paths(tmp_path)
    rc, out, err = _run(["--yes"], capsys)
    assert "the cell «reviewer»" in out
    assert rc == 1 and "the cell «reviewer» still runs here (it runs as another user)" in err
    assert "Nothing was removed." in err
    assert _all_paths(tmp_path) == before and LOGOUTS == []


def test_a_cell_stop_that_fails_blocks_all_removal(home, tmp_path, monkeypatch, capsys):
    _posix_install(home)
    row = {"instance_id": "ins_" + "b" * 26, "name": "w", "proxy_pid": 42, "launcher_pid": 41,
           "launcher_start": "1", "harness_pid": None, "why": None}
    monkeypatch.setattr(amdx, "_uninstall_running", lambda: (None, [row]))
    stopped = []

    def stop(c, t, win):
        stopped.append(c["name"])
        raise SystemExit("a4sx: could not signal the launch of «w»")
    monkeypatch.setattr(amdx, "_mesh_cell_stop_signal", stop)
    before = _all_paths(tmp_path)
    rc, _, err = _run(["--yes"], capsys)
    assert rc == 1 and stopped == ["w"] and "didn't stop when asked" in err
    assert _all_paths(tmp_path) == before


def test_a_host_that_does_not_stop_blocks_all_removal(home, tmp_path, monkeypatch, capsys):
    _posix_install(home)
    monkeypatch.setattr(amdx, "_uninstall_running", lambda: ({"pid": 77}, []))
    monkeypatch.setattr(amdx, "cmd_agent_host_stop", lambda a: (_ for _ in ()).throw(SystemExit("a4sx: slow")))
    before = _all_paths(tmp_path)
    rc, out, err = _run(["--yes"], capsys)
    assert "the agent host (pid 77)" in out
    assert rc == 1 and "the agent host (pid 77) didn't stop" in err
    assert _all_paths(tmp_path) == before


def test_host_and_cells_stop_before_anything_is_removed(home, monkeypatch, capsys):
    _posix_install(home)
    order = []
    row = {"instance_id": "ins_" + "c" * 26, "name": "w", "proxy_pid": 42, "launcher_pid": 41,
           "launcher_start": "1", "harness_pid": None, "why": None}
    calls = iter([({"pid": 77}, [row]), (None, [row])])
    monkeypatch.setattr(amdx, "_uninstall_running", lambda: next(calls))
    monkeypatch.setattr(amdx, "cmd_agent_host_stop", lambda a: order.append("host") or 0)
    monkeypatch.setattr(amdx, "_mesh_cell_stop_signal", lambda c, t, w: order.append("cell") or 0)
    real = amdx._uninstall_remove

    def rm(t):
        order.append("rm")
        return real(t)
    monkeypatch.setattr(amdx, "_uninstall_remove", rm)
    rc, _, err = _run(["--yes"], capsys)
    assert rc == 0, err
    assert order[:2] == ["host", "cell"] and set(order[2:]) == {"rm"}


def _launch_record(home, pid, cwd="/home/me/projects/site", name="dev", island="isl-abc"):
    d = home / ".local" / "state" / "a4sx" / "agents" / name / "state"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"launch-{island}.lock").write_text("")
    (d / f"launch-{island}.json").write_text(json.dumps({"v": 1, "pid": pid, "started": 1, "cwd": cwd}))
    return d / f"launch-{island}.lock"


@pytest.fixture
def held():
    """Hold a launch lock as a running launch does (its own open file description)."""
    import fcntl
    fds = []

    def hold(path):
        fd = os.open(path, os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        fds.append(fd)
    yield hold
    for fd in fds:
        os.close(fd)


def test_a_running_plain_launch_blocks_all_removal_and_is_never_stopped(home, tmp_path, monkeypatch, capsys, held):
    _posix_install(home)
    held(_launch_record(home, os.getpid()))
    sent = []
    monkeypatch.setattr(amdx, "_mesh_cell_stop_signal", lambda *x: sent.append(x) or 0)
    monkeypatch.setattr(amdx, "_mesh_signal_one", lambda *x: sent.append(x))
    before = _all_paths(tmp_path)
    rc, out, err = _run(["--yes"], capsys)
    assert rc == 1 and sent == [] and LOGOUTS == []
    assert err.strip() == "a4sx: " + amdx.UNINSTALL_TEXT_LAUNCH_RUNS.format(
        prog="a4sx", pid=os.getpid(), folder="/home/me/projects/site")
    assert "an a4sx launch still runs here (pid %d, in /home/me/projects/site)" % os.getpid() in err
    assert "Quit it first (/exit in its Claude Code session), then run `a4sx uninstall` again." in err
    assert _all_paths(tmp_path) == before


def test_the_dry_run_lists_a_running_launch(home, capsys, held):
    _posix_install(home)
    held(_launch_record(home, os.getpid(), cwd=str(home / "project")))
    rc, out, _ = _run(["--dry-run"], capsys)
    assert rc == 0
    stops = out.split(amdx.UNINSTALL_TEXT_STOPS + "\n", 1)[1].split("\n", 1)[0]
    assert stops == f"  an a4sx launch (pid {os.getpid()}, in ~/project): still running, quit it first"


def test_a_stale_launch_record_of_a_dead_launch_does_not_block(home, capsys):
    _posix_install(home)
    _launch_record(home, 999999)   # the crashed launch's record: nobody holds its lock
    rc, out, err = _run(["--yes"], capsys)
    assert rc == 0, err
    assert amdx.UNINSTALL_TEXT_STOPS not in out and not (home / ".local" / "state" / "a4sx").exists()


def test_a_cells_own_launch_lock_is_left_to_the_cell_stop(home, monkeypatch, capsys, held):
    _posix_install(home)
    held(_launch_record(home, os.getpid(), name="cell01"))
    row = {"instance_id": "ins_" + "d" * 26, "name": "cell01", "proxy_pid": 42, "launcher_pid": os.getpid(),
           "launcher_start": "1", "harness_pid": None, "why": None}
    assert amdx._uninstall_plain_launches([row]) == []
    assert [r["pid"] for r in amdx._uninstall_plain_launches([])] == [os.getpid()]


def test_the_launch_record_names_its_folder(home, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    pre = {"name": "dev", "island": "isl-abc", "mesh": None}
    amdx._ipc_launch_lock(pre)
    try:
        info = json.loads(pathlib.Path(amdx._ipc_launch_lock_paths("dev", "isl-abc")[1]).read_text())
        assert info["pid"] == os.getpid() and info["cwd"] == str(tmp_path)
    finally:
        amdx._ipc_launch_unlock("dev", "isl-abc")


def test_refused_inside_an_a4sx_session(home, tmp_path, monkeypatch, capsys):
    _posix_install(home)
    monkeypatch.setattr(amdx, "_in_a4sx_harness", lambda: True)
    before = _all_paths(tmp_path)
    rc, _, err = _run(["--yes"], capsys)
    assert rc == 1 and "inside an a4sx session" in err and _all_paths(tmp_path) == before


# --- the registries ---------------------------------------------------------------------------------------------

def test_uninstall_is_a_command_in_the_cli_group_blocked_in_a_mesh_session_with_a_docs_topic():
    assert "uninstall" in dict(amdx.COMMAND_GROUPS)["This CLI"]
    assert "uninstall" in amdx.MESH_SESSION_BLOCKED
    assert amdx.DOCS_TOPICS["uninstall"][0] == "cli" and amdx.DOCS_ALIASES["remove"] == "uninstall"
    assert amdx.__version__ == "1.1.2"


def test_the_extension_folder_is_named_by_its_real_id_only():
    """The a4sx extension's id is crossvaultGmbH.a4sx (crossvault/a4sx-mcp vscode/package.json)."""
    rx = amdx._UNINSTALL_EXT_RE
    assert rx.match("crossvaultgmbh.a4sx-0.9.6") and rx.match("crossvaultGmbH.a4sx-0.10.0-linux-x64")
    for other in ("someone.a4sx-1.0.0", "crossvaultgmbh.a4sx-tools-1.0.0", "ms-python.python-2026.1.0",
                  "crossvaultgmbh.agent-mdx-0.1.0"):
        assert not rx.match(other), other


@pytest.mark.parametrize("argv", [["--dry-run"], []])
def test_the_list_always_asks_to_quit_an_open_launch_right_before_the_question(home, monkeypatch, capsys, argv):
    _posix_install(home)
    monkeypatch.setattr(amdx, "_uninstall_can_ask", lambda: True)
    asked = []
    monkeypatch.setattr("builtins.input", lambda p: asked.append(p) or "n")
    rc, out, _ = _run(argv, capsys)
    line = "If an `a4sx launch` session is still open in another terminal, quit it first."
    assert rc == 0 and amdx.UNINSTALL_TEXT_OPEN_LAUNCH.format(prog="a4sx") == line
    lines = out.splitlines()
    assert lines[lines.index(line) - 1] == amdx.UNINSTALL_TEXT_KEEPS
    if argv:
        assert lines[lines.index(line) + 1] == amdx.UNINSTALL_TEXT_DRY and asked == []
    else:
        assert asked == [amdx.UNINSTALL_ASK] and lines[-1] == amdx.UNINSTALL_TEXT_DECLINED
        assert lines[lines.index(line) + 1] == amdx.UNINSTALL_TEXT_DECLINED   # the prompt itself goes to input()


def test_a_windows_launcher_others_can_change_is_named_and_left_alone(winhome, home, monkeypatch, capsys):
    b = winhome["bin"]
    monkeypatch.setattr(amdx, "_uninstall_win_mine", lambda p: not p.endswith("amdx.cmd"))
    rc, out, err = _run(["--yes"], capsys)
    assert f"  {b / 'amdx.cmd'} (other accounts can change it: left alone)" in out
    assert amdx.UNINSTALL_TEXT_LEFT_NOTMINE.format(cmd=f"Remove-Item -LiteralPath '{b / 'amdx.cmd'}'") in err
    assert rc == 1 and (b / "amdx.cmd").read_bytes() == CMD_LAUNCHER.encode()
    finish = out.split("run this in PowerShell:\n  ", 1)[1].splitlines()[0]
    assert finish == f"Remove-Item -LiteralPath '{b / 'a4sx.cmd'}'"   # the folder stays: amdx.cmd is still in it


def test_an_abbreviated_dry_run_is_refused_and_a_dry_run_rewrites_nothing(home, monkeypatch, capsys):
    _posix_install(home)
    rewrites = []
    monkeypatch.setattr(amdx, "_rewrite_legacy_base", lambda *a: rewrites.append(a) or False)
    monkeypatch.setattr(sys, "argv", ["a4sx", "uninstall", "--dry"])
    with pytest.raises(SystemExit) as e:
        amdx.main()
    assert e.value.code == 2 and rewrites == []
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", ["a4sx", "uninstall", "--dry-run"])
    assert amdx.main() == 0 and rewrites == []
    monkeypatch.setattr(sys, "argv", ["a4sx", "uninstall", "--yes"])
    assert amdx.main() == 0 and len(rewrites) == 1   # a real run: once, before the sign-out


def test_a_launch_still_holding_its_lock_after_the_stops_blocks_removal(home, tmp_path, monkeypatch, capsys):
    _posix_install(home)
    seen = []

    def launches(cells, after_stop=False):   # a cell launch only its argv named: skipped before, still there after
        seen.append(after_stop)
        return [{"pid": 4321, "folder": "~/project", "name": "cellx"}] if after_stop else []
    monkeypatch.setattr(amdx, "_uninstall_plain_launches", launches)
    before = _all_paths(tmp_path)
    rc, _, err = _run(["--yes"], capsys)
    assert rc == 1 and seen == [False, True] and LOGOUTS == []
    assert "an a4sx launch still runs here (pid 4321, in ~/project)" in err and "Nothing was removed." in err
    assert _all_paths(tmp_path) == before


def test_a_lock_held_only_for_an_instant_is_no_running_launch(monkeypatch):
    probes = iter([True, False])
    monkeypatch.setattr(amdx, "_ahp_lock_held", lambda p: next(probes))
    assert amdx._uninstall_lock_held("/x/launch-isl.lock") is False   # the agent host's holder probe
    probes = iter([True, True])
    monkeypatch.setattr(amdx, "_ahp_lock_held", lambda p: next(probes))
    assert amdx._uninstall_lock_held("/x/launch-isl.lock") is True


def test_the_move_hint_never_moves_into_or_over_a_folder(home, monkeypatch):
    long = "c" * 60
    monkeypatch.setattr(amdx.time, "strftime", lambda f, *a: "20261122T120000Z")
    (home / f"a4sx-kept-{'c' * 48}-20261122T120000Z").mkdir()   # already there: never moved into
    got = amdx._uninstall_move_cmds([("/s/harness/a/claude", long), ("/s/harness/b/claude", long + "x")])
    base = f"{home}/a4sx-kept-{'c' * 48}-20261122T120000Z"
    assert got == [f"mv -n -T -- /s/harness/a/claude {base}-2", f"mv -n -T -- /s/harness/b/claude {base}-3"]
    monkeypatch.setattr(sys, "platform", "win32")
    win = amdx._uninstall_move_cmds([("C:\\s\\o'v", "w")])[0]
    assert win.startswith("if (-not (Test-Path -LiteralPath '") and "Move-Item -LiteralPath 'C:\\s\\o''v'" in win


def test_the_legacy_base_is_rewritten_only_after_consent(home, monkeypatch, capsys):
    _posix_install(home)
    rewrites = []
    monkeypatch.setattr(amdx, "_rewrite_legacy_base", lambda *a: rewrites.append(a) or False)
    monkeypatch.setattr(amdx, "_uninstall_can_ask", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: "n")
    assert _run([], capsys)[0] == 0 and rewrites == []          # declined
    monkeypatch.setattr(amdx, "_uninstall_plain_launches", lambda c, after_stop=False: [{"pid": 1, "folder": "x",
                                                                                         "name": "d"}])
    assert _run(["--yes"], capsys)[0] == 1 and rewrites == []   # refused


# --- chat.remoteAgentHostsEnabled and a4sx's backup (Windows run, remarks 1 and 2) -------------------------------

ONLY_A4SX = """{
  "editor.fontSize": 14,
  "chat.remoteAgentHostsEnabled": true,
  "chat.remoteAgentHosts": [
    { "address": "ws://127.0.0.1:8765", "name": "a4sx cells", "connectionToken": "secret" }
  ]
}
"""


def _vscode_user(home, text, backup=None):
    user = home / ".config" / "Code" / "User"
    user.mkdir(parents=True)
    (user / "settings.json").write_text(text)
    if backup is not None:
        (user / "settings.json.a4sx-backup").write_text(backup)
    return user


@pytest.mark.parametrize("backup,want", [('{\n  "editor.fontSize": 14\n}\n', amdx._MISSING),
                                         ('{"chat.remoteAgentHostsEnabled": false}', False)])
def test_the_flag_goes_back_when_a4sx_turned_it_on_and_its_entry_was_the_only_one(home, capsys, backup, want):
    _posix_install(home)
    user = _vscode_user(home, ONLY_A4SX, backup)
    rc, out, err = _run(["--dry-run"], capsys)
    assert amdx.UNINSTALL_TEXT_VSCODE_FLAG_ROW in out
    assert '"chat.remoteAgentHostsEnabled": true' in (user / "settings.json").read_text()
    rc, out, err = _run(["--yes"], capsys)
    assert rc == 0, err
    got = amdx._jsonc_parse((user / "settings.json").read_text()).v
    assert got.get("chat.remoteAgentHostsEnabled", amdx._MISSING) == want
    assert "chat.remoteAgentHosts" not in got and got["editor.fontSize"] == 14   # a4sx added the key: it goes
    assert amdx.UNINSTALL_TEXT_VSCODE_FLAG_DONE.format(editor="VS Code") in out
    assert amdx.UNINSTALL_TEXT_VSCODE_FLAG_KEPT not in out


def test_the_flag_stays_when_a4sx_cant_prove_it_set_it(home, capsys):
    _posix_install(home)
    user = _vscode_user(home, ONLY_A4SX)   # no backup: a4sx may have made the file, or you set the flag
    rc, out, _ = _run(["--dry-run"], capsys)
    assert amdx.UNINSTALL_TEXT_VSCODE_FLAG_KEPT in out and amdx.UNINSTALL_TEXT_VSCODE_FLAG_ROW not in out
    rc, out, err = _run(["--yes"], capsys)
    assert rc == 0, err
    line = "\"chat.remoteAgentHostsEnabled\" stays on; turn it off in VS Code's settings if no other agent host is used."
    assert amdx.UNINSTALL_TEXT_VSCODE_FLAG_KEPT == line and line in out
    assert amdx._jsonc_parse((user / "settings.json").read_text()).v["chat.remoteAgentHostsEnabled"] is True


def test_the_flag_stays_when_it_was_on_before_a4sx_or_another_host_is_left(home, capsys):
    _posix_install(home)
    user = _vscode_user(home, ONLY_A4SX, '{"chat.remoteAgentHostsEnabled": true}')
    rc, out, _ = _run(["--yes"], capsys)
    assert rc == 0 and amdx.UNINSTALL_TEXT_VSCODE_FLAG_KEPT not in out
    assert amdx._jsonc_parse((user / "settings.json").read_text()).v["chat.remoteAgentHostsEnabled"] is True
    new, n, flag, _hg = amdx._vscode_plan_remove(SETTINGS.replace('"chat.remoteAgentHostsEnabled": false',
                                                             '"chat.remoteAgentHostsEnabled": true'), "{}")
    assert n == 1 and flag is None and amdx._jsonc_parse(new).v["chat.remoteAgentHostsEnabled"] is True


def test_the_dry_run_names_the_backup_that_stays(home, capsys):
    _posix_install(home)
    user = _vscode_user(home, SETTINGS, '{"mine": 1}')
    line = amdx.UNINSTALL_TEXT_VSCODE_BACKUP.format(editor="VS Code",
                                                     path="~/.config/Code/User/settings.json.a4sx-backup")
    rc, out, _ = _run(["--dry-run"], capsys)
    assert rc == 0 and line in out and (user / "settings.json.a4sx-backup").exists()
    rc, out, _ = _run(["--yes"], capsys)
    assert line in out and (user / "settings.json.a4sx-backup").read_text() == '{"mine": 1}'


COMMENTED = """{
  // before the flag
  "chat.remoteAgentHostsEnabled": true, // on for the cells
  /* before the hosts */
  "chat.remoteAgentHosts": [
    // my hosts
    { "address": "ws://127.0.0.1:8765", "name": "a4sx cells" }, // a4sx's
    /* after it */
  ],
  // last words
  "editor.fontSize": 14
}
"""


def test_every_comment_stays_when_the_entry_and_the_flag_go():
    new, n, flag, _hg = amdx._vscode_plan_remove(COMMENTED, "{}")
    assert n == 1 and flag == "removed"
    for c in ("// before the flag", "// on for the cells", "/* before the hosts */", "// my hosts", "// a4sx's",
              "/* after it */", "// last words"):
        assert c in new, (c, new)
    got = amdx._jsonc_parse(new).v
    assert got == {"chat.remoteAgentHosts": [], "editor.fontSize": 14}
    assert '"chat.remoteAgentHostsEnabled"' not in new and "a4sx cells" not in new


@pytest.mark.parametrize("last", [True, False])
def test_the_flag_cut_takes_only_its_member_and_comma(last):
    a, f = '"a": 1', '"chat.remoteAgentHostsEnabled": true'
    h = '"chat.remoteAgentHosts": [{"address": "ws://127.0.0.1:1", "name": "a4sx cells"}]'
    body = "{\n  // c1\n  " + ",\n  // c2\n  ".join([a, h, f] if last else [f, a, h]) + "\n  // c3\n}\n"
    new, _n, flag, _hg = amdx._vscode_plan_remove(body, "{}")
    assert flag == "removed" and all(c in new for c in ("// c1", "// c2", "// c3"))
    assert amdx._jsonc_parse(new).v == {"a": 1}   # "{}": no hosts key before a4sx, so it goes with the flag
    assert not re.search(r",\s*(//[^\n]*\s*)*}", new), new   # no comma left dangling after the last member


def test_comments_lost_by_an_edit_are_refused():
    old = '{"a": 1, // keep me\n "b": 2}'
    assert amdx._jsonc_comments_kept(old, '{"a": 1, // keep me\n "b": 2}', [])
    assert not amdx._jsonc_comments_kept(old, '{"a": 1,\n "b": 2}', [])
    assert amdx._jsonc_comments(' "// not a comment" /* yes */ ') == [(20, 29)]


@pytest.mark.parametrize("before", ['["on"]', '"on"', "1", "null"])
def test_a_non_boolean_flag_in_the_backup_is_never_restored(before):
    new, n, flag, _hg = amdx._vscode_plan_remove(ONLY_A4SX, '{"chat.remoteAgentHostsEnabled": ' + before + "}")
    assert n == 1 and flag == "kept"
    assert amdx._jsonc_parse(new).v["chat.remoteAgentHostsEnabled"] is True


def test_the_dry_run_names_the_empty_hosts_key_a4sx_added(home, capsys):
    _posix_install(home)
    user = _vscode_user(home, ONLY_A4SX, '{\n  "editor.fontSize": 14\n}\n')
    rc, out, _ = _run(["--dry-run"], capsys)
    row = '      and the empty "chat.remoteAgentHosts" list a4sx added'
    assert rc == 0 and amdx.UNINSTALL_TEXT_VSCODE_HOSTS_ROW.format(editor="VS Code") == row and row in out
    assert "chat.remoteAgentHosts" in (user / "settings.json").read_text()


def test_the_hosts_key_goes_with_the_comments_around_it_kept():
    body = """{
  // mine, before
  "editor.fontSize": 14, // trailing
  "chat.remoteAgentHosts": [
    { "address": "ws://127.0.0.1:8765", "name": "a4sx cells" }
  ],
  /* mine, after */
  "chat.remoteAgentHostsEnabled": true
}
"""
    new, n, flag, gone = amdx._vscode_plan_remove(body, '{"editor.fontSize": 14}')
    assert n == 1 and gone and flag == "removed"
    assert amdx._jsonc_parse(new).v == {"editor.fontSize": 14}
    for c in ("// mine, before", "// trailing", "/* mine, after */"):
        assert c in new
    assert "remoteAgentHosts" not in new


@pytest.mark.parametrize("backup", ['{"chat.remoteAgentHosts": []}', None, "{ not json"])
def test_the_hosts_key_stays_when_the_backup_had_it_or_cant_prove_it(backup):
    new, n, _flag, gone = amdx._vscode_plan_remove(ONLY_A4SX, backup)
    assert n == 1 and not gone and amdx._jsonc_parse(new).v["chat.remoteAgentHosts"] == []


def test_the_hosts_key_stays_when_another_host_remains_or_a_comment_is_in_it():
    new, n, _flag, gone = amdx._vscode_plan_remove(SETTINGS, "{}")
    assert n == 1 and not gone and len(amdx._jsonc_parse(new).v["chat.remoteAgentHosts"]) == 2
    new, n, _flag, gone = amdx._vscode_plan_remove(COMMENTED, "{}")   # "// my hosts" is yours: the list stays
    assert n == 1 and not gone and "// my hosts" in new


# ---- a4sx's own copy of Git for Windows: %LOCALAPPDATA%\a4sx\git, a row of its own ---------------
@pytest.mark.parametrize("state_elsewhere", [False, True], ids=["state-in-localappdata", "xdg-state-elsewhere"])
def test_a4sx_own_git_is_listed_and_removed_and_the_persons_git_stays(winhome, home, tmp_path, monkeypatch, capsys,
                                                                      state_elsewhere):
    lad = winhome["lad"]
    if state_elsewhere:   # the state tree elsewhere: the Git copy is still a4sx's and still removed
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdgstate"))
    own = lad / "a4sx" / "git" / amdx.DEPLOY_GIT_VERSION / "bin"
    own.mkdir(parents=True)
    (own / "bash.exe").write_bytes(b"MZ")
    theirs = lad / "Programs" / "Git" / "bin"
    theirs.mkdir(parents=True)
    (theirs / "bash.exe").write_bytes(b"MZ")
    rc, out, _ = _run(["--dry-run"], capsys)
    assert rc == 0
    assert f"\n  {lad / 'a4sx' / 'git'}\n      {amdx.UNINSTALL_WHY_GIT}\n" in out
    assert str(lad / "Programs" / "Git") not in out and (own / "bash.exe").is_file()
    rc, out, err = _run(["--yes"], capsys)
    assert rc == 0, err
    assert not os.path.lexists(lad / "a4sx" / "git")
    assert (theirs / "bash.exe").read_bytes() == b"MZ"   # a Git for Windows the person installed is never touched


def test_no_git_row_without_a4sx_own_git(winhome, home, capsys):
    rc, out, _ = _run(["--dry-run"], capsys)
    assert rc == 0 and amdx.UNINSTALL_WHY_GIT not in out
