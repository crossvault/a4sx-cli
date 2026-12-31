"""Windows: the ipc-proxy's isolation guard with the person's Claude Code folder on another drive than a4sx' folders.

os.path.commonpath raises ValueError for two drives, so the proxy ended with a traceback before it did anything. Two
drives now count as "not inside each other", and nothing else does: in guard_isolation "not inside" lets the start go on.
The tests of names alone use ntpath and run on every system.
"""
from __future__ import annotations

import ntpath
import os
import pathlib
import subprocess
import sys

import pytest

from tests._builders import load_python_module
from tests._netguard import guarded_env

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROXY = ROOT / "cli" / "ipc_proxy.py"
ipc = load_python_module(PROXY, "ipc_proxy_two_drives", cache=False)
AID = "I" + "a" * 43
REAL = r"C:\Users\alice\.claude"
windows = pytest.mark.skipif(sys.platform != "win32", reason="drives, and folders whose names differ only in case")


def within(monkeypatch, path, root):
    with monkeypatch.context() as m:
        m.setattr(ipc.os, "path", ntpath)
        return ipc._within(path, root)


@pytest.mark.parametrize("path, root", [(r"D:\a4sx\cfg", REAL), (REAL, r"D:\a4sx\cfg"), (r"d:\a4sx", REAL),
                                        ("D:\\", "C:\\"), ("D:/a4sx/cfg", REAL)])
def test_two_drives_are_not_inside_each_other(monkeypatch, path, root):
    assert within(monkeypatch, path, root) is False


def test_one_drive_is_compared_as_before(monkeypatch):
    assert within(monkeypatch, REAL + r"\projects", REAL) is True and within(monkeypatch, REAL, REAL) is True
    assert within(monkeypatch, REAL, REAL + r"\projects") is False
    assert within(monkeypatch, REAL + "-2", REAL) is False


@pytest.mark.parametrize("path", [
    "\\\\?\\" + REAL, "\\\\.\\" + REAL, r"\\localhost\C$\Users\alice\.claude",      # the same folder, spelled another way
    r"\\?\D:\a4sx", r"\\server\share\a4sx",
    r"\Users\alice\.claude", r"alice\.claude", r"D:alice", "C:alice", "D:", ""])
def test_whatever_isnt_two_plain_drive_letters_is_still_an_error(monkeypatch, path):
    for a, b in ((path, REAL), (REAL, path)):
        with pytest.raises(ValueError):
            within(monkeypatch, a, b)


def test_posix_paths_are_compared_as_before():
    if sys.platform == "win32":
        pytest.skip("POSIX paths")
    assert ipc._within("/a/b", "/a") and not ipc._within("/ab", "/a") and not ipc._within("C:/a", "D:/a")
    with pytest.raises(ValueError):
        ipc._within("a/b", "/a")


# ---- the guard itself, on Windows -----------------------------------------------------------------------------------
@pytest.fixture
def dirs(tmp_path, monkeypatch):
    home = tmp_path / "home"
    for d in ("cfg", "run", "state", "home"):
        (tmp_path / d).mkdir()
    (tmp_path / "cfg" / ipc.OVERLAY_MARKER).write_text(AID)
    (tmp_path / "run" / ipc.HRUN_MARKER).write_text("")
    for k in ("USERPROFILE", "HOME"):
        monkeypatch.setenv(k, str(home))
    for k in ("CLAUDE_CONFIG_DIR", "XDG_RUNTIME_DIR"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(ipc, "sock_path_max", lambda: 4096)
    return tmp_path


def guard(d, cfg=None):
    return ipc.guard_isolation(str(cfg or d / "cfg"), str(d / "run"), str(d / "state"), AID)


def refused(d, capsys, cfg):
    with pytest.raises(SystemExit) as e:
        guard(d, cfg)
    assert e.value.code == ipc.EXIT_GUARD and "the user's real Claude Code dir" in capsys.readouterr().err


def _free_letter():
    for c in "QRTUVYPONM":
        if not os.path.lexists(c + ":\\") and subprocess.run(["subst"], capture_output=True, text=True,
                                                             check=True).stdout.find(c + ":\\") < 0:
            return c
    pytest.skip("no free drive letter")


@windows
@pytest.mark.parametrize("var, tail", [("CLAUDE_CONFIG_DIR", r"claude"), ("USERPROFILE", r"Users\alice")])
def test_the_guard_lets_a_start_with_two_drives_go_on(dirs, monkeypatch, var, tail):
    monkeypatch.setenv(var, f"{_free_letter()}:\\{tail}")
    assert guard(dirs) == (os.path.realpath(dirs / "cfg"), os.path.realpath(dirs / "run"))


@windows
def test_the_proxy_itself_gets_past_the_guard_with_two_drives(dirs):
    """The real program, as a start runs it. Without the folder's marker the guard's next check ends it, in words."""
    (dirs / "cfg" / ipc.OVERLAY_MARKER).unlink()
    folder = f"{_free_letter()}:\\claude"

    def run(*args):         # the drive's folder last: guarded_env puts one of its own there
        return subprocess.run([sys.executable, str(PROXY), *args], capture_output=True, text=True, timeout=60,
                              env={**guarded_env({**os.environ, "PYTHONUTF8": "1"}), "CLAUDE_CONFIG_DIR": folder})
    who = ["--agent", "alice", "--island", "default", "--state", str(dirs / "state")]
    run("identity", *who)
    r = run("run", *who, "--config-dir", str(dirs / "cfg"), "--runtime-dir", str(dirs / "run"),
            "--harness-pid", str(os.getpid()))
    assert r.returncode == ipc.EXIT_GUARD and "has no .a4sx-overlay marker" in r.stderr, r.stderr


@windows
@pytest.mark.parametrize("there", [True, False], ids=["existing", "not-there-yet"])
@pytest.mark.parametrize("target", ["folder", "admin-share"])
def test_the_real_folder_under_a_second_drive_letter_is_never_taken(dirs, capsys, there, target):
    """`subst`, and `subst` to a network path (what a mapped network drive is): realpath gives the folder's own name."""
    home = dirs / "home"
    (home / ".claude").mkdir()
    if there:
        (home / ".claude" / "sub").mkdir()
    at = str(home) if target == "folder" else f"\\\\localhost\\{str(home)[0]}${str(home)[2:]}"
    if not os.path.isdir(at):
        pytest.skip("this account can't open the computer's own admin share")
    c = _free_letter()
    subprocess.run(["subst", c + ":", at], check=True)
    try:
        assert os.path.isdir(f"{c}:\\.claude")
        if target == "folder":
            refused(dirs, capsys, f"{c}:\\.claude\\sub")
        else:                       # a network path isn't a drive letter: the start still ends, with an error
            with pytest.raises((SystemExit, ValueError)):
                guard(dirs, f"{c}:\\.claude\\sub")
    finally:
        subprocess.run(["subst", c + ":", "/D"], check=True)


@windows
def test_a_junction_from_elsewhere_into_the_real_folder_is_refused(dirs, capsys):
    (dirs / "home" / ".claude" / "sub").mkdir(parents=True)
    subprocess.run(["cmd", "/c", "mklink", "/J", str(dirs / "j"), str(dirs / "home" / ".claude")], check=True,
                   capture_output=True)
    refused(dirs, capsys, dirs / "j" / "sub")


# ---- capitals: Windows' names are the same folder in any case ---------------------------------------------------------
def test_the_same_folder_in_other_capitals_is_inside(monkeypatch):
    assert within(monkeypatch, "c" + REAL[1:].upper() + r"\sub", REAL) is True
    assert within(monkeypatch, REAL + r"\sub", REAL.upper()) is True
    assert within(monkeypatch, REAL.upper() + "-2", REAL) is False


@windows
@pytest.mark.parametrize("there", [True, False], ids=["existing", "not-there-yet"])
def test_the_guard_refuses_the_real_folder_in_other_capitals(dirs, capsys, there):
    """realpath gives an existing folder its own spelling, but leaves a name that isn't there yet as it was typed."""
    if there:
        (dirs / "home" / ".claude" / "sub").mkdir(parents=True)
    refused(dirs, capsys, dirs / "home" / ".CLAUDE" / "SUB")


@windows
def test_secure_dirs_takes_its_base_in_other_capitals_and_checks_the_same_folders(dirs):
    base = dirs / "base"
    ipc.pf_mkdir_private(str(base))
    got = ipc.secure_dirs(str(base).upper() + r"\isl\reg", str(base))
    assert os.path.samefile(got, base / "isl" / "reg")
    assert ipc.pf_owned_private(str(base / "isl")) and ipc.pf_owned_private(str(base / "isl" / "reg"))
    subprocess.run(["icacls", str(base / "isl"), "/grant", "*S-1-1-0:(OI)(CI)(M)"], check=True, capture_output=True)
    with pytest.raises(SystemExit):                     # a folder others can change is refused, however it is spelled
        ipc.secure_dirs(str(base).upper() + r"\isl\reg", str(base))


@windows
def test_secure_dirs_refuses_the_base_itself_and_a_folder_beside_it(dirs, capsys):
    base = dirs / "base"
    ipc.pf_mkdir_private(str(base))
    for p in (str(base), str(base).upper(), str(base).upper() + "-2", str(dirs), f"{_free_letter()}:\\base\\isl"):
        with pytest.raises(SystemExit) as e:
            ipc.secure_dirs(p, str(base))
        assert e.value.code == ipc.EXIT_CONFIG and "must be below" in capsys.readouterr().err, p
    assert os.listdir(base) == []


def test_capitals_count_on_linux():
    if sys.platform == "win32":
        pytest.skip("POSIX paths")
    assert not ipc._within("/home/a/.CLAUDE", "/home/a/.claude")
