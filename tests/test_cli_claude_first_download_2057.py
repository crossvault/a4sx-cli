"""CLI 0.30.6 (#2057 item 4): the hidden `claude --version` before an --ipc-proxy / mesh / cell launch.

On a fresh Omarchy `claude` is a lazy mise tool: the first `claude --version` downloads Claude Code (~167 MB), and the
old 20 s limit cut that off on slower links ("could not read `claude --version`…"), skipping the minimum-version check.
Now: a mise shim without an installed claude gets one line first, mise's progress on the terminal and 300 s; any
other slow answer gets one line after 5 s and keeps the 20 s limit; the limit holds for the whole process tree; an
unknown version still only warns (as before), now saying what happened.
Fake `claude` scripts and a fake mise data dir under tmp_path; never the real one."""
from __future__ import annotations

import os
import pathlib
import stat
import sys

import pytest

from tests.test_local_mode_p2_launch import amdx


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("MISE_DATA_DIR", str(tmp_path / "mise-data"))
    monkeypatch.setattr(amdx, "_CLAUDE_VERSIONS", {})
    monkeypatch.setattr(amdx, "_CLAUDE_VERSION_WHY", {})


def _script(path: pathlib.Path, body: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!{sys.executable}\nimport sys, time\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


def test_version():
    assert amdx.__version__ == "1.1.0"


def test_a_plain_claude_answers_quietly(tmp_path, capfd):
    p = _script(tmp_path / "bin" / "claude", 'print("2.1.325 (Claude Code)")')
    assert amdx._claude_version(p) == (2, 1, 325)
    assert capfd.readouterr().err == ""


def test_a_mise_shim_without_an_install_says_so_shows_progress_and_waits_longer(tmp_path, monkeypatch, capfd):
    monkeypatch.setattr(amdx, "CLAUDE_SLOW_NOTICE_S", 0.2)   # would cut it off if the first-run path didn't apply
    p = _script(tmp_path / "mise" / "shims" / "claude",
                'sys.stderr.write("claude@2.1.325 downloading 3.2 MB/s\\n"); sys.stderr.flush(); time.sleep(1); '
                'print("2.1.325 (Claude Code)")')
    assert amdx._claude_not_installed_yet(p)
    assert amdx._claude_version(p) == (2, 1, 325)
    err = capfd.readouterr().err
    assert err.startswith("a4sx: checking Claude Code (a first run may download it)…\n")
    assert "claude@2.1.325 downloading" in err and "still waiting" not in err   # mise's own progress came through


def test_an_installed_mise_claude_is_not_a_first_run(tmp_path):
    p = _script(tmp_path / "mise" / "shims" / "claude", 'print("2.1.325")')
    (tmp_path / "mise-data" / "installs" / "claude" / "2.1.325").mkdir(parents=True)
    assert not amdx._claude_not_installed_yet(p)


def test_a_link_to_mise_is_a_shim(tmp_path):
    mise = _script(tmp_path / "usr" / "bin" / "mise", "")
    (tmp_path / "s").mkdir()
    os.symlink(mise, tmp_path / "s" / "claude")
    assert amdx._claude_not_installed_yet(str(tmp_path / "s" / "claude"))
    assert not amdx._claude_not_installed_yet(_script(tmp_path / "bin" / "claude", ""))


def test_omarchys_command_wrapper_counts(tmp_path):
    p = _script(tmp_path / ".local" / "share" / "mise" / "command-wrappers" / "bin" / "claude", "")
    assert amdx._claude_not_installed_yet(p)


def test_a_slow_answer_gets_one_line_and_is_still_read(tmp_path, monkeypatch, capfd):
    monkeypatch.setattr(amdx, "CLAUDE_SLOW_NOTICE_S", 0.3)
    p = _script(tmp_path / "bin" / "claude", 'time.sleep(1.2); print("2.1.330 (Claude Code)")')
    assert amdx._claude_version(p) == (2, 1, 330)
    assert capfd.readouterr().err == ("a4sx: still waiting for `claude --version` (a first run may download Claude "
                                      "Code)…\n")


def test_an_ordinary_hung_check_keeps_the_short_limit(tmp_path, monkeypatch, capfd):
    import time
    monkeypatch.setattr(amdx, "CLAUDE_SLOW_NOTICE_S", 0.2)
    monkeypatch.setattr(amdx, "CLAUDE_VERSION_TIMEOUT_S", 1)
    p = _script(tmp_path / "bin" / "claude", 'time.sleep(30); print("2.1.325")')
    t0 = time.monotonic()
    assert amdx._claude_version(p) is None
    assert time.monotonic() - t0 < 5   # 20 s in real life, not the first run's 300 s
    assert amdx._CLAUDE_VERSION_WHY[p] == "no answer within 1 s"


def test_the_first_runs_limit_is_the_long_one(monkeypatch):
    assert amdx.CLAUDE_FIRST_RUN_TIMEOUT_S == 300 and amdx.CLAUDE_VERSION_TIMEOUT_S == 20


def test_a_child_holding_the_pipe_cannot_extend_the_limit(tmp_path, monkeypatch):
    import time
    monkeypatch.setattr(amdx, "CLAUDE_SLOW_NOTICE_S", 0.2)
    monkeypatch.setattr(amdx, "CLAUDE_VERSION_TIMEOUT_S", 1)
    pidfile = tmp_path / "grandchild.pid"
    # the claude stand-in starts a grandchild that inherits stdout and sleeps on, then exits itself
    p = _script(tmp_path / "bin" / "claude",
                "import subprocess\n"
                f"g = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                f"open({str(pidfile)!r}, 'w').write(str(g.pid))\n"
                "time.sleep(30)")
    t0 = time.monotonic()
    assert amdx._claude_version(p) is None
    assert time.monotonic() - t0 < 8
    gpid = int(pidfile.read_text())
    for _ in range(50):   # killed with its process group
        try:
            os.kill(gpid, 0)
        except ProcessLookupError:
            break
        try:
            if os.waitpid(gpid, os.WNOHANG) != (0, 0):
                break
        except ChildProcessError:
            pass
        with open(f"/proc/{gpid}/stat") as f:
            if f.read().split(")")[-1].split()[0] == "Z":
                break
        time.sleep(0.1)
    else:
        raise AssertionError("the grandchild outlived the limit")


def test_unknown_still_warns_and_says_what_happened(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "CLAUDE_FIRST_RUN_TIMEOUT_S", 1)
    p = _script(tmp_path / "mise" / "shims" / "claude", 'time.sleep(30); print("2.1.325")')
    assert amdx._claude_version(p) is None
    capsys.readouterr()
    assert amdx._ipc_version_check(None, p) is None   # not a refusal: warn-only, as since the check was added
    assert capsys.readouterr().err == (
        "a4sx: couldn't check Claude Code's version (no answer within 1 s); the ipc-proxy was verified with 2.1.302. "
        f"To see it, run `{p} --version` in this terminal.\n")


def test_an_answer_without_a_version_warns(tmp_path, capsys):
    p = _script(tmp_path / "bin" / "claude", 'print("hello"); sys.exit(3)')
    assert amdx._claude_version(p) is None
    assert amdx._ipc_version_check(None, p) is None
    assert "(it answered without a version number (exit status 3))" in capsys.readouterr().err


def test_a_program_that_cannot_start_warns(tmp_path, capsys):
    p = tmp_path / "bin" / "claude"
    p.parent.mkdir()
    p.write_text("not a program")
    p.chmod(0o755)
    assert amdx._claude_version(str(p)) is None
    assert amdx._ipc_version_check(None, str(p)) is None
    assert "it could not be started" in capsys.readouterr().err


@pytest.mark.parametrize("path,want", [
    (r"C:\Users\me\.local\bin\claude.exe", (r"C:\Users\me\.local\bin\claude.exe --version", None)),
    (r"C:\Program Files\Claude\claude.exe",
     (r"& 'C:\Program Files\Claude\claude.exe' --version", r'"C:\Program Files\Claude\claude.exe" --version')),
    (r"C:\Users\o'brien\claude.exe",
     (r"& 'C:\Users\o''brien\claude.exe' --version", r'"C:\Users\o'"'"r'brien\claude.exe" --version')),
])
def test_windows_gets_a_command_for_powershell_and_cmd(monkeypatch, path, want):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert amdx._claude_version_cmd(path) == want


def test_the_windows_warning_closes_its_parenthesis(monkeypatch, capsys):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    p = r"C:\Program Files\Claude\claude.exe"
    amdx._CLAUDE_VERSION_WHY[p] = "no answer within 20 s"
    assert amdx._ipc_version_check(None, p) is None
    assert capsys.readouterr().err == (
        "a4sx: couldn't check Claude Code's version (no answer within 20 s); the ipc-proxy was verified with 2.1.302. "
        f"To see it, run `& '{p}' --version` in PowerShell (in cmd: `" + '"' + p + '"' + " --version`).\n")


def test_an_answer_without_a_version_and_exit_0_and_the_fallback(tmp_path, capsys):
    p = _script(tmp_path / "bin" / "claude", 'print("hello")')
    assert amdx._claude_version(p) is None
    amdx._ipc_version_check(None, p)
    assert "(it answered without a version number);" in capsys.readouterr().err
    amdx._ipc_version_check(None, str(tmp_path / "never-asked"))
    assert "(no version number);" in capsys.readouterr().err


def test_known_versions_are_unchanged(capsys):
    assert amdx._ipc_version_check((2, 1, 219)).startswith("--ipc-proxy needs Claude Code 2.1.220 or newer")
    assert amdx._ipc_version_check((2, 1, 302)) is None and capsys.readouterr().err == ""
