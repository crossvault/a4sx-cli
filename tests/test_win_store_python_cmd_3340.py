"""#3340 batch (a user's Windows PC, the review, M7 inventory): the `a4sx` on PATH (<LOCALAPPDATA>\\Programs\\a4sx\\
a4sx.cmd) ran the Microsoft Store build of Python, and `a4sx cell diagnose` said "this Python is the Microsoft Store
build" for every cell, though the cells run on a real Python.

- the launcher: install.ps1 writes the absolute path of a resolved, non-Store Python; `a4sx update` rewrites a launcher
  that names a Store or WindowsApps-alias Python with the absolute real one, and never writes from the Store build
  itself (its write would land in its package folder, where cmd.exe never looks);
- main re-execs a Store-run a4sx (also `cell diagnose`) under a real Python once (loop guard).
(diagnose's own Store line, only for the cell's runtime: #3359.)
Windows is mocked throughout (pf_win, the Store family, sys.executable, the candidates)."""
from __future__ import annotations

import pathlib
import sys
import types

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_win_store_cmd_3340", cache=False)
STORE_FAM = "PythonSoftwareFoundation.Python.3.11_qbz5n2kfra8p0"
STORE_EXE = r"C:\Users\p\AppData\Local\Microsoft\WindowsApps\PythonSoftwareFoundation.Python.3.11_qbz5n2kfra8p0\python.exe"
ALIAS_EXE = r"C:\Users\p\AppData\Local\Microsoft\WindowsApps\python.exe"
REAL = r"C:\Users\p\AppData\Local\Programs\Python\Python312\python.exe"
SCRIPT = r"C:\Users\p\.agent-mdx\cli\a4sx.py"


@pytest.fixture
def win(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))
    monkeypatch.delenv(amdx.ENV_PREFIX + "BIN_DIR", raising=False)
    monkeypatch.delenv(amdx.STORE_REEXEC_ENV, raising=False)
    monkeypatch.setattr(amdx, "_win_local", lambda: str(tmp_path / "lad"))
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: None)   # the a4sx under test: a real Python
    monkeypatch.setattr(amdx, "_win_sh_launchers_ensure", lambda bindir=None: [])
    return tmp_path


def _launcher(tmp_path, py):
    b = tmp_path / "lad" / "Programs" / "a4sx"
    b.mkdir(parents=True, exist_ok=True)
    for n in ("a4sx", "amdx"):
        (b / f"{n}.cmd").write_bytes(f'@"{py}" "{SCRIPT}" %*\r\n'.encode())
    return b


def _run(answers):
    return lambda argv: types.SimpleNamespace(returncode=0, stdout=answers[argv[0]])


# ---- the launcher install.ps1 writes --------------------------------------------------------------------------------


# ---- `a4sx update` rewrites a Store / alias launcher -------------------------------------------------------------
@pytest.mark.parametrize("old", [STORE_EXE, ALIAS_EXE,
                                 r"C:\Program Files\WindowsApps\PythonSoftwareFoundation.Python.3.11_3.11.2544.0_x64__"
                                 r"qbz5n2kfra8p0\python.exe"])
def test_update_rewrites_a_store_or_alias_launcher_with_the_absolute_real_python(win, monkeypatch, old):
    b = _launcher(win, old)
    # the py launcher's candidate is an alias itself; only its real sys.executable is written
    monkeypatch.setattr(amdx, "_win_python_candidates", lambda: [["py", "-3"], ["python"]])
    line = amdx._win_launcher_fix(_run({"py": f"{REAL}\n3.12\n", "python": f"{STORE_EXE}\n3.11\n"}))
    assert line == f"{amdx.PROG}: your a4sx command now runs {REAL} (it ran the Microsoft Store build of Python)."
    for n in ("a4sx", "amdx"):
        assert (b / f"{n}.cmd").read_bytes() == f'@"{REAL}" "{SCRIPT}" %*\r\n'.encode()
    assert amdx._win_launcher_fix(_run({})) is None                     # fine now: nothing to do


def test_update_never_writes_a_store_python_into_the_launcher(win, monkeypatch):
    b = _launcher(win, STORE_EXE)
    monkeypatch.setattr(amdx, "_win_python_candidates", lambda: [["python"], ["py", "-3"]])
    line = amdx._win_launcher_fix(_run({"python": f"{STORE_EXE}\n3.12\n", "py": f"{ALIAS_EXE}\n3.13\n"}))
    assert "winget install Python.Python.3.12" in line
    assert (b / "a4sx.cmd").read_bytes() == f'@"{STORE_EXE}" "{SCRIPT}" %*\r\n'.encode()   # unchanged


@pytest.mark.parametrize("cmd_py", [STORE_EXE, REAL])
def test_update_on_the_store_build_itself_writes_nothing(win, monkeypatch, cmd_py):
    """A rewrite from the Store build lands in its package folder (cmd.exe never sees it), and the Store Python reads
    its own copy back afterwards (REAL here): it never writes, never claims a fix, and says how to get another
    Python."""
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: STORE_FAM)
    b = _launcher(win, cmd_py)
    monkeypatch.setattr(amdx, "_win_pick_python", lambda run=None: pytest.fail("picked from the Store build"))
    line = amdx._win_launcher_fix()
    assert line.startswith(f"{amdx.PROG}: your a4sx command runs the Microsoft Store build of Python")
    assert "winget install Python.Python.3.12" in line and "now runs" not in line
    assert (b / "a4sx.cmd").read_bytes() == f'@"{cmd_py}" "{SCRIPT}" %*\r\n'.encode()


def test_not_windows_the_launcher_is_never_looked_at(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: pytest.fail("looked"))
    assert amdx._win_launcher_fix() is None


# ---- the re-exec of a Store-run a4sx (0.59.188), for `cell diagnose` too --------------------------------------------
def test_cell_diagnose_on_the_store_build_reexecs_once_under_the_real_python(win, monkeypatch):
    import subprocess
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: STORE_FAM)
    monkeypatch.setattr(amdx, "_frozen", lambda: False)
    monkeypatch.setattr(amdx, "_WIN_STORE_ALT", [])
    monkeypatch.setattr(amdx, "_win_store_alternative", lambda run=None: REAL)
    monkeypatch.setattr(amdx, "_pf_win_job_new", lambda proc, breakaway_ok=False: ("job", None))
    ran = []

    class Child:
        def __init__(self, argv, env=None):
            ran.append((argv, env))

        def wait(self):
            return 0
    monkeypatch.setattr(subprocess, "Popen", Child)
    monkeypatch.setattr(sys, "argv", ["a4sx.py", "cell", "diagnose", "--cell", "erin"])
    assert amdx.main() == 0
    (argv, env), = ran
    assert argv[0] == REAL and argv[-4:] == ["cell", "diagnose", "--cell", "erin"]
    assert env[amdx.STORE_REEXEC_ENV] == "1"
    # the loop guard: the re-exec'd one (were it the Store build again) never hops a second time
    monkeypatch.setenv(amdx.STORE_REEXEC_ENV, "1")
    monkeypatch.setattr(amdx, "_win_store_alternative", lambda run=None: pytest.fail("looked again"))
    assert amdx._win_store_reexec() is None


# ---- agy review (#3404): paths with blanks, through the REAL search, probe and rewrite (only subprocess mocked) -------
@pytest.fixture
def spaced(monkeypatch, tmp_path):
    """A user profile with a blank (LOCALAPPDATA) and a Program Files Python, as real files; `answers` maps an
    interpreter path to what it prints (CRLF, as on Windows). Only subprocess.run / Popen are faked."""
    import subprocess
    lad = tmp_path / "Users" / "Jane Doe" / "AppData" / "Local"
    pf = tmp_path / "Program Files"
    user_py = lad / "Programs" / "Python" / "Python312" / "python.exe"
    pf_py = pf / "Python313" / "python.exe"
    for p in (user_py, pf_py):
        p.parent.mkdir(parents=True)
        p.write_bytes(b"MZ")
    # Windows by pf_win (sys.platform stays: shutil.which would reach for the real _winapi)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setenv("LOCALAPPDATA", str(lad))
    monkeypatch.setenv("ProgramFiles", str(pf))
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))          # no py / python / python3 on PATH
    monkeypatch.delenv(amdx.ENV_PREFIX + "BIN_DIR", raising=False)
    monkeypatch.delenv(amdx.STORE_REEXEC_ENV, raising=False)
    monkeypatch.setattr(amdx, "_win_local", lambda: str(lad))
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: None)
    monkeypatch.setattr(amdx, "_WIN_STORE_ALT", [])
    answers = {str(user_py): f"{user_py}\r\n3.12\r\n1\r\n", str(pf_py): f"{pf_py}\r\n3.13\r\n1\r\n"}
    ran = []

    def fake_run(argv, **kw):
        ran.append(argv)
        out = answers.get(argv[0])
        if out is None:
            raise FileNotFoundError(argv[0])
        if "HAS_TLSv1_3" not in argv[-1]:   # _win_pick_python's probe prints two lines
            out = "\r\n".join(out.split("\r\n")[:2]) + "\r\n"
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")
    monkeypatch.setattr(subprocess, "run", fake_run)
    return types.SimpleNamespace(lad=lad, user_py=str(user_py), pf_py=str(pf_py), answers=answers, ran=ran)


def test_the_real_pick_takes_a_python_under_program_files(spaced):
    assert " " in spaced.pf_py
    assert amdx._win_pick_python() == spaced.pf_py               # the newest (3.13), blank and all
    assert {a[0] for a in spaced.ran} == {spaced.user_py, spaced.pf_py}


def test_the_real_pick_takes_a_python_in_a_profile_with_a_blank(spaced):
    del spaced.answers[spaced.pf_py]
    assert " " in spaced.user_py and amdx._win_pick_python() == spaced.user_py


def test_the_real_update_fix_rewrites_the_launcher_with_a_blank_path(spaced):
    b = spaced.lad / "Programs" / "a4sx"
    b.mkdir(parents=True)
    script = str(spaced.lad.parent.parent / ".agent-mdx" / "cli" / "a4sx.py")
    for n in ("a4sx", "amdx"):
        (b / f"{n}.cmd").write_bytes(f'@"{STORE_EXE}" "{script}" %*\r\n'.encode())
    line = amdx._win_launcher_fix()                               # unmocked: the real candidates, probe and write
    assert line == f"{amdx.PROG}: your a4sx command now runs {spaced.pf_py} (it ran the Microsoft Store build of Python)."
    for n in ("a4sx", "amdx"):
        assert (b / f"{n}.cmd").read_bytes() == f'@"{spaced.pf_py}" "{script}" %*\r\n'.encode()


def test_the_real_reexec_finds_a_python_with_a_blank_path(spaced, monkeypatch):
    import subprocess
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: STORE_FAM)
    monkeypatch.setattr(amdx, "_frozen", lambda: False)
    monkeypatch.setattr(amdx, "_pf_win_job_new", lambda proc, breakaway_ok=False: ("job", None))
    started = []

    class Child:
        def __init__(self, argv, env=None):
            started.append(argv)

        def wait(self):
            return 0
    monkeypatch.setattr(subprocess, "Popen", Child)
    monkeypatch.setattr(sys, "argv", ["a4sx.py", "cell", "diagnose"])
    assert amdx._win_store_reexec() == 0
    assert started[0][0] in (spaced.user_py, spaced.pf_py) and " " in started[0][0]


def test_no_git_bash_launcher_is_written_from_the_store_build(spaced, monkeypatch):
    b = spaced.lad / "Programs" / "a4sx"
    b.mkdir(parents=True)
    script = spaced.lad / "a4sx.py"
    script.write_text("")
    (b / "a4sx.cmd").write_bytes(f'@"{spaced.pf_py}" "{script}" %*\r\n'.encode())
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: STORE_FAM)
    assert amdx._win_sh_launchers_ensure() == [] and not (b / "a4sx").exists()
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: None)   # a real Python: written
    assert amdx._win_sh_launchers_ensure() == [str(b / "a4sx")]
